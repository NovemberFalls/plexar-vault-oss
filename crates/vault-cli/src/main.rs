use anyhow::{bail, Result};
use clap::Parser;
use serde_json::{json, Value};
use std::io::Write;
use vault_ipc::{pipe_name, Client};

#[derive(Parser)]
#[command(name = "pvault", about = "Plexar Vault CLI. Read-only: secrets and actions are added or changed in the Plexar Vault desktop app.")]
enum Cmd {
    /// List names, kinds, usernames and urls (never values)
    List,
    /// List or run the pre-set actions (they can only be created in the desktop app)
    #[command(subcommand)]
    Action(ActionCmd),
    /// Signing keys minted by the vault (SPEC 7.5): public keys only
    #[command(subcommand)]
    Key(KeyCmd),
}

#[derive(clap::Subcommand)]
enum KeyCmd {
    /// Minting needs an approval, so it is done in the desktop app
    Mint { name: String },
    /// Print the public key (base64, tauri.conf updater.pubkey format) of a minted key
    Pubkey { name: String },
}

#[derive(clap::Subcommand)]
enum ActionCmd {
    /// List actions: name, kind, summary, secret names (never values)
    List,
    /// Run an action; its output is scrubbed. Exit code: the command's, or 0 for HTTP 2xx else 1
    Run {
        name: String,
        #[arg(long)]
        path: Option<String>,
        #[arg(long)]
        query: Option<String>,
        #[arg(long)]
        body: Option<String>,
        /// Folder for the files an input-file action produces (SPEC 7.4)
        #[arg(long)]
        out_dir: Option<std::path::PathBuf>,
    },
}

fn main() {
    let code = match real_main() {
        Ok(c) => c,
        Err(e) => {
            let _ = writeln!(std::io::stderr(), "pvault: {e:#}");
            2
        }
    };
    std::process::exit(code);
}

fn s(v: &Value) -> &str {
    v.as_str().unwrap_or("")
}

/// Standard base64 (the service's encoding); None on a bad character.
fn b64(s: &str) -> Option<Vec<u8>> {
    const A: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let (mut out, mut acc, mut bits) = (Vec::new(), 0u32, 0);
    for c in s.trim_end_matches('=').bytes() {
        acc = acc << 6 | A.iter().position(|&a| a == c)? as u32;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    Some(out)
}

fn real_main() -> Result<i32> {
    let cmd = Cmd::parse();
    // the CLI has no approval path: nothing to connect for
    if let Cmd::Key(KeyCmd::Mint { name }) = &cmd {
        bail!("minting {name} needs your approval: use \"Create signing key\" in the Plexar Vault desktop app");
    }
    let Ok(mut c) = Client::connect(&pipe_name()).map(Client::identify) else { bail!("Plexar Vault service is not running") };
    let mut o = std::io::stdout();
    match cmd {
        Cmd::List => {
            for x in c.call("list_secrets", json!({}), None).map_err(anyhow::Error::msg)?.as_array().into_iter().flatten() {
                writeln!(o, "{}\t{}\t{}\t{}", s(&x["name"]), s(&x["kind"]), s(&x["username"]), s(&x["url"]))?;
            }
        }
        Cmd::Key(KeyCmd::Mint { .. }) => unreachable!(),
        Cmd::Key(KeyCmd::Pubkey { name }) => {
            writeln!(o, "{}", s(&c.call("get_public_key", json!({"name": name}), None).map_err(anyhow::Error::msg)?["pubkey"]))?;
        }
        Cmd::Action(ActionCmd::List) => {
            for a in c.call("list_actions", json!({}), None).map_err(anyhow::Error::msg)?.as_array().into_iter().flatten() {
                let k = &a["kind"];
                let (summary, secrets) = if s(&k["type"]) == "http" {
                    (format!("{} {}", s(&k["method"]), s(&k["base_url"])), s(&k["secret"]).to_string())
                } else {
                    let words = std::iter::once(&k["program"]).chain(k["args"].as_array().into_iter().flatten()).map(s).collect::<Vec<_>>();
                    let env = k["env"].as_object().into_iter().flat_map(|m| m.values()).map(s).collect::<Vec<_>>();
                    (words.join(" "), env.join(","))
                };
                writeln!(o, "{}\t{}\t{summary}\t{secrets}\t{}", s(&a["name"]), s(&k["type"]), s(&a["description"]))?;
            }
        }
        Cmd::Action(ActionCmd::Run { name, path, query, body, out_dir }) => {
            let out = c.call("run_action", json!({"name": name, "path": path, "query": query, "body": body}), None).map_err(anyhow::Error::msg)?;
            if let Some(h) = out["input_sha256"].as_str() {
                writeln!(std::io::stderr(), "input sha256 {h}")?;
            }
            for f in out["outputs"].as_array().into_iter().flatten() {
                let n = s(&f["name"]);
                let (Some(dir), Some(data)) = (&out_dir, f["b64"].as_str().and_then(b64)) else {
                    writeln!(std::io::stderr(), "pvault: output {n} not written: {}", f["refused"].as_str().unwrap_or("no --out-dir"))?;
                    continue;
                };
                if n.is_empty() || n.contains(['/', '\\', ':']) || n.contains("..") {
                    writeln!(std::io::stderr(), "pvault: output name refused: {n}")?;
                    continue;
                }
                std::fs::write(dir.join(n), data)?;
            }
            o.write_all(s(&out["stdout"]).as_bytes())?;
            std::io::stderr().write_all(s(&out["stderr"]).as_bytes())?;
            if out["truncated"] == json!(true) {
                writeln!(std::io::stderr(), "pvault: output truncated")?;
            }
            return Ok(match (out["exit_code"].as_i64(), out["status"].as_u64()) {
                (Some(c), _) => c as i32,
                (None, Some(200..=299)) => 0,
                _ => 1,
            });
        }
    }
    Ok(0)
}

#[cfg(test)]
mod tests {
    #[test]
    fn b64_matches_standard() {
        use base64::Engine;
        for n in 0..40u8 {
            let data: Vec<u8> = (0..n).map(|i| i.wrapping_mul(37)).collect();
            assert_eq!(super::b64(&base64::engine::general_purpose::STANDARD.encode(&data)).unwrap(), data);
        }
        assert!(super::b64("a*b").is_none());
    }
}
