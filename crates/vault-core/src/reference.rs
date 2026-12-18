use crate::{valid_name, Error, Result, Vault};
use std::collections::BTreeMap;

/// `pvault://<NAME>` exactly; returns NAME.
pub fn parse(s: &str) -> Option<&str> {
    s.strip_prefix("pvault://").filter(|n| valid_name(n))
}

pub fn resolve_env(vault: &Vault, env: &BTreeMap<String, String>) -> Result<BTreeMap<String, String>> {
    env.iter()
        .map(|(k, v)| {
            let v = match parse(v) {
                Some(name) => vault.get(name).ok_or_else(|| Error::UnknownSecret(name.into()))?.value.clone(),
                None => v.clone(),
            };
            Ok((k.clone(), v))
        })
        .collect()
}

pub fn resolve_dotenv(vault: &Vault, text: &str) -> Result<BTreeMap<String, String>> {
    let mut env = BTreeMap::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let line = line.strip_prefix("export ").unwrap_or(line);
        let Some((k, v)) = line.split_once('=') else { continue };
        let v = v.trim();
        let v = [('"', '"'), ('\'', '\'')]
            .iter()
            .find_map(|&(a, b)| v.strip_prefix(a).and_then(|x| x.strip_suffix(b)))
            .unwrap_or(v);
        env.insert(k.trim().to_string(), v.to_string());
    }
    resolve_env(vault, &env)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::tests::{secret, tmpdir};
    use crate::StaticKey;

    #[test]
    fn parse_and_resolve() {
        assert_eq!(parse("pvault://API_KEY"), Some("API_KEY"));
        assert_eq!(parse("pvault://bad name"), None);
        assert_eq!(parse(" pvault://A"), None);
        let d = tmpdir("ref");
        let mut v = Vault::open_at(&d, &StaticKey([4; 32])).unwrap();
        v.put(secret("TOK", "tok-value")).unwrap();
        let env = resolve_dotenv(&v, "# c\nexport A=pvault://TOK\nB=\"plain\"\nC='pvault://TOK'\n\n").unwrap();
        assert_eq!(env["A"], "tok-value");
        assert_eq!(env["B"], "plain");
        assert_eq!(env["C"], "tok-value");
        let bad = BTreeMap::from([("X".to_string(), "pvault://NOPE".to_string())]);
        assert!(matches!(resolve_env(&v, &bad), Err(Error::UnknownSecret(n)) if n == "NOPE"));
        std::fs::remove_dir_all(d).unwrap();
    }
}
