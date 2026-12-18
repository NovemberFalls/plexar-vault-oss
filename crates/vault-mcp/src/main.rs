//! `pvault-mcp`: MCP server over stdio; every call goes to the service pipe, which never returns values (I1).
use serde_json::{json, Value};
use std::io::{BufRead, Write};
use vault_ipc::{pipe_name, Client};

const NOT_RUNNING: &str = "Plexar Vault service is not running";

fn tools() -> Value {
    json!([
        {
            "name": "list_secrets",
            "description": "List secrets in the Plexar vault (name, kind, username, url). Values are never returned. Reference a secret as pvault://NAME. Signing keys minted in the vault appear as NAME plus NAME_PASSWORD; get their public key with get_public_key.",
            "inputSchema": {"type": "object", "properties": {}, "additionalProperties": false}
        },
        {
            "name": "list_actions",
            "description": "Actions the user created in Plexar Vault. Each one uses secrets you never see. HTTP actions list their return_fields: the JSON Pointers whose values run_action returns.",
            "inputSchema": {"type": "object", "properties": {}, "additionalProperties": false}
        },
        {
            "name": "get_public_key",
            "description": "Public key of a signing key minted inside Plexar Vault (e.g. STUDIO_UPDATER_KEY for the Plexar Studio updater; the base64 value tauri.conf.json's plugins.updater.pubkey expects). Public, no approval needed. The private key and password never leave the vault; to sign, run the user's signing action.",
            "inputSchema": {"type": "object", "properties": {"name": {"type": "string", "description": "Key name, e.g. STUDIO_UPDATER_KEY."}}, "required": ["name"], "additionalProperties": false}
        },
        {
            "name": "run_action",
            "description": "Run one of the user's actions by name. You cannot run your own code with secrets; if no action fits, ask the user to create one in Plexar Vault. HTTP actions return the status and only the action's return_fields (JSON Pointer -> value) from a JSON response, never the raw body; values resembling a secret come back as [pvault:masked].",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "name": {"type": "string", "description": "Action name from list_actions."},
                    "path": {"type": "string", "description": "HTTP actions: path appended to the action's base URL, starting with /."},
                    "query": {"type": "string", "description": "HTTP actions: query string without the leading ?."},
                    "body": {"type": "string", "description": "HTTP actions that allow a body: request body."}
                },
                "required": ["name"],
                "additionalProperties": false
            }
        },
        {
            "name": "propose_action",
            "description": concat!(
                "Propose a new action to the user. Use this when no existing action fits. The user sees the full definition in Plexar Vault and approves it; you never see secret values. Ask the user to open Plexar Vault → Actions to approve. ",
                "Returns {id, status: \"pending\"}; check it with proposal_status. A proposal with the same action name replaces the older one; proposals expire after 24 h. ",
                "action is {name, description, ask_phone, run_as_user, kind}; secrets are referenced by NAME from list_secrets. kind is one of two shapes. ",
                "run_as_user (command only, no input_file): the Plexar Vault app runs it as the signed-in user, for tools in the user's profile (per-user Python, ~/.config, git config); it works only while the app is open. Default false. ",
                "Command: {\"type\": \"command\", \"program\", \"args\": [..], \"cwd\": absolute folder, \"env\": {VAR: SECRET_NAME}, \"input_file\": optional absolute path, then an arg must contain {input}}. ",
                "Http: {\"type\": \"http\", \"method\", \"base_url\" (https), \"header\", \"template\" containing {secret} once, \"secret\": SECRET_NAME, \"allow_body\": bool, \"return_fields\": [JSON Pointers]}. ",
                "Example: {\"name\": \"gh_user\", \"description\": \"GitHub user\", \"ask_phone\": false, \"kind\": {\"type\": \"http\", \"method\": \"GET\", \"base_url\": \"https://api.github.com\", \"header\": \"Authorization\", \"template\": \"Bearer {secret}\", \"secret\": \"GITHUB_TOKEN\", \"allow_body\": false, \"return_fields\": [\"/login\"]}}. ",
                "Command example kind: {\"type\": \"command\", \"program\": \"npm\", \"args\": [\"publish\"], \"cwd\": \"C:\\code\\pkg\", \"env\": {\"NODE_AUTH_TOKEN\": \"NPM_TOKEN\"}}."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "action": {"type": "object", "description": "The full action definition (see the tool description)."},
                    "reason": {"type": "string", "description": "Why you need it, shown to the user (max 300 characters)."}
                },
                "required": ["action", "reason"],
                "additionalProperties": false
            }
        },
        {
            "name": "proposal_status",
            "description": "Status of a proposal from propose_action: pending, added (the user approved; run it with run_action), denied or expired.",
            "inputSchema": {"type": "object", "properties": {"id": {"type": "string", "description": "id returned by propose_action."}}, "required": ["id"], "additionalProperties": false}
        },
        {
            "name": "propose_import",
            "description": concat!(
                "Ask the user to import secrets from a file into the vault. You send only the file path and names, never values: ",
                "`from` picks the value: a variable name reads a .env-style file (KEY=value lines); a JSON Pointer such as /google_oauth/client_secret reads that string from a JSON file; ",
                "* takes the whole file (UTF-8, at most 64 KB) and must be the only item. Use one form per request. ",
                "the user sees the list in Plexar Vault, approves once, and the app reads the file itself. Tell the user to open Plexar Vault to approve. ",
                "Naming convention for `to` (enforced): <PROJECT>_<WHAT> in capitals, digits and single underscores, at most 64 characters, ",
                "e.g. STUDIO_OPENAI_API_KEY, STUDIO_UPDATER_KEY, and STUDIO_UPDATER_KEY_PASSWORD for its password. Check list_secrets first: an existing name is replaced. ",
                "kind is one of api_key, access_token, service_token, database_url, ssh_key, login. Returns {id, status: \"pending\"}; check it with import_status. ",
                "Afterwards you may delete the plaintext file only if the user agrees."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "file": {"type": "string", "description": "Absolute path of the file (.env-style, JSON, or any text file with *)."},
                    "items": {"type": "array", "description": "What to import.", "items": {
                        "type": "object",
                        "properties": {
                            "from": {"type": "string", "description": "Variable name (KEY=value file), JSON Pointer starting with / (JSON file), or * for the whole file."},
                            "to": {"type": "string", "description": "Vault name, following the naming convention."},
                            "kind": {"type": "string", "enum": ["api_key", "access_token", "service_token", "database_url", "ssh_key", "login"]}
                        },
                        "required": ["from", "to", "kind"], "additionalProperties": false
                    }},
                    "reason": {"type": "string", "description": "Why, shown to the user (max 300 characters)."}
                },
                "required": ["file", "items", "reason"],
                "additionalProperties": false
            }
        },
        {
            "name": "import_status",
            "description": "Status of a propose_import request: pending, imported (with count), denied or expired.",
            "inputSchema": {"type": "object", "properties": {"id": {"type": "string", "description": "id returned by propose_import."}}, "required": ["id"], "additionalProperties": false}
        }
    ])
}

fn call_tool(params: &Value) -> anyhow::Result<String> {
    let args = &params["arguments"];
    let (op, a) = match params["name"].as_str() {
        Some(op @ ("list_secrets" | "list_actions")) => (op, json!({})),
        Some("get_public_key") => {
            let name = args["name"].as_str().ok_or_else(|| anyhow::anyhow!("name must be a string"))?;
            ("get_public_key", json!({"name": name}))
        }
        Some("run_action") => {
            let name = args["name"].as_str().ok_or_else(|| anyhow::anyhow!("name must be a string"))?;
            let mut a = json!({"name": name});
            for k in ["path", "query", "body"] {
                match &args[k] {
                    Value::Null => {}
                    Value::String(_) => a[k] = args[k].clone(),
                    _ => anyhow::bail!("{k} must be a string"),
                }
            }
            ("run_action", a)
        }
        Some("propose_action") => {
            anyhow::ensure!(args["action"].is_object(), "action must be an object");
            let reason = args["reason"].as_str().ok_or_else(|| anyhow::anyhow!("reason must be a string"))?;
            ("action_propose", json!({"action": args["action"], "reason": reason}))
        }
        Some("proposal_status") => {
            let id = args["id"].as_str().ok_or_else(|| anyhow::anyhow!("id must be a string"))?;
            ("action_proposal_status", json!({"id": id}))
        }
        Some("propose_import") => {
            let file = args["file"].as_str().ok_or_else(|| anyhow::anyhow!("file must be a string"))?;
            anyhow::ensure!(args["items"].is_array(), "items must be an array");
            let reason = args["reason"].as_str().ok_or_else(|| anyhow::anyhow!("reason must be a string"))?;
            ("import_propose", json!({"file": file, "items": args["items"], "reason": reason}))
        }
        Some("import_status") => {
            let id = args["id"].as_str().ok_or_else(|| anyhow::anyhow!("id must be a string"))?;
            ("import_proposal_status", json!({"id": id}))
        }
        _ => anyhow::bail!("unknown tool"),
    };
    // connect per call: the service may be restarted between calls
    let mut c = Client::connect(&pipe_name()).map(Client::identify).map_err(|_| anyhow::anyhow!(NOT_RUNNING))?;
    let v = c.call(op, a, None).map_err(|e| anyhow::anyhow!(e))?;
    Ok(v.to_string())
}

fn handle(msg: &Value) -> Option<Value> {
    let id = msg.get("id")?.clone(); // notifications get no response
    let result = match msg["method"].as_str().unwrap_or("") {
        "initialize" => json!({
            "protocolVersion": "2025-06-18",
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "plexar-vault", "version": env!("CARGO_PKG_VERSION")}
        }),
        "ping" => json!({}),
        "tools/list" => json!({"tools": tools()}),
        "tools/call" => match call_tool(&msg["params"]) {
            Ok(text) => json!({"content": [{"type": "text", "text": text}], "isError": false}),
            Err(e) => json!({"content": [{"type": "text", "text": e.to_string()}], "isError": true}),
        },
        _ => return Some(json!({"jsonrpc": "2.0", "id": id, "error": {"code": -32601, "message": "method not found"}})),
    };
    Some(json!({"jsonrpc": "2.0", "id": id, "result": result}))
}

fn main() -> anyhow::Result<()> {
    let mut stdout = std::io::stdout().lock();
    for line in std::io::stdin().lock().lines() {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        let reply = match serde_json::from_str::<Value>(&line) {
            Ok(msg) => handle(&msg),
            Err(_) => Some(json!({"jsonrpc": "2.0", "id": null, "error": {"code": -32700, "message": "parse error"}})),
        };
        if let Some(reply) = reply {
            writeln!(stdout, "{}", reply)?;
            stdout.flush()?;
        }
    }
    Ok(())
}
