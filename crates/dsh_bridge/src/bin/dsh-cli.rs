//! `dsh-cli`: a minimal command-line client over the Rust core.
//!
//! Usage:
//!   dsh-cli --origin http://127.0.0.1:8080 --token <token> list
//!   dsh-cli --origin http://127.0.0.1:8080 --token <token> prompt <session-id> <text...>
//!
//! The token comes from the `DSH_TOKEN` environment variable when `--token`
//! is omitted.

use dsh_bridge::api::{connect_local, list_sessions, prompt};
use std::env;

#[tokio::main]
async fn main() {
    let args: Vec<String> = env::args().collect();
    let mut origin: Option<String> = None;
    let mut token: Option<String> = env::var("DSH_TOKEN").ok();
    let mut rest: Vec<String> = Vec::new();
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--origin" => {
                origin = Some(args.get(i + 1).cloned().unwrap_or_default());
                i += 2;
            }
            "--token" => {
                token = args.get(i + 1).cloned();
                i += 2;
            }
            other => {
                rest.push(other.to_string());
                i += 1;
            }
        }
    }
    let Some(origin) = origin else {
        eprintln!("usage: dsh-cli --origin <url> [--token <token>] <list|prompt> [session-id text...]");
        std::process::exit(2);
    };
    let Some(token) = token else {
        eprintln!("missing --token or DSH_TOKEN");
        std::process::exit(2);
    };
    let client = match connect_local(&origin, &token) {
        Ok(client) => client,
        Err(error) => {
            eprintln!("connect failed: {error}");
            std::process::exit(1);
        }
    };
    match rest.first().map(String::as_str) {
        Some("list") => match list_sessions(&client).await {
            Ok(value) => println!("{value}"),
            Err(error) => {
                eprintln!("list failed: {error}");
                std::process::exit(1);
            }
        },
        Some("prompt") => {
            let Some(session_id) = rest.get(1) else {
                eprintln!("prompt needs <session-id> <text...>");
                std::process::exit(2);
            };
            let text = rest[2..].join(" ");
            match prompt(&client, session_id, &text).await {
                Ok(request_id) => println!("{request_id}"),
                Err(error) => {
                    eprintln!("prompt failed: {error}");
                    std::process::exit(1);
                }
            }
        }
        _ => {
            eprintln!("usage: dsh-cli --origin <url> [--token <token>] <list|prompt> [session-id text...]");
            std::process::exit(2);
        }
    }
}
