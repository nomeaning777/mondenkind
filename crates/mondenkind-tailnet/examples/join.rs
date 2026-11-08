//! Joins a real tailnet as `env-spike` and echoes on port 2222, to see the backend work.
//!
//! Needs `TS_TAILNET`, `TS_OAUTH_CLIENT_ID` and `TS_OAUTH_CLIENT_SECRET` (an OAuth client
//! with the `auth_keys` and `devices:core:read` scopes, allowed to tag
//! `tag:mondenkind-env`). Keys are kept in `TS_KEY_FILE` (default `./spike-keys.json`).
//!
//!     cargo run -p mondenkind-tailnet --example join
//!
//! Then, from another device on the tailnet: `nc env-spike 2222`.

use std::sync::Arc;

use mondenkind_tailnet::{Api, Node, NodeConfig, Tailnet, TailscaleRs};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "info,ts_control=warn,ts_runtime=warn".into()),
        )
        .init();
    let var = |name: &str| std::env::var(name).map_err(|_| format!("{name} is not set"));
    let api = Arc::new(Api::new(
        var("TS_TAILNET")?,
        var("TS_OAUTH_CLIENT_ID")?,
        var("TS_OAUTH_CLIENT_SECRET")?,
    )?);
    let tag = std::env::var("TS_TAG").unwrap_or_else(|_| "tag:mondenkind-env".to_owned());
    let config = NodeConfig {
        hostname: std::env::var("TS_HOSTNAME").unwrap_or_else(|_| "env-spike".to_owned()),
        tags: vec![tag.clone()],
        ephemeral: true,
        key_file: std::env::var("TS_KEY_FILE")
            .unwrap_or_else(|_| "spike-keys.json".to_owned())
            .into(),
        control_url: None,
        udp_port: None,
        static_endpoints: Vec::new(),
    };

    let tailnet = TailscaleRs;
    let started = std::time::Instant::now();
    let node: Arc<dyn Node> = match tailnet.join(config.clone(), None).await {
        Ok(node) => {
            println!("joined with the saved keys, no auth key needed");
            node
        }
        Err(mondenkind_tailnet::TailnetError::NotAuthorized(url)) => {
            println!("not authorized ({url}); minting an auth key");
            let key = api
                .create_auth_key(&[tag], true, "mondenkind spike")
                .await?;
            tailnet.join(config, Some(key)).await?
        }
        Err(error) => return Err(error.into()),
    };
    let (v4, v6) = node.addresses().await?;
    println!(
        "node {} up in {:?}: {v4} {v6}",
        node.hostname(),
        started.elapsed()
    );

    let listener = node.listen(2222).await?;
    println!(
        "echoing on {}:2222; connect from another device (Ctrl-C to leave)",
        node.hostname()
    );
    loop {
        tokio::select! {
            accepted = listener.accept() => {
                let (mut stream, from) = accepted?;
                let who = match api.device_at(from.ip()).await {
                    Ok(Some(device)) => format!("{} ({})", device.user, device.hostname),
                    Ok(None) => "unknown device".to_owned(),
                    Err(error) => format!("lookup failed: {error}"),
                };
                let peer = node.peer(from.ip()).await?.map(|p| p.hostname);
                println!("connection from {from}: {who}; node sees {peer:?}");
                tokio::spawn(async move {
                    let greeting = format!("hello {who}, this is {}\n", "env-spike");
                    let _ = stream.write_all(greeting.as_bytes()).await;
                    let mut buffer = [0; 1024];
                    while let Ok(n) = stream.read(&mut buffer).await {
                        if n == 0 || stream.write_all(&buffer[..n]).await.is_err() {
                            break;
                        }
                    }
                });
            }
            _ = tokio::signal::ctrl_c() => {
                println!("leaving");
                node.shutdown().await;
                return Ok(());
            }
        }
    }
}
