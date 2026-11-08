//! Takes the `join` example's node off the tailnet for good: its key is expired at control
//! (which deletes the ephemeral device at once) and the key file is removed.
//!
//!     cargo run -p mondenkind-tailnet --example leave

use mondenkind_tailnet::{NodeConfig, Tailnet, TailscaleRs};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "info,mondenkind_tailnet=debug".into()),
        )
        .init();
    let config = NodeConfig {
        hostname: std::env::var("TS_HOSTNAME").unwrap_or_else(|_| "env-spike".to_owned()),
        tags: vec![],
        ephemeral: true,
        key_file: std::env::var("TS_KEY_FILE")
            .unwrap_or_else(|_| "spike-keys.json".to_owned())
            .into(),
        control_url: None,
        udp_port: None,
        static_endpoints: Vec::new(),
    };
    TailscaleRs.leave(&config).await?;
    println!("left the tailnet; {} is gone", config.key_file.display());
    Ok(())
}
