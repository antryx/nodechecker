// Adapter invokes upstream public check_media_unlock_item without timing tests.
use std::{net::{IpAddr, Ipv4Addr, SocketAddr}, sync::Arc, time::Duration};
use clash_verge_media_unlock::{check_media_unlock_item, default_unlock_items};
use reqwest::{Client, Proxy};
use serde_json::{json, Value};
use tokio::{sync::Semaphore, task::JoinSet};

fn key(name: &str) -> Option<&'static str> {
    match name {
        "哔哩哔哩大陆" => Some("bilibili_cn"), "哔哩哔哩港澳台" => Some("bilibili_hkmctw"),
        "ChatGPT Web" => Some("chatgpt"), "Claude" => Some("claude"), "Gemini" => Some("gemini"),
        "Muse AI" => Some("muse"), "YouTube Premium" => Some("youtube"),
        "Bahamut Anime" => Some("bahamut"), "Disney+" => Some("disney"),
        "Prime Video" => Some("prime_video"), "Spotify" => Some("spotify"), "TikTok" => Some("tiktok"),
        _ => None,
    }
}
fn status(s: &str) -> &'static str {
    match s {
        "Yes" => "yes", "No" => "no", "Soon" => "soon", "Risky" => "risky",
        "Unsupported Country/Region" => "unsupported",
        _ if s.starts_with("No (") => "no",
        _ if s.starts_with("Failed") => "failed",
        _ => "other",
    }
}
#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let arg=std::env::args().nth(1).ok_or("missing proxy")?;
    let addr:SocketAddr=arg.parse()?;
    if addr.ip()!=IpAddr::V4(Ipv4Addr::LOCALHOST) || addr.port()==0 {return Err("invalid proxy".into())}
    let client=Client::builder().use_rustls_tls().http1_only()
        .user_agent("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/122.0.0.0 Safari/537.36")
        .danger_accept_invalid_certs(true).danger_accept_invalid_hostnames(true)
        .tcp_keepalive(Duration::from_secs(60)).cookie_store(true).no_proxy()
        .proxy(Proxy::all(format!("http://{addr}"))?).build()?;
    let items=default_unlock_items();
    if items.len()!=13 || items.iter().filter(|i|i.name=="Netflix").count()!=1 {return Err("unexpected upstream inventory".into())}
    let permits=Arc::new(Semaphore::new(4));let mut tasks=JoinSet::new();
    for item in items.into_iter().filter(|i|i.name!="Netflix") {
        let label=key(&item.name).ok_or("unexpected item")?;let c=client.clone();let p=permits.clone();
        tasks.spawn(async move {
            let _guard=p.acquire_owned().await.expect("semaphore open");
            let result=check_media_unlock_item(&c,&item.name).await.expect("known provider");
            let state=status(&result.status);
            let region=result.region.as_deref().map(|s|s.chars().filter(|c|c.is_ascii_uppercase()).collect::<String>())
                .filter(|s|(2..=3).contains(&s.len()));
            eprintln!("CHECK provider={label} status={state}");
            json!({"provider":label,"status":state,"region":region})
        });
    }
    let mut out:Vec<Value>=Vec::new();while let Some(next)=tasks.join_next().await {out.push(next?)}
    if out.len()!=12 {return Err("incomplete probe".into())}
    out.sort_by(|a,b|a["provider"].as_str().cmp(&b["provider"].as_str()));
    println!("{}",serde_json::to_string(&out)?);Ok(())
}
