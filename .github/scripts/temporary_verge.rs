use std::time::Duration;
#[tokio::main]
async fn main() {
 let proxy=std::env::args().nth(1).unwrap();
 let client=reqwest::Client::builder().use_rustls_tls().http1_only().user_agent("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/122.0.0.0 Safari/537.36").danger_accept_invalid_certs(true).danger_accept_invalid_hostnames(true).tcp_keepalive(Duration::from_secs(60)).cookie_store(true).proxy(reqwest::Proxy::all(proxy).unwrap()).build().unwrap();
 let mut a=Vec::new();for name in ["哔哩哔哩大陆","哔哩哔哩港澳台","ChatGPT Web","Claude","Bahamut Anime","Netflix","Disney+","YouTube Premium","Spotify","TikTok"] {if let Ok(x)=clash_verge_media_unlock::check_media_unlock_item(&client,name).await {a.push(x)}}
 println!("{}",serde_json::to_string(&a).unwrap());
}
