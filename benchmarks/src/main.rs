use axum::{
	Json, Router,
	http::{StatusCode, Uri},
	response::{IntoResponse, Response},
};
use serde_json::{Value, json};
use std::{
	io::stdin,
	sync::Arc,
	time::{Duration, Instant},
};
async fn mock(uri: Uri, Json(v): Json<Value>) -> Response {
	let p = uri.path();
	static EMBED: std::sync::Once = std::sync::Once::new();
	static QUERY: std::sync::Once = std::sync::Once::new();
	if p == "/embeddings" {
		EMBED.call_once(|| std::fs::write("embed.json", v.to_string()).unwrap());
	}
	if p.contains("/points") {
		QUERY.call_once(|| std::fs::write("query.json", json!([p, v]).to_string()).unwrap());
	}
	let result = if p.ends_with("/chat/completions") {
		let m = v["model"].as_str().unwrap();
		if m == "cloud" && std::path::Path::new("fault").exists() {
			return (
				StatusCode::SERVICE_UNAVAILABLE,
				Json(json!({"error":{"message":"temporary","type":"server_error"}})),
			)
				.into_response();
		}
		if v["stream"] == true {
			let chunk = |delta: Value, finish: Value| json!({"id":"chatcmpl-test","object":"chat.completion.chunk","created":1,"model":m,"choices":[{"index":0,"delta":delta,"finish_reason":finish}]});
			return (
				[("content-type", "text/event-stream")],
				format!(
					"data: {}\n\ndata: {}\n\ndata: [DONE]\n\n",
					chunk(json!({"role":"assistant","content":"hello"}), Value::Null),
					chunk(json!({}), json!("stop"))
				),
			)
				.into_response();
		}
		json!({"id":"chatcmpl-test","object":"chat.completion","created":1,"model":m,"choices":[{"index":0,"message":{"role":"assistant","content":m},"finish_reason":"stop"}]})
	} else if p == "/embeddings" {
		json!({"data":[{"embedding":[0.5,0.2]}]})
	} else if p.contains("/points") {
		json!({"result":{"points":[]}})
	} else {
		let result = match v["method"].as_str().unwrap_or("") {
			"initialize" => {
				json!({"protocolVersion":v["params"]["protocolVersion"],"serverInfo":{"name":"bench","version":"1"},"capabilities":{"tools":{}}})
			},
			"tools/list" => {
				json!({"tools":[{"name":"echo","description":"echo","inputSchema":{"type":"object","properties":{}}}]})
			},
			"tools/call" => json!({"content":[{"type":"text","text":"hello"}]}),
			"message/send" => {
				json!({"kind":"message","role":"agent","messageId":"reply","parts":[{"kind":"text","text":"hello"}]})
			},
			_ => return StatusCode::ACCEPTED.into_response(),
		};
		json!({"jsonrpc":"2.0","id":v["id"],"result":result})
	};
	Json(result).into_response()
}
async fn single(
	c: &reqwest::Client,
	v: &Value,
	i: u64,
) -> Result<(u16, u64, u64, bool), reqwest::Error> {
	let mut body = v["body"].clone();
	if body.get("id").is_some() {
		body["id"] = i.into()
	}
	let mut req = c
		.post(v["url"].as_str().unwrap())
		.header("content-type", "application/json")
		.bearer_auth(v["token"].as_str().unwrap())
		.body(body.to_string());
	if let Some(s) = v["session"].as_str() {
		req = req
			.header("accept", "application/json, text/event-stream")
			.header("mcp-protocol-version", "2025-11-25")
			.header("mcp-session-id", s)
	}
	let start = Instant::now();
	let mut r = req.send().await?;
	if let Some(url) = v["query_url"].as_str() {
		let status = r.status();
		let bytes = r.bytes().await?;
		if status != 200 || !bytes.windows(9).any(|w| w == b"embedding") {
			return Ok((status.as_u16(), start.elapsed().as_nanos() as u64, 0, false));
		}
		r = c
			.post(url)
			.header("content-type", "application/json")
			.body(v["query"].to_string())
			.send()
			.await?;
	}
	let mut buf = Vec::new();
	let mut first = 0;
	while let Some(b) = r.chunk().await? {
		buf.extend_from_slice(&b);
		if body["stream"] == true && first == 0 && buf.windows(5).any(|s| s == b"hello") {
			first = start.elapsed().as_nanos() as u64
		}
	}
	let ns = start.elapsed().as_nanos() as u64;
	let s = String::from_utf8_lossy(&buf);
	let ok = r.status() == 200
		&& s.contains(v["marker"].as_str().unwrap())
		&& !s.contains("\"error\":")
		&& (body["stream"] != true || (first > 0 && s.contains("[DONE]")));
	if !ok && i == 0 {
		eprintln!(
			"{} {:?}",
			r.status(),
			s.chars().take(250).collect::<String>()
		)
	}
	Ok((r.status().as_u16(), ns, first, ok))
}
#[tokio::main(worker_threads = 4)]
async fn main() {
	if std::env::args().len() > 1 {
		let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
		println!("{}", l.local_addr().unwrap().port());
		axum::serve(l, Router::new().fallback(axum::routing::post(mock)))
			.await
			.unwrap();
		return;
	}
	let v: Arc<Value> = Arc::new(serde_json::from_reader(stdin()).unwrap());
	let c = reqwest::Client::builder()
		.no_proxy()
		.timeout(Duration::from_secs(5))
		.build()
		.unwrap();
	let n = v["c"].as_u64().unwrap();
	if let Some(seconds) = v["duration"].as_u64() {
		let start = Instant::now();
		let mut jobs = vec![];
		for j in 0..n {
			let v = v.clone();
			let c = c.clone();
			jobs.push(tokio::spawn(async move {
				let mut bins = vec![[0u64; 2]; seconds as usize];
				let mut i = j;
				while let Some(bin) = bins.get_mut(start.elapsed().as_secs() as usize) {
					let ok = single(&c, &v, i).await.is_ok_and(|r| r.3);
					bin[usize::from(ok)] += 1;
					i += n;
				}
				bins
			}));
		}
		for job in jobs {
			println!("{}", json!(job.await.unwrap()))
		}
		return;
	}
	let ticks = || {
		let path = format!("/proc/{}/stat", v["pid"].as_u64().unwrap());
		std::fs::read_to_string(path)
			.unwrap()
			.split_whitespace()
			.skip(13)
			.take(2)
			.map(|x| x.parse::<u64>().unwrap())
			.sum::<u64>()
	};
	let mut count = 0u64;
	for k in ["warm", "samples"] {
		let before = ticks();
		let start = Instant::now();
		let mut jobs = vec![];
		for j in 0..n {
			let c = c.clone();
			let v = v.clone();
			jobs.push(tokio::spawn(async move {
				let mut rows = vec![];
				for i in 0..v[k].as_u64().unwrap() {
					let t = Instant::now();
					rows.push(
						single(&c, &v, count + i * n + j)
							.await
							.unwrap_or_else(|_| (0, t.elapsed().as_nanos() as u64, 0, false)),
					);
				}
				rows
			}))
		}
		let mut rows = vec![];
		for job in jobs {
			rows.extend(job.await.unwrap())
		}
		count += rows.len() as u64;
		println!(
			"{}",
			json!({"phase":k,"seconds":start.elapsed().as_secs_f64(),"ticks":[before,ticks()],"rows":rows})
		);
	}
}
