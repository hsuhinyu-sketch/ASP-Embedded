use super::*;
use serde_json::{Value, json};

fn event(value: Value) -> Bytes {
	Bytes::from(format!("data: {value}\n\n"))
}

async fn inspect(chunks: Vec<Bytes>, threshold: usize) -> (String, Vec<String>) {
	let windows = Arc::new(Mutex::new(Vec::new()));
	let stream = futures_util::stream::iter(
		chunks
			.into_iter()
			.map(|b| Ok::<_, std::io::Error>(Frame::data(b))),
	);
	let guard = GuardedSseBody::with_threshold(
		StreamBody::new(stream),
		vec![Box::new(PatternGuard(windows.clone()))],
		4096,
		None::<()>,
		threshold,
	);
	let out = guard.collect().await.unwrap().to_bytes();
	let seen = windows.lock().unwrap().clone();
	(String::from_utf8(out.to_vec()).unwrap(), seen)
}

fn choice(index: u64, text: &str) -> Bytes {
	event(json!({"choices":[{"index":index,"delta":{"content":text}}]}))
}

fn tool(index: u64, text: &str) -> Bytes {
	event(json!({"choices":[{"index":0,"delta":{"tool_calls":[
		{"index":index,"function":{"arguments":text}}
	]}}]}))
}

#[tokio::test]
async fn distinct_answers_and_tool_slots_never_form_a_match() {
	for parts in [
		vec![choice(0, "sec"), choice(1, "ret")],
		vec![tool(0, "sec"), tool(1, "ret")],
		vec![choice(0, "sec"), tool(0, "ret")],
		vec![
			choice(0, "sec"),
			event(json!({"choices":[{"delta":{"refusal":"ret"}}]})),
		],
		vec![
			choice(0, "sec"),
			event(json!({"choices":[{"delta":{"reasoning_content":"ret"}}]})),
		],
	] {
		for threshold in [1, 1024] {
			let (out, seen) = inspect(parts.clone(), threshold).await;
			assert!(!out.contains("guardrail_intervention"), "{seen:?}");
			assert_eq!(out.as_bytes(), parts.concat());
			assert_eq!(seen.len(), 2);
		}
	}
}

#[tokio::test]
async fn interleaved_deltas_retain_each_independent_overlap() {
	for make in [choice, tool] {
		for threshold in [1, 1024] {
			let (out, seen) = inspect(
				vec![make(0, "sec"), make(1, "other"), make(0, "ret")],
				threshold,
			)
			.await;
			assert!(out.contains("guardrail_intervention"), "{seen:?}");
			assert!(seen.iter().any(|s| s == "secret"));
			assert!(!out.contains("ret"));
		}
	}
}

#[tokio::test]
async fn responses_snapshot_is_not_an_extra_delta() {
	let parts = vec![
		event(
			json!({"type":"response.output_text.delta","output_index":0,"content_index":0,"delta":"hello"}),
		),
		event(
			json!({"type":"response.output_text.done","output_index":0,"content_index":0,"text":"hello"}),
		),
		event(
			json!({"type":"response.completed","response":{"output":[{"type":"message","content":[{"type":"output_text","text":"hello"}]}]}}),
		),
	];
	let (out, seen) = inspect(parts.clone(), 1024).await;
	assert_eq!(seen, vec!["hello"]);
	assert_eq!(out.as_bytes(), parts.concat());
}

#[tokio::test]
async fn done_and_finished_choices_reject_more_business_content() {
	let done = Bytes::from_static(b"data: [DONE]\n\n");
	let finished = event(json!({"choices":[{"index":0,"delta":{},"finish_reason":"stop"}]}));
	for parts in [
		vec![finished.clone(), choice(0, "late")],
		vec![done.clone(), choice(1, "late")],
		vec![done.clone(), done],
	] {
		let (out, _) = inspect(parts, 1024).await;
		assert_eq!(out.matches("guardrail_intervention").count(), 1);
		assert!(!out.contains("late"));
	}
	let good = vec![finished, choice(1, "other")];
	assert_eq!(
		inspect(good.clone(), 1024).await.0.as_bytes(),
		good.concat()
	);
}

#[tokio::test]
async fn every_transport_cut_preserves_utf8_multiline_events_and_window_order() {
	let wire = Bytes::from_static(
		concat!(
			": heartbeat\r\n\r\n",
			"data: {\"choices\":[\r\n",
			"data: {\"index\":0,\"delta\":{\"content\":\"中文🌍\"}}]}\r\n\r\n",
			"data: {\"choices\":[{\"index\":1,\"delta\":{\"content\":\"safe\"}}]}\n\n",
			"data: [DONE]\n\n"
		)
		.as_bytes(),
	);
	let expected = inspect(vec![wire.clone()], 1).await;
	assert_eq!(expected.1, ["中文🌍", "safe"]);
	assert!(expected.0.ends_with("data: [DONE]\n\n"));
	for cut in 1..wire.len() {
		assert_eq!(
			inspect(vec![wire.slice(..cut), wire.slice(cut..)], 1).await,
			expected,
			"cut {cut}"
		);
	}
	let bytes = (0..wire.len()).map(|i| wire.slice(i..i + 1)).collect();
	assert_eq!(inspect(bytes, 1).await, expected);
}

#[tokio::test]
async fn coalesced_transport_larger_than_one_window_has_the_same_disclosure() {
	let parts = vec![choice(0, "hello"); 100];
	let together = Bytes::from(parts.concat());
	assert!(together.len() > 4096);
	let split = inspect(parts, 1).await;
	assert_eq!(split.0.as_bytes(), together.as_ref());
	assert_eq!(inspect(vec![together], 1).await, split);
}

#[tokio::test]
async fn a_multi_choice_event_is_released_atomically() {
	let frame = event(json!({"choices":[
		{"index":0,"delta":{"content":"visible"}},
		{"index":1,"delta":{"content":"secret"}}
	]}));
	let (out, seen) = inspect(vec![frame], 1).await;
	assert_eq!(seen, ["visible", "secret"]);
	assert!(out.contains("guardrail_intervention"));
	assert!(!out.contains("visible") && !out.contains("secret"));
}

#[tokio::test]
async fn interleaved_blocks_and_response_items_preserve_argument_ownership() {
	for dialect in 0..3 {
		let make = |i, s| {
			event(match dialect {
				0 => {
					json!({"type":"content_block_delta","index":i,"delta":{"type":"input_json_delta","partial_json":s}})
				},
				1 => {
					json!({"type":"response.function_call_arguments.delta","output_index":i,"item_id":format!("id-{i}"),"delta":s})
				},
				_ => {
					json!({"type":"response.output_text.delta","output_index":1,"content_index":i,"delta":s})
				},
			})
		};
		let (out, seen) = inspect(vec![make(0, "sec"), make(1, "other"), make(0, "ret")], 1).await;
		assert_eq!(seen, ["sec", "other", "secret"]);
		assert!(out.contains("guardrail_intervention"));
		assert!(!out.contains("ret"));
		let (out, seen) = inspect(vec![make(0, "sec"), make(1, "ret")], 1024).await;
		assert_eq!(seen, ["sec", "ret"]);
		assert!(!out.contains("guardrail_intervention"));
	}
}

#[tokio::test]
async fn revised_snapshot_is_checked_and_a_closed_lane_cannot_resume() {
	let start = event(
		json!({"type":"response.output_text.delta","output_index":0,"item_id":"one","content_index":0,"delta":"early"}),
	);
	let done = event(
		json!({"type":"response.output_text.done","output_index":0,"item_id":"one","content_index":0,"text":"early"}),
	);
	for events in [
		vec![
			start.clone(),
			event(
				json!({"type":"response.output_text.done","output_index":0,"content_index":0,"text":"secret"}),
			),
		],
		vec![start.clone(), done, start.clone()],
		vec![
			start.clone(),
			event(
				json!({"type":"response.output_text.delta","item_id":"different","output_index":0,"content_index":0,"delta":"late"}),
			),
		],
		vec![
			start,
			event(
				json!({"type":"response.completed","response":{"output":[{"id":"different","type":"message","content":[]}]}}),
			),
		],
	] {
		let (out, _) = inspect(events, 1024).await;
		assert!(out.contains("guardrail_intervention"), "{out}");
		assert!(!out.contains("early") && !out.contains("secret"));
	}
}

#[tokio::test]
async fn ambiguous_slot_and_malformed_event_are_not_released() {
	let mut bad = choice(0, "bad").to_vec();
	let cut = bad.iter().position(|v| *v == b'b').unwrap();
	bad[cut] = 0xff;
	for frame in [
		Bytes::from(bad),
		Bytes::from_static(b"data: {malformed}\n\n"),
		event(json!({"choices":[{"index":-1,"delta":{"content":"x"}}]})),
		event(json!({"choices":[{"index":0,"delta":{}},{"index":0,"delta":{}}]})),
		event(json!({"choices":[{"delta":{}},{"delta":{}}]})),
		event(json!({"choices":[{"delta":{"tool_calls":[{"index":0},{"index":0}]}}]})),
		event(json!({"choices":[{"delta":{"tool_calls":[{"function":{"arguments":42}}]}}]})),
	] {
		let (out, seen) = inspect(vec![frame.clone()], 1).await;
		assert!(out.contains("guardrail_intervention"), "{frame:?}");
		assert!(seen.is_empty());
	}
}

#[tokio::test]
async fn completed_message_and_reused_block_start_new_content() {
	let parts = vec![
		event(
			json!({"type":"content_block_start","index":0,"content_block":{"type":"text","text":"sec"}}),
		),
		event(json!({"type":"content_block_stop","index":0})),
		event(
			json!({"type":"content_block_start","index":0,"content_block":{"type":"text","text":"ret"}}),
		),
		event(json!({"type":"message_stop"})),
		event(json!({"type":"message_start","message":{"type":"message","content":[]}})),
		event(
			json!({"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"fresh"}}),
		),
	];
	let (out, mut seen) = inspect(parts.clone(), 1024).await;
	seen.sort();
	assert_eq!(seen, ["fresh", "ret", "sec"]);
	assert_eq!(out.as_bytes(), parts.concat());
}

#[tokio::test]
async fn tracked_blocks_bound_survives_evaluations_and_counts_tools_separately() {
	for (i, blocked) in [(0, false), (1, true)] {
		let source = futures_util::stream::iter(
			[tool(0, "a"), tool(i, "b")].map(|x| Ok::<_, std::io::Error>(Frame::data(x))),
		);
		let body = GuardedSseBody::with_threshold(StreamBody::new(source), vec![], 4096, None::<()>, 1)
			.with_tracked_blocks(std::num::NonZeroUsize::new(1).unwrap());
		let out = body.collect().await.unwrap().to_bytes();
		assert_eq!(
			String::from_utf8_lossy(&out).contains("guardrail_intervention"),
			blocked
		);
	}
}

#[tokio::test]
async fn trailers_follow_checked_data_and_are_dropped_on_rejection() {
	for (text, blocked) in [("safe", false), ("secret", true)] {
		let source = futures_util::stream::iter(
			[
				Frame::data(choice(0, text)),
				Frame::trailers(http::HeaderMap::new()),
			]
			.map(Ok::<_, std::io::Error>),
		);
		let mut body = GuardedSseBody::new(
			StreamBody::new(source),
			vec![Box::new(PatternGuard(Default::default()))],
			4096,
			None::<()>,
		);
		let first = body.frame().await.unwrap().unwrap().into_data().unwrap();
		assert_eq!(
			String::from_utf8_lossy(&first).contains("guardrail_intervention"),
			blocked
		);
		if !blocked {
			assert!(body.frame().await.unwrap().unwrap().is_trailers());
		}
		assert!(body.frame().await.is_none());
	}
}
