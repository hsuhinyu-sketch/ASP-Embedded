//! The two consumers have different policy and timeout semantics. Their shared
//! built-ins must still report identical byte ranges for these common inputs.
use regex::Regex;
use security_pii_patterns::{EMAIL, PHONE, Recognizer, Structured, native_match, native_pattern};

#[test]
fn guard_and_native_agree_on_common_ranges() {
	let cases: &[(&str, &str, &dyn Recognizer, &str)] = &[
		(
			"EMAIL_ADDRESS",
			"联系 qa@example.org.]",
			&*EMAIL,
			"qa@example.org",
		),
		("IP_ADDRESS", "地址 192.0.2.1.", &Structured, "192.0.2.1"),
		("PHONE_NUMBER", "电话 13800138000。", &PHONE, "13800138000"),
		(
			"CREDIT_CARD",
			"卡 4111 1111 1111 1111",
			&Structured,
			"4111 1111 1111 1111",
		),
		(
			"VIN",
			"车 1M8GDM9AXKP042788!",
			&Structured,
			"1M8GDM9AXKP042788",
		),
	];
	for &(kind, text, detector, expected) in cases {
		let re = Regex::new(native_pattern(kind).unwrap()).unwrap();
		let native: Vec<_> = re
			.find_iter(text)
			.filter_map(|m| native_match(kind, text, m.range()).map(|end| m.start()..end))
			.collect();
		let guard: Vec<_> = detector
			.recognize(text)
			.into_iter()
			.map(|hit| {
				assert_eq!(hit.entity_type, kind);
				hit.start..hit.end
			})
			.collect();
		assert_eq!(native, guard);
		assert_eq!(native.len(), 1);
		assert_eq!(&text[native[0].clone()], expected);
	}
}

#[test]
fn custom_patterns_keep_their_own_boundaries() {
	assert!(native_pattern("LOCAL_ID").is_none());
	assert_eq!(native_match("LOCAL_ID", "x123y", 1..4), Some(4));
	assert_eq!(native_match("LOCAL_ID", "中文", 0..1), None);
}
