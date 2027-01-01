//! Shared format validation. Identifies candidates, never authenticates credentials.
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use regex::Regex;
use std::{net::IpAddr, sync::LazyLock};
pub const IP: &str = r"[0-9A-Fa-f:.]+";
pub const EMAIL: &str = r"[A-Za-z0-9_.+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,63}";
pub const CARD: &str = r"[234568](?:[ -]?[0-9]){12,18}";
pub const PHONE: &str = r"\+?[1-9][0-9]{7,14}|\+?[0-9]{1,3}[ -]?\(?[0-9]{2,4}\)?[ -]?[0-9]{3,4}[ -]?[0-9]{3,4}|\(?[0-9]{3}\)?[ -]?[0-9]{3}[ -]?[0-9]{4}";
pub const EXTRA: &[(&str, &str)] = &[
	("CN_ID", r"[1-9][0-9]{16}[0-9Xx]"),
	(
		"PLATE",
		r"[京津沪渝冀豫云辽黑湘皖鲁新苏浙赣鄂桂甘晋蒙陕吉闽贵粤青藏川宁琼][A-HJ-NP-Z](?:[DF][A-HJ-NP-Z0-9][0-9]{4}|[0-9]{5}[DF]|[A-HJ-NP-Z0-9]{5})",
	),
	("VIN", r"[A-HJ-NPR-Z0-9]{17}"),
	("SK", r"sk-[A-Za-z0-9_-]{20,256}"),
	("GHP", r"ghp_[a-zA-Z0-9]{36}"),
	("AKIA", r"AKIA[0-9A-Z]{16}"),
	(
		"JWT",
		r"eyJ[A-Za-z0-9_-]{5,2045}\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+",
	),
	(
		"PEM",
		r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----\s+[A-Za-z0-9+/=_\s-]+?\s+-----END (?:[A-Z0-9]+ )*PRIVATE KEY-----",
	),
	(
		"DSN",
		r#"(?i)(?:mysql|postgres(?:ql)?|mongodb(?:\+srv)?|redis(?:s)?)://[^\s/@:]*:[^\s/@]+@[a-z0-9.\[\]-]+(?::[0-9]+)?(?:[/?][^\s"'<>，。；）】]*)?"#,
	),
	("CREDIT_CARD", CARD),
];
fn card(v: &str) -> bool {
	let d: Vec<_> = v
		.bytes()
		.filter(u8::is_ascii_digit)
		.map(|c| c - b'0')
		.collect();
	if !(13..=19).contains(&d.len()) {
		return false;
	}
	let bin = u16::from(d[0]) * 1000 + u16::from(d[1]) * 100 + u16::from(d[2]) * 10 + u16::from(d[3]);
	let valid = match bin {
		4000..=4999 => matches!(d.len(), 13 | 16 | 19),
		2200..=2204 | 5100..=5599 | 2221..=2720 => d.len() == 16,
		3400..=3499 | 3700..=3799 => d.len() == 15,
		3000..=3059 | 3600..=3699 | 3800..=3999 => d.len() == 14,
		3528..=3589 | 6011 | 6200..=6299 | 6440..=6499 | 6500..=6599 | 8100..=8199 => {
			(16..=19).contains(&d.len())
		},
		_ => false,
	};
	valid
		&& d
			.iter()
			.rev()
			.enumerate()
			.map(|(i, &n)| {
				if i % 2 == 0 {
					n
				} else if n > 4 {
					2 * n - 9
				} else {
					2 * n
				}
			})
			.sum::<u8>()
			% 10
			== 0
}
fn identity(s: &str) -> bool {
	let b = s.as_bytes();
	if !matches!(
		&s[..2],
		"11"
			| "12"
			| "13"
			| "14"
			| "15"
			| "21"
			| "22"
			| "23"
			| "31"
			| "32"
			| "33"
			| "34"
			| "35"
			| "36"
			| "37"
			| "41"
			| "42"
			| "43"
			| "44"
			| "45"
			| "46"
			| "50"
			| "51"
			| "52"
			| "53"
			| "54"
			| "61"
			| "62"
			| "63"
			| "64"
			| "65"
			| "71"
			| "81"
			| "82"
	) || &s[4..6] == "00"
	{
		return false;
	}
	let Ok(date) = chrono::NaiveDate::parse_from_str(&s[6..14], "%Y%m%d") else {
		return false;
	};
	if date > chrono::Utc::now().date_naive() || &s[6..10] < "1800" {
		return false;
	}
	let sum = b
		.iter()
		.zip([7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2])
		.map(|(&c, w)| usize::from(c - b'0') * w)
		.sum::<usize>();
	b"10X98765432"[sum % 11] == b[17].to_ascii_uppercase()
}
fn vin(s: &str) -> bool {
	let mut sum = 0;
	for (c, w) in s
		.bytes()
		.zip([8, 7, 6, 5, 4, 3, 2, 10, 0, 9, 8, 7, 6, 5, 4, 3, 2])
	{
		let n = match c {
			b'0'..=b'9' => c - b'0',
			b'A'..=b'H' => c - b'A' + 1,
			b'J'..=b'N' => c - b'J' + 1,
			b'P' => 7,
			b'R' => 9,
			b'S'..=b'Z' => c - b'S' + 2,
			_ => return false,
		};
		sum += usize::from(n) * w;
	}
	b"0123456789X"[sum % 11] == s.as_bytes()[8]
}
pub fn uuid_overlap(text: &str, start: usize, end: usize) -> bool {
	static UUID: LazyLock<Regex> =
		LazyLock::new(|| Regex::new("(?i)[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}").unwrap());
	let l = text.ceil_char_boundary(start.saturating_sub(36));
	let h = text.floor_char_boundary((end + 36).min(text.len()));
	UUID
		.find_iter(&text[l..h])
		.any(|m| m.start() + l < end && m.end() + l > start)
}
fn phone_context(text: &str, start: usize, end: usize) -> bool {
	let v = &text[start..end];
	if uuid_overlap(text, start, end) || v.parse::<IpAddr>().is_ok() {
		return false;
	}
	// E.164 has at most 15 digits. Short local numbers and long identifiers
	// need explicit telephone context or a country calling code.
	let digits = v.bytes().filter(u8::is_ascii_digit).count();
	if !(7..=15).contains(&digits) {
		return false;
	}
	let prefix = text[text.ceil_char_boundary(start.saturating_sub(40))..start]
		.trim_end_matches([' ', ':', '：', '='])
		.to_lowercase();
	let labeled = [
		"phone",
		"telephone",
		"mobile",
		"tel",
		"fax",
		"电话",
		"手机",
		"手机号",
		"联系电话",
	]
	.iter()
	.any(|s| prefix.ends_with(s));
	if !labeled && !v.starts_with('+') {
		if !(10..=12).contains(&digits) || v.matches('.').count() == 1 {
			return false;
		}
		if v.bytes().all(|b| b.is_ascii_digit()) && v.len() == 10 && v.starts_with('1') {
			return false;
		}
	}

	true
}
pub fn valid(kind: &str, text: &str, start: usize, end: usize) -> bool {
	let v = &text[start..end];
	let word = |c: char| c.is_ascii_alphanumeric() || c == '_';
	if text[..start].chars().next_back().is_some_and(word)
		|| text[end..].chars().next().is_some_and(word)
	{
		return false;
	}
	match kind {
		"CREDIT_CARD" => card(v) && !uuid_overlap(text, start, end),
		"CN_ID" => v.len() == 18 && v.as_bytes()[..17].iter().all(u8::is_ascii_digit) && identity(v),
		"VIN" => v.len() == 17 && vin(v),
		"JWT" => v
			.split('.')
			.next()
			.and_then(|h| URL_SAFE_NO_PAD.decode(h).ok())
			.and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok())
			.is_some_and(|h| h["alg"].as_str().is_some_and(|s| !s.is_empty())),
		"PEM" => v.split_once("-----END ").is_some_and(|(_, tail)| {
			v.strip_prefix("-----BEGIN ")
				.is_some_and(|head| head.starts_with(tail))
		}),
		"IP_ADDRESS" => {
			let p = text[text.ceil_char_boundary(start.saturating_sub(40))..start]
				.trim_end_matches([' ', ':', '=', '：'])
				.to_lowercase();
			!["version", "版本", "版本号", "release", "semver"]
				.iter()
				.any(|s| p.ends_with(s))
				&& v.parse::<IpAddr>().is_ok()
		},
		"PHONE_NUMBER" => phone_context(text, start, end),
		_ => true,
	}
}
#[cfg(test)]
mod tests {
	use super::*;
	#[test]
	fn checks() {
		for (k, v, ok) in [
			("PHONE_NUMBER", "1234567890123456", false),
			("PHONE_NUMBER", "1234567890123", false),
			("PHONE_NUMBER", "1700000000", false),
			("PHONE_NUMBER", "+1 (650) 253-0000", true),
			("VIN", "1M8GDM9AXKP042788", true),
			("VIN", "1M8GDM9A1KP042788", false),
			("CN_ID", "11010519491231002X", true),
			("CN_ID", "110105194912310021", false),
			("CREDIT_CARD", "4111 1111 1111 1111", true),
			("CREDIT_CARD", "4111111111111112", false),
		] {
			assert_eq!(valid(k, v, 0, v.len()), ok, "{k}");
		}
	}
}
