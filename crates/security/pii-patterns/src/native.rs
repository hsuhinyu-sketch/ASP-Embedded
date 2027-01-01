use crate::sensitive;
use phonenumber::country;
use std::net::IpAddr;

const PHONE_REGIONS: [country::Id; 7] = [
	country::CN,
	country::US,
	country::GB,
	country::DE,
	country::IN,
	country::CA,
	country::BR,
];

fn valid_phone_number(value: &str) -> bool {
	let mut rejected: [Option<phonenumber::PhoneNumber>; PHONE_REGIONS.len()] =
		std::array::from_fn(|_| None);
	for (index, region) in PHONE_REGIONS.into_iter().enumerate() {
		let Ok(number) = phonenumber::parse(Some(region), value) else {
			continue;
		};
		// Only complete, equal parsed numbers share a rejection within this candidate.
		if rejected[..index]
			.iter()
			.flatten()
			.any(|prior| prior == &number)
		{
			continue;
		}
		if number.is_valid() {
			return true;
		}
		rejected[index] = Some(number);
	}
	false
}

pub fn prepare_phone() {
	// Initialize the shared metadata, a valid local sample, and regional rejection paths.
	// Synthetic values stay local; their validity is not a policy decision.
	let _ = phonenumber::parse(Some(country::CN), "13800138000").is_ok_and(|n| n.is_valid());
	for region in PHONE_REGIONS {
		let _ = phonenumber::parse(Some(region), "1111111111").is_ok_and(|n| n.is_valid());
	}
}

/// Built-ins take precedence over caller-defined patterns.
pub fn native_pattern(entity: &str) -> Option<&'static str> {
	match entity {
		"EMAIL_ADDRESS" => Some(sensitive::EMAIL),
		"PHONE_NUMBER" => Some(sensitive::PHONE),
		"IP_ADDRESS" => Some(sensitive::IP),
		_ => sensitive::EXTRA
			.iter()
			.find(|(k, _)| *k == entity)
			.map(|p| p.1),
	}
}

/// Return the validated exclusive byte end, preserving native column and phone semantics.
/// A custom pattern has already matched and does not inherit built-in restrictions.
pub fn native_match(entity: &str, text: &str, range: std::ops::Range<usize>) -> Option<usize> {
	let raw = text.get(range.clone())?;
	let start = range.start;
	let value = if entity == "IP_ADDRESS" && raw.parse::<IpAddr>().is_err() {
		raw.trim_end_matches('.')
	} else {
		raw
	};
	let end = start + value.len();

	// Custom regexes retain their configured match semantics.
	if native_pattern(entity).is_none() {
		return Some(end);
	}
	if !sensitive::valid(entity, text, start, end) {
		return None;
	}
	let valid = match entity {
		"EMAIL_ADDRESS" => {
			!value.starts_with('.')
				&& !value.contains("..")
				&& !value
					.split('@')
					.nth(1)
					.unwrap_or("")
					.split('.')
					.any(|part| part.starts_with('-') || part.ends_with('-'))
		},
		"PHONE_NUMBER" => {
			(8..=15).contains(&value.bytes().filter(u8::is_ascii_digit).count())
				&& valid_phone_number(value)
		},
		_ => true,
	};
	valid.then_some(end)
}
#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn candidate_reuse_matches_independent_regional_validation() {
		let reference = |value: &str| {
			PHONE_REGIONS
				.into_iter()
				.any(|region| phonenumber::parse(Some(region), value).is_ok_and(|n| n.is_valid()))
		};
		for value in [
			"",
			"1111111111",
			"13800138000",
			"+86 138 0013 8000",
			"+1 202-555-0123",
			"+1 647-555-0123",
			"+44 20 7946 0958",
			"+49 30 901820",
			"+91 98765 43210",
			"+55 11 91234-5678",
			"+39 02 36618 300",
			"+1 202-555-0123 ext. 001",
			"+1 202-555-0123 ext. 002",
			"020 7946 0958",
			"0044 20 7946 0958",
			"192.0.2.1",
			"not a phone",
		] {
			assert_eq!(valid_phone_number(value), reference(value), "{value}");
		}
		for digits in 8..=15 {
			for index in 0..512u64 {
				let number = 10u64.pow(digits - 1) + index * 104729;
				for value in [number.to_string(), format!("+{number}")] {
					assert_eq!(valid_phone_number(&value), reference(&value), "{value}");
				}
			}
		}
	}
}
