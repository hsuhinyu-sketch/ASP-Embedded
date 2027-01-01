use super::tests::fixture;
use super::*;
use serde_json::json;
use std::fs;

fn base() -> serde_json::Value {
	json!({
		"kind":"delivery","millis":1,"requestId":"r","status":200,
		"bodyBytes":4,"businessBodyBytes":4,"responseBodyBytes":4,
		"state":"complete","deliveryState":"complete","terminationReason":"normal"
	})
}

#[test]
fn conflicting_delivery_stops_recovery_without_writing_anything() {
	for version in [2, 3] {
		fixture(|cfg| {
			let mut log = Ledger::open_version(cfg, version).unwrap();
			let id = log
				.begin("r", Protocol::Llm, "host", 0, None, None, true)
				.unwrap();
			log.finish(id, Evidence::BodyComplete, Some(200)).unwrap();
			// This pending attempt must not be closed before the full stream is validated.
			log
				.begin("pending", Protocol::Llm, "host", 0, None, None, true)
				.unwrap();
			drop(log);
			let prefix = fs::read_to_string(&cfg.path).unwrap();
			for patch in [
				json!({"terminationReason":"timeout"}),
				json!({"terminationReason":"cancelled"}),
				json!({"terminationReason":"transportError"}),
				json!({"terminationReason":"blocked"}),
				json!({"status":503}),
				json!({"bodyBytes":5}),
				json!({"responseBodyBytes":3}),
				json!({"businessBodyBytes":null}),
				json!({"deliveryState":null}),
				json!({"terminationReason":null}),
				json!({"state":"partial"}),
				json!({"deliveryState":"partial","state":"partial"}),
				json!({"state":"filtered","deliveryState":"filtered","terminationReason":"blocked"}),
				json!({"state":"partial","deliveryState":"partial","terminationReason":"blocked",
					"bodyBytes":0,"businessBodyBytes":0}),
				json!({"deliveryState":"notObserved","terminationReason":"errorResponse","status":500}),
			] {
				let mut record = base();
				record
					.as_object_mut()
					.unwrap()
					.extend(patch.as_object().unwrap().clone());
				let bytes = format!("{prefix}{record}\n");
				fs::write(&cfg.path, &bytes).unwrap();
				let error = Ledger::open_version(cfg, version)
					.err()
					.expect("conflicting record accepted");
				assert_eq!(error.kind(), io::ErrorKind::InvalidData, "{patch}");
				assert_eq!(fs::read(&cfg.path).unwrap(), bytes.as_bytes());
			}
		});
	}
}

#[test]
fn invalid_new_delivery_keeps_pending_entry_for_valid_completion() {
	fixture(|cfg| {
		let mut log = Ledger::open(cfg).unwrap();
		let id = log
			.begin("r", Protocol::Llm, "host", 0, None, None, true)
			.unwrap();
		log.finish(id, Evidence::BodyComplete, Some(200)).unwrap();
		let before = fs::read(&cfg.path).unwrap();
		let partial = Delivery {
			state: Disposition::Partial,
			status: Some(200),
			business: Some(2),
			response: Some(5),
			reason: Some(Termination::Blocked),
		};
		assert!(
			log
				.delivery(
					"r".into(),
					Delivery {
						state: Disposition::Filtered,
						..partial
					}
				)
				.is_err()
		);
		assert!(log.deliveries.contains("r"));
		assert_eq!(fs::read(&cfg.path).unwrap(), before);
		log.delivery("r".into(), partial).unwrap();
		drop(log);
		assert!(Ledger::open(cfg).unwrap().deliveries.is_empty());
	});
}

#[test]
fn valid_delivery_boundaries_round_trip_without_rewriting() {
	use Disposition as D;
	use Termination as T;
	for version in [2, 3] {
		fixture(|cfg| {
			let mut log = Ledger::open_version(cfg, version).unwrap();
			for (i, (state, reason, status, business, response)) in [
				(D::Complete, T::Normal, Some(204), 0, 0),
				(D::Complete, T::Normal, Some(200), 8, 8),
				(D::Filtered, T::Blocked, Some(403), 0, 98),
				(D::Partial, T::Blocked, Some(200), 4, 7),
				(D::NotObserved, T::ErrorResponse, Some(503), 0, 71),
				(D::NotObserved, T::Timeout, Some(503), 0, 91),
				(D::Filtered, T::Timeout, Some(403), 0, 13),
				(D::NotObserved, T::Cancelled, None, 0, 0),
				(D::Partial, T::Cancelled, Some(200), 3, 3),
				(D::Partial, T::TransportError, Some(200), 2, 2),
				(D::NotObserved, T::TransportError, None, 0, 0),
			]
			.into_iter()
			.enumerate()
			{
				let request = format!("r{i}");
				let id = log
					.begin(&request, Protocol::Llm, "host", 0, None, None, true)
					.unwrap();
				log.finish(id, Evidence::BodyComplete, Some(200)).unwrap();
				log
					.delivery(
						request,
						Delivery {
							state,
							status,
							business: Some(business),
							response: Some(response),
							reason: Some(reason),
						},
					)
					.unwrap();
			}
			drop(log);
			let original = fs::read(&cfg.path).unwrap();
			assert!(
				Ledger::open_version(cfg, version)
					.unwrap()
					.deliveries
					.is_empty()
			);
			assert_eq!(fs::read(&cfg.path).unwrap(), original);
		});
	}
}
