//! State retained between evaluations. A window belongs to one logical stream.
use super::{OVERLAP_BYTES, tail_chars};
use std::collections::BTreeMap;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Slot {
	Choice(u64),
	Tool(u64, u64),
	Legacy(u64),
	Block(u64),
	Output(u64),
	Part(u64, u64),
	Root,
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Kind {
	Text,
	Refusal,
	Reasoning,
	ToolName,
	Arguments,
}

#[derive(Default)]
struct Window {
	tail: String,
	pending: String,
	finished: bool,
}

#[derive(Default)]
struct Owner {
	id: Option<String>,
	closed: bool,
}

#[derive(Default, PartialEq, Eq)]
pub(super) enum End {
	#[default]
	Open,
	Message,
	Response,
	Done,
}

pub(super) struct Projection {
	owners: BTreeMap<Slot, Owner>,
	windows: BTreeMap<(Slot, Kind), Window>,
	// Snapshots and ancillary values are independently disclosable.
	standalone: Vec<String>,
	pending_bytes: usize,
	id_bytes: usize,
	choices: usize,
	id_limit: usize,
	pub(super) limit: usize,
	pub(super) end: End,
}

impl Projection {
	pub(super) fn new(id_limit: usize) -> Self {
		Self {
			owners: BTreeMap::new(),
			windows: BTreeMap::new(),
			standalone: Vec::new(),
			pending_bytes: 0,
			id_bytes: 0,
			choices: 0,
			id_limit,
			limit: 128,
			end: End::Open,
		}
	}

	pub(super) fn pending_bytes(&self) -> usize {
		self.pending_bytes
	}

	pub(super) fn bind(&mut self, slot: Slot, id: Option<&str>) -> Result<(), ()> {
		if self.owners.get(&slot).is_some_and(|owner| owner.closed) {
			return Err(());
		}
		self.identify(slot, id)
	}

	// Final snapshots may reference an already closed item, but cannot
	// change its identity. A choice does not use up a tool slot.
	pub(super) fn identify(&mut self, slot: Slot, id: Option<&str>) -> Result<(), ()> {
		if !self.owners.contains_key(&slot) {
			if matches!(slot, Slot::Choice(_)) {
				if self.choices >= self.limit {
					return Err(());
				}
				self.choices += 1;
			} else if self.owners.len() - self.choices >= self.limit {
				return Err(());
			}
		}
		let owner = self.owners.entry(slot).or_default();
		if let Some(id) = id {
			if let Some(previous) = &owner.id {
				if previous != id {
					return Err(());
				}
			} else {
				self.id_bytes = self.id_bytes.saturating_add(id.len());
				if self.id_bytes > self.id_limit {
					return Err(());
				}
				owner.id = Some(id.to_owned());
			}
		}
		Ok(())
	}

	pub(super) fn finish(&mut self, slot: Slot) -> Result<(), ()> {
		self.bind(slot, None)?;
		self.owners.get_mut(&slot).ok_or(())?.closed = true;
		Ok(())
	}

	pub(super) fn finish_content(&mut self, slot: Slot, kind: Kind) -> Result<(), ()> {
		self.bind(slot, None)?;
		let window = self.windows.entry((slot, kind)).or_default();
		if window.finished {
			return Err(());
		}
		window.finished = true;
		Ok(())
	}

	// A converter can emit an explicit new message or reuse a completed
	// content block index. Preserve any uninspected text in its original batch.
	pub(super) fn restart(&mut self, slot: Option<Slot>) -> Result<(), ()> {
		if let Some(slot) = slot {
			if let Some(old) = self.owners.remove(&slot) {
				if !old.closed {
					return Err(());
				}
				self.id_bytes -= old.id.map_or(0, |id| id.len());
			}
		} else {
			self.owners.clear();
			self.choices = 0;
			self.id_bytes = 0;
			self.end = End::Open;
		}
		self.windows.retain(|(key, _), window| {
			if slot.is_some_and(|s| s != *key) {
				return true;
			}
			if !window.pending.is_empty() {
				window.tail.push_str(&window.pending);
				self.standalone.push(std::mem::take(&mut window.tail));
			}
			false
		});
		Ok(())
	}

	pub(super) fn text(
		&mut self,
		slot: Slot,
		kind: Kind,
		value: &str,
		snapshot: bool,
	) -> Result<(), ()> {
		if value.is_empty() {
			return Ok(());
		}
		let key = (slot, kind);
		if snapshot {
			// A done event can repeat or revise a delta. Never append it to
			// the delta stream or discard different, independently visible text.
			if !self
				.windows
				.get(&key)
				.is_some_and(|w| w.tail.is_empty() && w.pending == value)
			{
				self.ancillary(value.to_owned());
			}
		} else {
			self.bind(slot, None)?;
			let window = self.windows.entry(key).or_default();
			if window.finished {
				return Err(());
			}
			self.pending_bytes += value.len();
			window.pending.push_str(value);
		}
		Ok(())
	}

	pub(super) fn ancillary(&mut self, value: String) {
		self.pending_bytes += value.len();
		self.standalone.push(value);
	}

	pub(super) fn take_windows(&mut self) -> Vec<String> {
		let mut batch = Vec::new();
		for window in self.windows.values_mut() {
			if window.pending.is_empty() {
				continue;
			}
			let mut text = std::mem::take(&mut window.tail);
			text.push_str(&std::mem::take(&mut window.pending));
			window.tail = tail_chars(&text, OVERLAP_BYTES).to_owned();
			batch.push(text);
		}
		batch.append(&mut self.standalone);
		self.pending_bytes = 0;
		batch
	}
}
