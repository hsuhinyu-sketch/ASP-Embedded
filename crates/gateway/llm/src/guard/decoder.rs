//! Keep the same framing at admission, converter input and guard output.
use bytes::{Bytes, BytesMut};
use tokio_sse_codec::{Frame, SseDecoder};
use tokio_util::codec::Decoder;

/// SSE decoder for the guarded LLM pipeline. Retain an incomplete CRLF until
/// the next read. Otherwise the codec can consume a lone CR at the beginning
/// of a blank line as a field name and merge two adjacent events.
pub struct StreamEventDecoder(SseDecoder<Bytes>);

impl StreamEventDecoder {
	pub fn with_max_size(limit: usize) -> Self {
		Self(SseDecoder::with_max_size(limit))
	}
}

impl Decoder for StreamEventDecoder {
	type Item = Frame<Bytes>;
	type Error = <SseDecoder<Bytes> as Decoder>::Error;

	fn decode(&mut self, src: &mut BytesMut) -> Result<Option<Self::Item>, Self::Error> {
		if !src.ends_with(b"\r") {
			return self.0.decode(src);
		}
		src.truncate(src.len() - 1);
		let decoded = self.0.decode(src);
		src.extend_from_slice(b"\r");
		decoded
	}

	fn decode_eof(&mut self, src: &mut BytesMut) -> Result<Option<Self::Item>, Self::Error> {
		self.0.decode_eof(src)
	}
}
