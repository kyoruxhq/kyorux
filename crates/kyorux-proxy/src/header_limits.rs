//! Model nginx's initial buffer and the large buffers allocated when a
//! request line or field crosses a boundary. Pingora still parses the bytes.
use bytes::BytesMut;
use pingora_core::protocols::Stream;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::{Instant, timeout_at};

use crate::HttpLimits;

const LINE_TOO_LONG: &[u8] =
    b"HTTP/1.1 414 Request-URI Too Large\r\nConnection: close\r\nContent-Length: 0\r\n\r\n";
const FIELD_TOO_LONG: &[u8] =
    b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\nContent-Length: 0\r\n\r\n";

pub(crate) fn complete(bytes: &[u8]) -> bool {
    bytes.first().is_some_and(u8::is_ascii_uppercase) && bytes.ends_with(b"\r\n\r\n")
}

pub(crate) async fn read(
    stream: &mut Stream,
    mut bytes: BytesMut,
    limits: HttpLimits,
    deadline: Instant,
) -> Option<BytesMut> {
    let mut remaining = limits.header_buffer;
    let mut large = limits.large_buffers;
    let mut first = true;
    let mut start = 0;
    let mut scanned = 0;
    loop {
        if scanned == bytes.len() {
            if bytes.capacity() == bytes.len() {
                bytes.reserve(4096);
            }
            let n = timeout_at(deadline, stream.read_buf(&mut bytes))
                .await
                .ok()?
                .ok()?;
            if n == 0 {
                return None;
            }
        }
        // A complete short request fits the first buffer. Pass the original
        // allocation to Pingora, including any body bytes read with it.
        if start == 0 && bytes.len() <= remaining && complete(&bytes) {
            return Some(bytes);
        }
        while scanned < bytes.len() {
            let end = memchr::memchr(b'\n', &bytes[scanned..]).map(|offset| scanned + offset + 1);
            scanned = end.unwrap_or(bytes.len());
            let len = scanned - start;
            if len > remaining {
                if large == 0 || len > limits.large_buffer {
                    let response = if first { LINE_TOO_LONG } else { FIELD_TOO_LONG };
                    let _ = timeout_at(deadline, stream.write_all(response)).await;
                    return None;
                }
                large -= 1;
                remaining = limits.large_buffer;
            }
            if end.is_none() {
                break;
            }
            let blank = matches!(&bytes[start..scanned], b"\n" | b"\r\n");
            if blank && !first {
                return Some(bytes);
            }
            if !blank {
                first = false;
            }
            remaining -= len;
            start = scanned;
        }
    }
}
