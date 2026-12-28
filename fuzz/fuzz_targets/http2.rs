#![no_main]
//! An HTTP/2 connection through the frame guard, the h2 handshake and request bodies.

use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;

#[derive(Arbitrary, Debug)]
struct Frame {
    kind: u8,
    flags: u8,
    stream: u8,
    payload: Vec<u8>,
}

#[derive(Arbitrary, Debug)]
enum Part {
    Frame(Frame),
    /// A valid request, so that the fuzzer gets past HPACK. The payload adds more headers.
    Request {
        stream: u8,
        end: bool,
        headers: Vec<u8>,
    },
    Body {
        stream: u8,
        end: bool,
        data: Vec<u8>,
    },
}

#[derive(Arbitrary, Debug)]
struct Input {
    parts: Vec<Part>,
    /// Bytes without a valid frame length.
    tail: Vec<u8>,
    cut: u16,
}

fuzz_target!(|input: Input| {
    let mut data = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\0\0\0\x04\0\0\0\0\0".to_vec();
    let mut push = |kind: u8, flags: u8, stream: u8, payload: &[u8]| {
        data.extend(&(payload.len() as u32).to_be_bytes()[1..]);
        data.extend([kind, flags, 0, 0, 0, stream]);
        data.extend(payload);
    };
    for part in &input.parts {
        match part {
            // Ten frame types are defined. One more covers unknown types.
            Part::Frame(f) => push(f.kind % 11, f.flags, f.stream, &f.payload),
            Part::Request {
                stream,
                end,
                headers,
            } => {
                // POST http://a/ in HPACK, then END_HEADERS.
                let block = [&b"\x83\x86\x84\x41\x01a"[..], headers].concat();
                push(1, 4 | u8::from(*end), stream | 1, &block);
            }
            Part::Body { stream, end, data } => push(0, u8::from(*end), stream | 1, data),
        }
    }
    data.extend(&input.tail);
    kyorux_proxy::fuzz::http2(&data, input.cut.into());
});
