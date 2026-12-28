#![no_main]
//! Host, X-Forwarded-*, real IP, ingress validation and upstream request build.

use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;
use std::net::IpAddr;

#[derive(Arbitrary, Debug)]
struct Input {
    target: Vec<u8>,
    http2: bool,
    headers: Vec<(Vec<u8>, Vec<u8>)>,
    peer: [u8; 16],
    peer_v4: bool,
    trusted: Vec<String>,
    real_ip_header: Option<String>,
    recursive: bool,
    https: bool,
    port: u16,
    prefix: Option<String>,
}

fuzz_target!(|input: Input| {
    let peer = if input.peer_v4 {
        IpAddr::from([input.peer[0], input.peer[1], input.peer[2], input.peer[3]])
    } else {
        IpAddr::from(input.peer)
    };
    kyorux_proxy::fuzz::request(&kyorux_proxy::fuzz::Input {
        target: &input.target,
        http2: input.http2,
        headers: &input.headers,
        peer,
        trusted: &input.trusted,
        real_ip_header: input.real_ip_header.as_deref(),
        recursive: input.recursive,
        scheme_https: input.https,
        port: input.port,
        prefix: input.prefix.as_deref(),
    });
});
