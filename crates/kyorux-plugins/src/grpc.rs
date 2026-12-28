//! Kong's grpc-gateway and grpc-web plugins.
mod gateway;
mod proto;
mod web;

pub(crate) use gateway::Factory as GatewayFactory;
pub use gateway::NAME as GATEWAY_NAME;
pub(crate) use web::Factory as WebFactory;
pub use web::NAME as WEB_NAME;

use bytes::{Bytes, BytesMut};
use http::{HeaderMap, HeaderValue, StatusCode, header};
use kyorux_pdk::{Flow, HttpCtx, LocalResponse, PdkError, PdkResult, schema::ConfigReader};
use prost_reflect::MessageDescriptor;

use crate::escape_header_value;

/// Router-computed path for grpc-web's pass_stripped_path option.
#[derive(Clone)]
pub struct RoutedPath(pub String);

/// The plugin uses its body filter to finish translating an upstream gRPC stream.
#[derive(Clone)]
pub struct TranscodedResponse;

/// End-of-stream metadata made available to the body filter.
#[derive(Clone)]
pub struct ResponseTrailers(pub HeaderMap);

const MISSING_PROTO: &str = "transcoding requests require a .proto file defining the service";

fn proto_path(reader: &mut ConfigReader<'_>) -> Option<String> {
    let path = reader.opt_string("proto")?;
    if path.is_empty() {
        reader.error("proto", "length must be at least 1");
        return None;
    }
    Some(path)
}

fn request_path(ctx: &HttpCtx) -> std::borrow::Cow<'_, str> {
    kyorux_router::normalize_path(&ctx.request.path)
        .unwrap_or(std::borrow::Cow::Borrowed(&ctx.request.path))
}

fn cors(ctx: &mut HttpCtx, origin: &HeaderValue) {
    ctx.response
        .set_header(header::ACCESS_CONTROL_ALLOW_ORIGIN, origin.clone());
}

fn preflight(
    origin: HeaderValue,
    mime: &'static str,
    methods: &'static str,
    headers: &'static str,
) -> Flow {
    Flow::Exit(
        LocalResponse::new(StatusCode::OK)
            .with_body("OK")
            .with_header(header::CONTENT_TYPE, HeaderValue::from_static(mime))
            .with_header(header::ACCESS_CONTROL_ALLOW_ORIGIN, origin)
            .with_header(
                header::ACCESS_CONTROL_ALLOW_METHODS,
                HeaderValue::from_static(methods),
            )
            .with_header(
                header::ACCESS_CONTROL_ALLOW_HEADERS,
                HeaderValue::from_static(headers),
            ),
    )
}

fn bad_request(message: impl Into<Bytes>) -> Flow {
    Flow::Exit(LocalResponse::new(StatusCode::BAD_REQUEST).with_body(message))
}

fn set_upstream(ctx: &mut HttpCtx, body: Bytes) {
    ctx.upstream.set_header(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/grpc"),
    );
    ctx.upstream
        .set_header(header::TE, HeaderValue::from_static("trailers"));
    ctx.upstream.set_raw_body(body);
}

#[derive(Clone)]
struct Decoder {
    output: MessageDescriptor,
    buffer: BytesMut,
}

impl Decoder {
    fn new(output: MessageDescriptor) -> Self {
        Self {
            output,
            buffer: BytesMut::new(),
        }
    }

    fn decode(&mut self, data: &[u8], framed: bool) -> PdkResult<BytesMut> {
        self.buffer.extend_from_slice(data);
        let mut output = BytesMut::new();
        while let Some(message) =
            proto::unframe(&mut self.buffer).map_err(|e| PdkError::Internal(e.into()))?
        {
            let json = proto::decode(self.output.clone(), message)
                .map_err(|e| PdkError::Internal(format!("decoding gRPC response: {e}")))?;
            if framed {
                output.extend_from_slice(&proto::frame(0, &json));
            } else {
                output.extend_from_slice(&json);
            }
        }
        Ok(output)
    }
}
