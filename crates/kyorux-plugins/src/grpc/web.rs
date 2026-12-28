use std::collections::HashMap;
use std::sync::Arc;

use async_trait::async_trait;
use base64::{
    Engine, alphabet,
    engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig, general_purpose::STANDARD},
};
use bytes::{Bytes, BytesMut};
use http::{HeaderValue, Method, header};
use kyorux_pdk::{
    ConfigError, Flow, HttpCtx, InstrumentedPhases, PdkError, PdkResult, PluginFactory,
    PluginInstance, PluginScope, schema::ConfigReader,
};
use prost_reflect::MethodDescriptor;
use serde_json::Value;

use super::{
    Decoder, MISSING_PROTO, ResponseTrailers, RoutedPath, TranscodedResponse, bad_request, cors,
    escape_header_value, preflight, proto, set_upstream,
};

pub(crate) struct Factory;

pub const NAME: &str = "grpc-web";
const DECODE_BASE64: GeneralPurpose = GeneralPurpose::new(
    &alphabet::STANDARD,
    GeneralPurposeConfig::new()
        .with_decode_padding_mode(DecodePaddingMode::Indifferent)
        .with_decode_allow_trailing_bits(true),
);

impl PluginFactory for Factory {
    fn name(&self) -> &'static str {
        NAME
    }
    fn priority(&self) -> i32 {
        3
    }
    fn version(&self) -> &'static str {
        crate::KONG_VERSION
    }

    fn build(
        &self,
        config: &Value,
        _: PluginScope,
    ) -> Result<Arc<dyn PluginInstance>, Vec<ConfigError>> {
        let mut reader = ConfigReader::new(config);
        let origin = reader.string("allow_origin_header", "*");
        if origin.is_empty() {
            reader.error("allow_origin_header", "length must be at least 1");
        } else if origin.contains('\0') {
            reader.error("allow_origin_header", "invalid header value");
        }
        let stripped = reader.bool("pass_stripped_path", None).unwrap_or_default();
        let file = super::proto_path(&mut reader);
        let methods = file
            .as_deref()
            .and_then(|path| {
                proto::compile(path)
                    .map_err(|e| reader.error("proto", e))
                    .ok()
            })
            .map(|file| {
                proto::methods(&file)
                    .into_iter()
                    .map(|rpc| (proto::rpc_path(&rpc), rpc))
                    .collect()
            });
        reader.finish()?;
        Ok(Arc::new(Web {
            origin: escape_header_value(&origin),
            stripped,
            methods,
        }))
    }
}

struct Web {
    origin: HeaderValue,
    stripped: bool,
    methods: Option<HashMap<String, MethodDescriptor>>,
}

#[derive(Clone, Copy)]
enum Encoding {
    Proto,
    Json,
    Unknown,
}

#[derive(Clone, Copy)]
struct Format {
    encoding: Encoding,
    text: bool,
    framed: bool,
}

impl Format {
    fn from_mime(mime: Option<&str>) -> Self {
        let (encoding, text, framed) = match mime {
            Some("application/grpc-web" | "application/grpc-web+proto") => {
                (Encoding::Proto, false, true)
            }
            Some("application/grpc-web-text" | "application/grpc-web-text+proto") => {
                (Encoding::Proto, true, true)
            }
            Some("application/grpc-web+json") => (Encoding::Json, false, true),
            Some("application/grpc-web-text+json") => (Encoding::Json, true, true),
            Some("application/json") => (Encoding::Json, false, false),
            _ => (Encoding::Unknown, false, false),
        };
        Self {
            encoding,
            text,
            framed,
        }
    }

    fn request(self, raw: Bytes, rpc: Option<&MethodDescriptor>) -> Result<Bytes, &'static str> {
        let mut body = if self.text {
            Bytes::from(
                DECODE_BASE64
                    .decode(&raw)
                    .map_err(|_| "invalid base64 gRPC-Web body")?,
            )
        } else {
            raw
        };
        if let Encoding::Json = self.encoding {
            if self.framed {
                body = proto::unframe(&mut BytesMut::from(body.as_ref()))?
                    .ok_or("incomplete gRPC-Web request frame")?;
            }
            let json = serde_json::from_slice(&body).map_err(|_| "invalid JSON gRPC-Web body")?;
            body = proto::encode(rpc.expect("JSON uses an RPC descriptor").input(), json)?;
        }
        Ok(body)
    }
}

#[derive(Clone)]
struct Response {
    format: Format,
    decoder: Option<Decoder>,
    mime: Option<HeaderValue>,
    finished: bool,
}

#[async_trait]
impl PluginInstance for Web {
    fn instrumented_phases(&self) -> InstrumentedPhases {
        InstrumentedPhases {
            access: true,
            header_filter: true,
        }
    }

    fn needs_request_body_for(&self, ctx: &HttpCtx) -> bool {
        ctx.request.method != Method::OPTIONS
    }

    async fn access(&self, ctx: &mut HttpCtx) -> PdkResult<Flow> {
        cors(ctx, &self.origin);
        if ctx.request.method == Method::OPTIONS {
            return Ok(preflight(
                self.origin.clone(),
                "application/grpc-web-text+proto",
                "POST",
                "content-type,x-grpc-web,x-user-agent",
            ));
        }

        let mime = ctx.request.get_header("content-type");
        let format = Format::from_mime(mime);
        let normalized = super::request_path(ctx);
        let path = ctx
            .shared
            .get::<RoutedPath>()
            .filter(|_| self.stripped)
            .map_or(normalized.as_ref(), |p| p.0.as_str());
        let rpc = if matches!(format.encoding, Encoding::Proto) {
            None
        } else {
            let Some(methods) = &self.methods else {
                return Ok(bad_request(MISSING_PROTO));
            };
            let Some(method) = methods.get(path) else {
                return Ok(bad_request(format!("Unknown path {path:?}")));
            };
            Some(method)
        };
        let replacement_path = self.stripped.then(|| path.as_bytes().to_owned());
        let response = Response {
            format,
            mime: ctx.request.headers.get(header::CONTENT_TYPE).cloned(),
            decoder: rpc.map(|method| Decoder::new(method.output())),
            finished: false,
        };
        let body = ctx.get_raw_body(None)?.clone();
        let body = format
            .request(body, rpc)
            .map_err(|e| PdkError::Internal(e.into()))?;
        set_upstream(ctx, body);
        if replacement_path.is_some() {
            ctx.upstream.path = replacement_path;
        }
        ctx.shared.insert(response);
        ctx.shared.insert(TranscodedResponse);
        Ok(Flow::Continue)
    }

    fn header_filter(&self, ctx: &mut HttpCtx) -> PdkResult<()> {
        if let Some(response) = ctx.shared.get::<Response>() {
            if let Some(mime) = &response.mime {
                ctx.response.set_header(header::CONTENT_TYPE, mime.clone());
            } else {
                ctx.response.headers.remove(header::CONTENT_TYPE);
            }
            if ctx.request.method == Method::POST
                && !ctx.response.headers.contains_key("grpc-status")
            {
                ctx.response_body.chunks();
            }
        }
        Ok(())
    }

    fn body_filter(&self, ctx: &mut HttpCtx, chunk: &[u8], end: bool) -> PdkResult<()> {
        if ctx.request.method != Method::POST {
            return Ok(());
        }
        let Some(response) = ctx.shared.get_mut::<Response>() else {
            return Ok(());
        };
        if response.finished {
            ctx.response_body.set_chunk(Bytes::new());
            return Ok(());
        }
        let Format { text, framed, .. } = response.format;
        let mut output = match &mut response.decoder {
            Some(decoder) => decoder.decode(chunk, framed)?,
            None => BytesMut::from(chunk),
        };
        if text {
            output = BytesMut::from(STANDARD.encode(output).as_bytes());
        }
        if end && framed {
            response.finished = true;
            let trailers = ctx.shared.get::<ResponseTrailers>();
            let field = |name| {
                trailers
                    .and_then(|t| t.0.get(name))
                    .and_then(|v| v.to_str().ok())
            };
            let trailer = format!(
                "grpc-status:{}\r\ngrpc-message:{}\r\n",
                field("grpc-status").unwrap_or("0"),
                field("grpc-message").unwrap_or(""),
            );
            let frame = proto::frame(0x80, trailer.as_bytes());
            if text {
                output.extend_from_slice(STANDARD.encode(frame).as_bytes());
            } else {
                output.extend_from_slice(&frame);
            }
        }
        ctx.response_body.set_chunk(output.freeze());
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn text_reencodes_protobuf_and_trailers_as_separate_base64_records() {
        let format = Format::from_mime(Some("application/grpc-web-text+proto"));
        let message = Bytes::from_static(b"\x00\x00\x00\x00\x03foo");
        let text = STANDARD.encode(&message);
        assert_eq!(format.request(Bytes::from(text), None).unwrap(), message);
        assert!(format.request(Bytes::from_static(b"~"), None).is_err());
    }

    #[test]
    fn schema_uses_kong_messages() {
        let errors = Factory.build(
            &serde_json::json!({"proto": "", "pass_stripped_path": 1, "allow_origin_header": ""}),
            PluginScope::default(),
        ).err().unwrap();
        assert!(errors.contains(&ConfigError::new(
            "config.proto",
            "length must be at least 1"
        )));
        assert!(errors.contains(&ConfigError::new(
            "config.pass_stripped_path",
            "expected a boolean"
        )));
        assert!(errors.contains(&ConfigError::new(
            "config.allow_origin_header",
            "length must be at least 1"
        )));
    }
}
