//! Core's REST interface (`rest.cpp`): the formats, `RESTERR`, the warmup check, and the
//! ordered prefix table that [`Rest::start`] registers on the HTTP server.
//!
//! An endpoint is a function over [`RestContext`] and [`RestRequest`]. Its JSON comes from the
//! producers of the matching RPC, its `.bin` and `.hex` bodies are the stored bytes, and it reads
//! the node's active chain as validation sees it, never a view of its own.

use std::sync::Arc;

use crate::UniValue;
use crate::blockchain::NodeChain;
use crate::core_write::TxJsonParams;
use crate::descriptor::hex;
use crate::http::uri::{UriParseError, query_parameter_from_uri};
use crate::http::{HttpRequest, HttpServer};
use crate::indexes::TxLookup;
use crate::mempool::MempoolView;
use crate::protocol::{HTTP_BAD_REQUEST, HTTP_NOT_FOUND, HTTP_OK, HTTP_SERVICE_UNAVAILABLE};
use crate::rawtransaction::IsLockView;
use crate::server::RpcServer;

mod blocks;
mod filters;
mod info;
mod utxos;

pub use utxos::UtxoRead;

/// `-rest` default.
// Core: v24.0.3 src/init.cpp:187
pub const DEFAULT_REST_ENABLE: bool = false;
// Core: v24.0.3 src/rest.cpp:47-48
/// `MAX_GETUTXOS_OUTPOINTS`: the outpoints one `/rest/getutxos` request may ask for.
pub const MAX_GETUTXOS_OUTPOINTS: usize = 15;
/// `MAX_REST_HEADERS_RESULTS`: the most headers or filter headers one request returns.
pub const MAX_REST_HEADERS_RESULTS: usize = 2000;

/// `RESTResponseFormat`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RetFormat {
    Undef,
    Binary,
    Hex,
    Json,
}

/// `rf_names`.
// Core: v24.0.3 src/rest.cpp:50-58
const RF_NAMES: [(RetFormat, &str); 4] = [
    (RetFormat::Undef, ""),
    (RetFormat::Binary, "bin"),
    (RetFormat::Hex, "hex"),
    (RetFormat::Json, "json"),
];

/// `ParseDataFormat`: the format and the URI part without its query string and, when the
/// suffix after the last `.` names a format, without that suffix.
// Core: v24.0.3 src/rest.cpp:161-185
pub fn parse_data_format(req: &str) -> (RetFormat, &str) {
    let param = req.rfind('?').map_or(req, |q| &req[..q]);
    let Some(dot) = param.rfind('.') else {
        return (RetFormat::Undef, param);
    };
    match RF_NAMES.iter().find(|(_, name)| *name == &param[dot + 1..]) {
        Some(&(rf, _)) => (rf, &param[..dot]),
        None => (RetFormat::Undef, param),
    }
}

/// `AvailableDataFormatsString`: `.bin, .hex, .json`.
// Core: v24.0.3 src/rest.cpp:186-201
pub fn available_data_formats_string() -> String {
    let names: Vec<String> =
        RF_NAMES.iter().filter(|(_, n)| !n.is_empty()).map(|(_, n)| format!(".{n}")).collect();
    names.join(", ")
}

/// A `RESTERR` reply: its status and message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RestError {
    pub status: u16,
    pub message: Vec<u8>,
}

impl RestError {
    pub fn new(status: u16, message: impl Into<Vec<u8>>) -> RestError {
        RestError {
            status,
            message: message.into(),
        }
    }

    /// The `404` for a format the endpoint does not serve, `formats` as
    /// [`available_data_formats_string`] gives them.
    pub fn format_not_found(formats: &str) -> RestError {
        RestError::new(HTTP_NOT_FOUND, format!("output format not found (available: {formats})"))
    }
}

/// `GetQueryParameter`'s error is a `400` with its text.
// Core: v24.0.3 src/rest.cpp:230-234
impl From<UriParseError> for RestError {
    fn from(e: UriParseError) -> RestError {
        RestError::new(HTTP_BAD_REQUEST, e.to_string())
    }
}

/// A `200` reply: Core's content type and body.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RestReply {
    pub content_type: &'static str,
    pub body: Vec<u8>,
}

impl RestReply {
    fn new(content_type: &'static str, body: impl Into<Vec<u8>>) -> RestReply {
        RestReply {
            content_type,
            body: body.into(),
        }
    }

    /// `.bin`: the stored bytes.
    pub fn binary(body: Vec<u8>) -> RestReply {
        RestReply::new("application/octet-stream", body)
    }

    /// `.hex`: `HexStr` of the stored bytes, then a newline.
    pub fn hex(bytes: &[u8]) -> RestReply {
        RestReply::new("text/plain", hex(bytes) + "\n")
    }

    /// `.json`: the producer's value, then a newline.
    pub fn json(value: &UniValue) -> RestReply {
        RestReply::new("application/json", value.write() + "\n")
    }
}

/// An endpoint's answer.
pub type RestResult = Result<RestReply, RestError>;

/// What the endpoints read: the command table (its warmup and `NodeControl`) and the objects its
/// commands read.
pub struct RestContext {
    pub server: Arc<RpcServer>,
    /// The chain, as the blockchain commands read it.
    pub chain: Arc<dyn NodeChain>,
    /// `GetTransaction`'s mempool and txindex, as `getrawtransaction`'s.
    pub lookup: Arc<dyn TxLookup>,
    /// The InstantSend locks `blockToJSON` and the mempool JSON read.
    pub islocks: Arc<dyn IsLockView>,
    /// The pool the mempool commands read; `None` is Core's null `mempool`.
    pub mempool: Option<Arc<dyn MempoolView>>,
    pub tx_json: TxJsonParams,
}

/// What an endpoint sees of its request.
pub struct RestRequest {
    uri: String,
    /// The URI after the endpoint's prefix (Core's `strURIPart`).
    pub part: String,
    /// `ReadBody`.
    pub body: Vec<u8>,
}

impl RestRequest {
    pub fn new(uri: &str, part: &str, body: Vec<u8>) -> RestRequest {
        RestRequest {
            uri: uri.to_owned(),
            part: part.to_owned(),
            body,
        }
    }

    /// `GetQueryParameter`.
    pub fn query_parameter(&self, key: &str) -> Result<Option<Vec<u8>>, UriParseError> {
        query_parameter_from_uri(&self.uri, key)
    }
}

/// An endpoint handler.
pub type Endpoint = fn(&RestContext, &RestRequest) -> RestResult;

/// `uri_prefixes`, in Core's order: the first registered prefix that matches takes the request,
/// so `/rest/block/notxdetails/` precedes `/rest/block/`, and `/rest/deploymentinfo/` precedes
/// `/rest/deploymentinfo`.
// Core: v24.0.3 src/rest.cpp:1048-1064
pub const URI_PREFIXES: &[(&str, Endpoint)] = &[
    ("/rest/tx/", blocks::rest_tx),
    ("/rest/block/notxdetails/", blocks::rest_block_notxdetails),
    ("/rest/block/", blocks::rest_block_extended),
    ("/rest/blockfilter/", filters::rest_block_filter),
    ("/rest/blockfilterheaders/", filters::rest_filter_header),
    ("/rest/chaininfo", info::rest_chaininfo),
    ("/rest/mempool/", info::rest_mempool),
    ("/rest/headers/", blocks::rest_headers),
    ("/rest/getutxos", utxos::rest_getutxos),
    ("/rest/deploymentinfo/", info::rest_deploymentinfo),
    ("/rest/deploymentinfo", info::rest_deploymentinfo),
    ("/rest/blockhashbyheight/", blocks::rest_blockhash_by_height),
];

/// `RESTERR`: `text/plain`, the message and CRLF.
// Core: v24.0.3 src/rest.cpp:74-79
pub fn rest_err(req: &mut HttpRequest, status: u16, message: &[u8]) {
    req.write_header("Content-Type", "text/plain");
    req.write_reply(status, &[message, b"\r\n"].concat());
}

/// `CheckWarmup`: a `503` while the RPC server warms up.
// Core: v24.0.3 src/rest.cpp:203-209
pub fn check_warmup(server: &RpcServer) -> Result<(), RestError> {
    match server.warmup_status() {
        Some(status) => Err(RestError::new(
            HTTP_SERVICE_UNAVAILABLE,
            format!("Service temporarily unavailable: {status}"),
        )),
        None => Ok(()),
    }
}

/// Every Core handler starts with `CheckWarmup`, so it runs here once for all.
// Core: v24.0.3 src/rest.cpp:215, 316, 398, 521, 616, 642, 688, 747, 806, 1001
fn respond(ctx: &RestContext, endpoint: Endpoint, mut req: HttpRequest, part: &str) {
    let body = req.read_body();
    let request = RestRequest::new(req.uri(), part, body);
    match check_warmup(&ctx.server).and_then(|()| endpoint(ctx, &request)) {
        Ok(reply) => {
            req.write_header("Content-Type", reply.content_type);
            req.write_reply(HTTP_OK, &reply.body);
        }
        Err(e) => rest_err(&mut req, e.status, &e.message),
    }
}

/// The registered REST endpoints: Core's `StartREST`, `InterruptREST` and `StopREST`.
pub struct Rest {
    prefixes: &'static [(&'static str, Endpoint)],
}

impl Rest {
    /// `StartREST`: every prefix of [`URI_PREFIXES`], not exact, in table order. The handlers
    /// skip JSON-RPC's authentication; only the server's `-rpcallowip` check applies.
    // Core: v24.0.3 src/rest.cpp:1066-1072
    pub fn start(ctx: RestContext, http: &HttpServer) -> Rest {
        Rest::start_with(ctx, http, URI_PREFIXES)
    }

    fn start_with(
        ctx: RestContext,
        http: &HttpServer,
        prefixes: &'static [(&'static str, Endpoint)],
    ) -> Rest {
        let ctx = Arc::new(ctx);
        for &(prefix, endpoint) in prefixes {
            let ctx = Arc::clone(&ctx);
            http.register_handler(prefix, false, move |req, part| {
                respond(&ctx, endpoint, req, part)
            });
        }
        Rest {
            prefixes,
        }
    }

    /// `InterruptREST`: nothing to interrupt.
    // Core: v24.0.3 src/rest.cpp:1074-1076
    pub fn interrupt(&self) {}

    /// `StopREST`.
    // Core: v24.0.3 src/rest.cpp:1078-1083
    pub fn stop(&self, http: &HttpServer) {
        for &(prefix, _) in self.prefixes {
            http.unregister_handler(prefix, false);
        }
    }
}

#[cfg(test)]
mod tests;
