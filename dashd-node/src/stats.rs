//! Core's statsd client (`-statshost`, US-NODE-15): `stats/client.cpp` and `stats/rawsender.cpp`.
//!
//! A metric is a `tracing` event of the target [`TARGET`]; `dashd_chainstate::stats` has the
//! form. The [`Logger`] holds the client, and
//! [`CoreSubscriber`](crate::logging::CoreSubscriber) hands it the events. Without a client the
//! subscriber refuses them.

mod periodic;
mod sender;
#[cfg(test)]
mod tests;

use std::fmt::{self, Write as _};
use std::sync::{Arc, Mutex, PoisonError};

use dash_args::ArgsManager;
use dash_netaddr::{NetAddr, split_host_port};
use dash_p2p::rng::FastRandom;
use tracing::Event;
use tracing::field::{Field, Visit};

use crate::InitFailure;
use crate::logging::Logger;
pub(crate) use periodic::PeriodicStats;
use sender::RawSender;

/// The metrics' `tracing` target.
pub const TARGET: &str = "stats";

const DEFAULT_STATSD_PORT: u16 = 8125;
const DEFAULT_STATSD_DURATION: i64 = 1000;
const DEFAULT_STATSD_BATCH_SIZE: i64 = 1024;

/// Core's `StatsdClientImpl`.
pub struct StatsdClient {
    sender: RawSender,
    /// Picks the messages a metric with a sample rate sends.
    rng: Mutex<FastRandom>,
    /// `-statsprefix` with its delimiter, or nothing.
    prefix: String,
    /// `-statssuffix` with its delimiter, or nothing.
    suffix: String,
}

impl StatsdClient {
    /// Core's `StatsdClient::make`: `None` without `-statshost`.
    ///
    /// # Errors
    ///
    /// Core's init error for an option it refuses, or a host with no address.
    // Core: v24.0.7 src/stats/client.cpp:138-240; src/init.cpp:1699-1705
    pub fn make(
        args: &ArgsManager,
        logger: &Arc<Logger>,
    ) -> Result<Option<Arc<StatsdClient>>, InitFailure> {
        let host = args.get_arg("-statshost", "")?;
        if host.is_empty() {
            logger.log_printf("Transmitting stats are disabled, will not init Statsd client\n");
            return Ok(None);
        }
        let batch_size = non_negative(args, "-statsbatchsize", DEFAULT_STATSD_BATCH_SIZE)?;
        let interval_ms = non_negative(args, "-statsduration", DEFAULT_STATSD_DURATION)?;
        let given_port = args.get_int_arg_opt("-statsport")?;
        let port = match given_port {
            None => DEFAULT_STATSD_PORT,
            Some(port) => u16::try_from(port).ok().filter(|p| *p != 0).ok_or_else(|| {
                refused(&format!("Port must be between 1 and {}, supplied {port}", u16::MAX))
            })?,
        };
        let (host, url_port) = parse_host(&host).map_err(refused)?;
        if url_port.is_some() && given_port.is_some() {
            logger.log_printf("make: Supplied URL with port, ignoring -statsport\n");
        }
        let port = url_port.unwrap_or(port);
        let (prefix, suffix) =
            (args.get_arg("-statsprefix", "")?, args.get_arg("-statssuffix", "")?);
        let sender = RawSender::new(&host, port, batch_size, interval_ms, Arc::clone(logger))
            .map_err(|e| refused(&e))?;
        logger
            .log_printf(&format!("StatsdClient initialized to transmit stats to {host}:{port}\n"));
        let part = |s: &str, form: fn(&str) -> String| match undelimited(s) {
            "" => String::new(),
            s => form(s),
        };
        Ok(Some(Arc::new(StatsdClient {
            sender,
            rng: Mutex::new(FastRandom::with_seed(dashd_random::get_rand_hash())),
            prefix: part(&prefix, |s| format!("{s}.")),
            suffix: part(&suffix, |s| format!(".{s}")),
        })))
    }

    /// Sends the metric `event` holds.
    // Core: v24.0.7 src/stats/client.cpp:266-294 _send
    pub(crate) fn send(&self, event: &Event<'_>) {
        let mut rate = Rate(None);
        event.record(&mut rate);
        if rate.0.is_some_and(|rate| !self.sampled(rate)) {
            return;
        }
        let mut metric = Metric::default();
        event.record(&mut metric);
        let Metric {
            key,
            value,
            kind,
        } = metric;
        debug_assert!(!kind.is_empty(), "the metric {key} has no value");
        let mut message = format!("{}{key}{}:{value}|{kind}", self.prefix, self.suffix);
        if let Some(rate) = rate.0 {
            let _ = write!(message, "|@{rate:.2}");
        }
        self.sender.send(message.into());
    }

    /// Whether this time a metric is sent that is sent at `rate`.
    fn sampled(&self, rate: f64) -> bool {
        const BITS: u32 = 24;
        let draw = self.rng.lock().unwrap_or_else(PoisonError::into_inner).randbits(BITS);
        draw as f64 <= rate * f64::from(1 << BITS)
    }
}

fn refused(why: &str) -> InitFailure {
    InitFailure::Error(format!("Cannot init Statsd client ({why})"))
}

fn non_negative(args: &ArgsManager, name: &str, default: i64) -> Result<u64, InitFailure> {
    u64::try_from(args.get_int_arg(name, default)?)
        .map_err(|_| refused(&format!("{name} cannot be configured with a negative value.")))
}

/// `-statshost`'s host and port: a bare host as it is, or a `udp://` URL's.
// Core: v24.0.7 src/stats/client.cpp:169-213
fn parse_host(arg: &str) -> Result<(String, Option<u16>), &'static str> {
    let Some((scheme, rest)) = arg.split_once("://") else {
        return Ok((arg.to_owned(), None));
    };
    if scheme.is_empty() {
        return Err("No text before the scheme delimiter, malformed URL");
    }
    if !scheme.eq_ignore_ascii_case("udp") {
        return Err("Unsupported URL scheme, must begin with udp://");
    }
    // The path is dropped: from the first slash after the last colon, if there is one.
    let after = rest.rfind(':').map_or(0, |colon| colon + 1);
    let end = rest[after..].find('/').map_or(rest.len(), |slash| after + slash);
    let (host, port) = if after == 0 {
        (&rest[..end], 0)
    } else {
        split_host_port(&rest[..end], 0)
    };
    if host.is_empty() {
        return Err("No host specified, malformed URL");
    }
    Ok((host.to_owned(), (port != 0).then_some(port)))
}

/// A prefix or suffix without one delimiter at each end.
fn undelimited(s: &str) -> &str {
    let s = s.strip_prefix('.').unwrap_or(s);
    s.strip_suffix('.').unwrap_or(s)
}

/// Core's `LookupHost(host, /*fAllowLookup=*/true)`. As the node's other lookups, it never asks
/// the DNS for an overlay network's name.
// Core: netbase.cpp:142-192
fn lookup_host(host: &str) -> Option<NetAddr> {
    let host = host.strip_prefix('[').and_then(|h| h.strip_suffix(']')).unwrap_or(host);
    if let Some(addr) = dash_p2p::lookup::lookup_host(host) {
        return Some(addr);
    }
    let lower = host.to_ascii_lowercase();
    if host.is_empty()
        || host.contains('\0')
        || lower.ends_with(".onion")
        || lower.ends_with(".i2p")
    {
        return None;
    }
    let found = dashd_net::resolver::wrapped_getaddrinfo(host, true);
    found.into_iter().find(|addr| !addr.is_internal())
}

/// A metric's sample rate, below 1.
struct Rate(Option<f64>);

impl Visit for Rate {
    fn record_f64(&mut self, field: &Field, value: f64) {
        if field.name() == "rate" {
            self.0 = Some(value);
        }
    }

    fn record_debug(&mut self, _: &Field, _: &dyn fmt::Debug) {}
}

/// A metric's key, value and statsd type, from its event's fields.
#[derive(Default)]
struct Metric {
    key: String,
    value: String,
    kind: &'static str,
}

impl Metric {
    fn set(&mut self, field: &Field, value: fmt::Arguments<'_>) {
        self.kind = match field.name() {
            "count" => "c",
            "gauge" => "g",
            "timing" => "ms",
            other => {
                debug_assert!(false, "no such metric type: {other}");
                return;
            }
        };
        let _ = write!(self.value, "{value}");
    }
}

/// Core's `%f` prints an integer as it is and a `double` with six decimals.
impl Visit for Metric {
    fn record_i64(&mut self, field: &Field, value: i64) {
        self.set(field, format_args!("{value}"));
    }

    fn record_u64(&mut self, field: &Field, value: u64) {
        self.set(field, format_args!("{value}"));
    }

    fn record_f64(&mut self, field: &Field, value: f64) {
        if field.name() != "rate" {
            self.set(field, format_args!("{value:.6}"));
        }
    }

    fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
        if field.name() == "message" {
            let _ = write!(self.key, "{value:?}");
        } else {
            self.set(field, format_args!("{value:?}"));
        }
    }
}
