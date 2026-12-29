//! NAT-PMP (RFC 6886) as Core does it through libnatpmp: the external address, then a mapping of
//! the listen port, renewed until the interrupt and removed after it.

use std::net::{Ipv4Addr, SocketAddr};
use std::time::Duration;

use dash_p2p::{NetAddr, Service};
use tokio::net::UdpSocket;
use tokio::sync::watch;
use tokio::time::{Instant, timeout_at};

use super::{Learned, REANNOUNCE_PERIOD, unless_interrupted};

const NATPMP_PORT: u16 = 5351;
/// The lifetime Core asks for, in seconds.
const LIFETIME: u32 = 3600;
/// The first wait for an answer; each resend doubles it.
const FIRST_RETRY: Duration = Duration::from_millis(250);
const MAX_RETRIES: u32 = 9;

/// libnatpmp's error numbers, which Core logs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(i32)]
enum Error {
    Socket = -2,
    CannotGetGateway = -3,
    RecvFrom = -5,
    NoGatewaySupport = -7,
    Connect = -8,
    Send = -10,
    UnsupportedVersion = -14,
    UnsupportedOpcode = -15,
    Undefined = -49,
    NotAuthorized = -51,
    NetworkFailure = -52,
    OutOfResources = -53,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", *self as i32)
    }
}

/// How a request failed: the first send, or anything after it, which Core logs apart.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Failure {
    Send(Error),
    Response(Error),
}

impl Failure {
    /// Core's log line; `send` and `what` name the libnatpmp call and what was asked for.
    fn log(self, send: &str, what: &str) {
        match self {
            Self::Send(e) => tracing::info!("natpmp: {send}() failed with {e} error."),
            Self::Response(Error::NoGatewaySupport) => {
                tracing::info!("natpmp: The gateway does not support NAT-PMP.");
            }
            Self::Response(e) => tracing::info!(
                "natpmp: readnatpmpresponseorretry() for {what} failed with {e} error."
            ),
        }
    }
}

/// A gateway's answer to the request it was read for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Response {
    PublicAddress(Ipv4Addr),
    Mapping {
        public_port: u16,
        lifetime: u32,
    },
}

/// One `natpmp_t`: a socket connected to the gateway.
struct Client(UdpSocket);

impl Client {
    // libnatpmp: natpmp.c initnatpmp
    async fn connect(gateway: Option<Ipv4Addr>, port: u16) -> Result<Self, Error> {
        let sock = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).await.map_err(|_| Error::Socket)?;
        let gateway = gateway.ok_or(Error::CannotGetGateway)?;
        sock.connect((gateway, port)).await.map_err(|_| Error::Connect)?;
        Ok(Self(sock))
    }

    /// Sends `request` and waits for its answer, with libnatpmp's nine sends over 128 seconds.
    // libnatpmp: natpmp.c sendnatpmprequest, readnatpmpresponseorretry
    async fn request(&self, request: &[u8]) -> Result<Response, Failure> {
        let send = async || self.0.send(request).await.map_err(|_| Error::Send);
        send().await.map_err(Failure::Send)?;
        let mut wait = FIRST_RETRY;
        let mut retry_at = Instant::now() + wait;
        let mut sends = 1;
        loop {
            let mut buf = [0; 16];
            match timeout_at(retry_at, self.0.recv(&mut buf)).await {
                Ok(Ok(n)) => {
                    if let Some(answer) = parse(request, &buf[..n]) {
                        return answer.map_err(Failure::Response);
                    }
                }
                Ok(Err(e)) => return Err(Failure::Response(recv_error(&e))),
                Err(_) => {}
            }
            if Instant::now() < retry_at {
                continue;
            }
            if sends == MAX_RETRIES {
                return Err(Failure::Response(Error::NoGatewaySupport));
            }
            wait *= 2;
            retry_at += wait;
            sends += 1;
            send().await.map_err(Failure::Response)?;
        }
    }
}

fn recv_error(e: &std::io::Error) -> Error {
    match e.kind() {
        std::io::ErrorKind::ConnectionRefused => Error::NoGatewaySupport,
        _ => Error::RecvFrom,
    }
}

/// The answer in `buf` to `request`; `None` for a late answer to an earlier request and for one
/// cut short, which are skipped.
///
/// libnatpmp takes a late address answer as the mapping's, so that Core's mapping fails and is
/// tried again five minutes later, and reads a short answer as if zeros followed it.
// libnatpmp: natpmp.c readnatpmpresponse
fn parse(request: &[u8], buf: &[u8]) -> Option<Result<Response, Error>> {
    let be16 = |at: usize| u16::from_be_bytes([buf[at], buf[at + 1]]);
    let of_other = |op: u8| (128..=130).contains(&op) && op != 128 + request[1];
    if buf.len() < 4 || buf[0] == 0 && of_other(buf[1]) {
        return None;
    }
    let error = match (buf[0], buf[1], be16(2)) {
        (0, 128..=130, 0) => None,
        (0, 128..=130, 2) => Some(Error::NotAuthorized),
        (0, 128..=130, 3) => Some(Error::NetworkFailure),
        (0, 128..=130, 4) => Some(Error::OutOfResources),
        (1.., ..) | (0, 128..=130, 1) => Some(Error::UnsupportedVersion),
        (0, 128..=130, 6..) => Some(Error::Undefined),
        _ => Some(Error::UnsupportedOpcode),
    };
    if let Some(e) = error {
        return Some(Err(e));
    }
    let whole = if request[1] == 0 {
        12
    } else {
        16
    };
    if buf.len() < whole || request.get(4..6).is_some_and(|port| port != &buf[8..10]) {
        return None;
    }
    let value = [buf[8], buf[9], buf[10], buf[11]];
    Some(Ok(if request[1] == 0 {
        Response::PublicAddress(value.into())
    } else {
        Response::Mapping {
            public_port: be16(10),
            lifetime: u32::from_be_bytes([buf[12], buf[13], buf[14], buf[15]]),
        }
    }))
}

// libnatpmp: natpmp.c sendnewportmappingrequest
fn mapping_request(private_port: u16, public_port: u16, lifetime: u32) -> [u8; 12] {
    let mut out = [0; 12];
    // The opcode for TCP.
    out[1] = 2;
    out[4..6].copy_from_slice(&private_port.to_be_bytes());
    out[6..8].copy_from_slice(&public_port.to_be_bytes());
    out[8..].copy_from_slice(&lifetime.to_be_bytes());
    out
}

/// Core's `ProcessNatpmp`: maps `private_port` until the interrupt or the first failure, telling
/// `learned` the external address once.
// Core: mapport.cpp:55-151
pub(super) async fn process(
    gateway: Option<Ipv4Addr>,
    private_port: u16,
    learned: Option<Learned<'_>>,
    interrupt: &mut watch::Receiver<bool>,
) {
    process_on(gateway, NATPMP_PORT, private_port, learned, interrupt).await;
}

async fn process_on(
    gateway: Option<Ipv4Addr>,
    natpmp_port: u16,
    private_port: u16,
    mut learned: Option<Learned<'_>>,
    interrupt: &mut watch::Receiver<bool>,
) {
    let client = match Client::connect(gateway, natpmp_port).await {
        Ok(client) => client,
        Err(e) => {
            tracing::info!("natpmp: initnatpmp() failed with {e} error.");
            return;
        }
    };
    let ip = match unless_interrupted(interrupt, client.request(&[0, 0])).await {
        Some(Ok(Response::PublicAddress(ip))) => ip,
        Some(Ok(Response::Mapping {
            ..
        }))
        | None => return,
        Some(Err(e)) => {
            e.log("sendpublicaddressrequest", "public address");
            return;
        }
    };
    let mut public_port = 0;
    loop {
        let suggested = if public_port == 0 {
            private_port
        } else {
            public_port
        };
        let request = mapping_request(private_port, suggested, LIFETIME);
        match unless_interrupted(interrupt, client.request(&request)).await {
            Some(Ok(Response::Mapping {
                public_port: port,
                lifetime: 1..,
            })) => {
                public_port = port;
                let addr = SocketAddr::from((ip, port));
                let external = Service::new(NetAddr::from_ip(addr.ip()), port);
                if let Some(learned) = learned.take() {
                    learned(external);
                }
                tracing::info!("natpmp: Port mapping successful. External address = {addr}");
            }
            Some(Ok(_)) => {
                tracing::info!("natpmp: Port mapping failed.");
                break;
            }
            Some(Err(e)) => {
                e.log("sendnewportmappingrequest", "port mapping");
                break;
            }
            None => break,
        }
        if unless_interrupted(interrupt, tokio::time::sleep(REANNOUNCE_PERIOD)).await.is_none() {
            break;
        }
    }
    // Lifetime 0 removes the mapping; Core does not wait for the answer.
    match client.0.send(&mapping_request(private_port, public_port, 0)).await {
        Ok(_) => tracing::info!("natpmp: Port mapping removed successfully."),
        Err(_) => tracing::info!(
            "natpmp: sendnewportmappingrequest(0) failed with {} error.",
            Error::Send
        ),
    }
}

#[cfg(test)]
#[path = "natpmp_tests.rs"]
mod tests;
