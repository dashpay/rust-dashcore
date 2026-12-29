//! UPnP IGD as Core does it through miniupnpc: SSDP discovery, the device description, then SOAP
//! commands to the connected WAN service. The mapping is renewed until the interrupt and removed
//! after it.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;

use dash_p2p::{NetAddr, Service};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::watch;
use tokio::time::{Instant, timeout};

use super::{Learned, REANNOUNCE_PERIOD, unless_interrupted};

const SSDP: (Ipv4Addr, u16) = (Ipv4Addr::new(239, 255, 255, 250), 1900);
/// `upnpDiscover`'s delay: how long the answers to each search are waited for.
const DISCOVER_DELAY: Duration = Duration::from_millis(2000);
/// What is searched for, in turn, until a search finds a device.
const SEARCHES: [&str; 4] = [
    "urn:schemas-upnp-org:device:InternetGatewayDevice:1",
    "urn:schemas-upnp-org:service:WANIPConnection:1",
    "urn:schemas-upnp-org:service:WANPPPConnection:1",
    "upnp:rootdevice",
];
/// How many answers to a search are kept.
const MAX_DEVICES: usize = 16;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(3);
/// The longest wait for the next part of an HTTP response.
const READ_TIMEOUT: Duration = Duration::from_secs(5);
/// Where a response is cut off, in bytes and in time; miniupnpc has no limits.
const MAX_RESPONSE: usize = 1 << 20;
const RESPONSE_TIMEOUT: Duration = Duration::from_secs(20);
/// Where a field of a device description is cut off, in bytes.
const MAX_FIELD: usize = 127;

/// miniupnpc's result codes; a positive one is the gateway's own.
const UNKNOWN_ERROR: i32 = -1;
const HTTP_ERROR: i32 = -3;

/// Core's `ProcessUpnp`: maps `port` until the interrupt or the first failure, telling
/// `learned` the external address. `description` names the mapping on the gateway.
// Core: mapport.cpp:120-196
pub(super) async fn process(
    port: u16,
    description: &str,
    learned: Option<Learned<'_>>,
    interrupt: &mut watch::Receiver<bool>,
) {
    process_on(SSDP.into(), port, description, learned, interrupt).await;
}

async fn process_on(
    ssdp: SocketAddr,
    port: u16,
    description: &str,
    learned: Option<Learned<'_>>,
    interrupt: &mut watch::Receiver<bool>,
) {
    let igd = match unless_interrupted(interrupt, find_igd(ssdp)).await {
        Some(Some(igd)) => igd,
        Some(None) => {
            tracing::info!("No valid UPnP IGDs found");
            return;
        }
        None => return,
    };
    if let Some(learned) = learned {
        match unless_interrupted(interrupt, igd.external_ip()).await {
            Some(Err(code)) => tracing::info!("UPnP: GetExternalIPAddress() returned {code}"),
            Some(Ok(ip)) if ip.is_empty() => {
                tracing::info!("UPnP: GetExternalIPAddress failed.");
            }
            Some(Ok(ip)) => {
                if let Ok(ip) = ip.parse::<IpAddr>() {
                    tracing::info!("UPnP: ExternalIPAddress = {ip}");
                    learned(Service::new(NetAddr::from_ip(ip), port));
                }
            }
            None => return,
        }
    }
    let port = port.to_string();
    let lan = igd.lan.to_string();
    let add = [
        ("NewRemoteHost", ""),
        ("NewExternalPort", &port),
        ("NewProtocol", "TCP"),
        ("NewInternalPort", &port),
        ("NewInternalClient", &lan),
        ("NewEnabled", "1"),
        ("NewPortMappingDescription", description),
        ("NewLeaseDuration", "0"),
    ];
    loop {
        // Not cut short by the interrupt, so that the removal below follows its answer.
        if let Err(code) = igd.command("AddPortMapping", &add).await {
            let why = error_text(code);
            tracing::info!("AddPortMapping({port}, {port}, {lan}) failed with code {code} ({why})");
            break;
        }
        tracing::info!("UPnP Port Mapping successful.");
        if unless_interrupted(interrupt, tokio::time::sleep(REANNOUNCE_PERIOD)).await.is_none() {
            break;
        }
    }
    let removed = igd.command("DeletePortMapping", &add[..3]).await;
    tracing::info!("UPNP_DeletePortMapping() returned: {}", removed.err().unwrap_or(0));
}

/// The first gateway that is connected and has a public address: `UPNP_GetValidIGD`'s result 1,
/// the only one Core uses.
// miniupnpc: miniupnpc.c upnpDiscoverDevices, UPNP_GetValidIGD
async fn find_igd(ssdp: SocketAddr) -> Option<Igd> {
    for location in discover(ssdp).await {
        let Some((description, lan)) = get(&location).await else {
            continue;
        };
        let description = Description::parse(&description);
        if !description.is_igd {
            continue;
        }
        for service in description.wan {
            let Some(igd) = Igd::new(&location, &description.base, service, lan) else {
                continue;
            };
            if igd.is_connected().await
                && igd.external_ip().await.is_ok_and(|ip| ip.parse().is_ok_and(is_public))
            {
                return Some(igd);
            }
        }
    }
    None
}

/// The description URLs of the devices that answer the first search with an answer, the latest
/// first. miniupnpc first asks a local `minissdpd`; rdashd does not.
/// An answer counts only when it comes from the device that it names.
// miniupnpc: minissdpc.c ssdpDiscoverDevices
async fn discover(ssdp: SocketAddr) -> Vec<String> {
    let mut found: Vec<(String, String, String)> = Vec::new();
    let Ok(sock) = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).await else {
        return Vec::new();
    };
    let _ = sock.set_multicast_ttl_v4(2);
    for (i, target) in SEARCHES.into_iter().enumerate() {
        let search = format!(
            "M-SEARCH * HTTP/1.1\r\nHOST: {}:{}\r\nST: {target}\r\nMAN: \"ssdp:discover\"\r\nMX: {}\r\n\r\n",
            SSDP.0,
            SSDP.1,
            DISCOVER_DELAY.as_secs()
        );
        if sock.send_to(search.as_bytes(), ssdp).await.is_err() && i + 1 < SEARCHES.len() {
            continue;
        }
        let start = Instant::now();
        let mut buf = [0; 1536];
        while start.elapsed() <= DISCOVER_DELAY && found.len() < MAX_DEVICES {
            let Ok(Ok((n, from))) = timeout(DISCOVER_DELAY, sock.recv_from(&mut buf)).await else {
                break;
            };
            if let Some(device) = parse_search_reply(&buf[..n])
                && is_on_sender(&device.0, from.ip())
                && !found.contains(&device)
            {
                found.insert(0, device);
            }
        }
        if !found.is_empty() {
            break;
        }
    }
    found.into_iter().map(|(location, ..)| location).collect()
}

/// Whether `location` is on the host that sent it, which has an address of a local network.
fn is_on_sender(location: &str, sender: IpAddr) -> bool {
    split_url(location).is_some_and(|(host, ..)| sender == host && !is_public(host))
}

/// An SSDP answer's `LOCATION`, `ST` and `USN`; `None` without the first two.
// miniupnpc: minissdpc.c parseMSEARCHReply
fn parse_search_reply(reply: &[u8]) -> Option<(String, String, String)> {
    let reply = String::from_utf8_lossy(reply);
    let field = |name: &str| {
        let mut lines = reply.lines().filter_map(|l| l.split_once(':'));
        let (_, value) = lines.rfind(|(key, _)| key.eq_ignore_ascii_case(name))?;
        Some(value.trim_start_matches(' ').to_owned())
    };
    Some((field("location")?, field("st")?, field("usn").unwrap_or_default()))
}

/// A gateway's WAN service.
struct Igd {
    control: String,
    service: String,
    /// Our address towards the gateway.
    lan: IpAddr,
}

impl Igd {
    /// `service` of the description that came from `location`; `None` when its URL is on another
    /// host, or when it has text that must not go into a request.
    fn new(location: &str, base: &str, service: WanService, lan: IpAddr) -> Option<Self> {
        let control = absolute_url(base, location, &service.control);
        let same_host = split_url(&control)?.0 == split_url(location)?.0;
        (same_host && is_one_word(&service.kind)).then_some(Self {
            control,
            service: service.kind,
            lan,
        })
    }

    // miniupnpc: miniupnpc.c UPNPIGD_IsConnected
    async fn is_connected(&self) -> bool {
        match self.post("GetStatusInfo", &[]).await {
            Some(answer) => {
                matches!(value(&answer, "NewConnectionStatus").as_deref(), Some("Connected" | "Up"))
            }
            None => false,
        }
    }

    // miniupnpc: upnpcommands.c UPNP_GetExternalIPAddress
    async fn external_ip(&self) -> Result<String, i32> {
        let answer = self.command("GetExternalIPAddress", &[]).await?;
        value(&answer, "NewExternalIPAddress").ok_or(UNKNOWN_ERROR)
    }

    /// Runs `action` with `args`; an `errorCode` in the answer is its error.
    async fn command(&self, action: &str, args: &[(&str, &str)]) -> Result<Vec<u8>, i32> {
        let answer = self.post(action, args).await.ok_or(HTTP_ERROR)?;
        match value(&answer, "errorCode") {
            Some(code) => Err(code.trim().parse().unwrap_or(UNKNOWN_ERROR)),
            None => Ok(answer),
        }
    }

    // miniupnpc: miniupnpc.c simpleUPnPcommand2, minisoap.c soapPostSubmit
    async fn post(&self, action: &str, args: &[(&str, &str)]) -> Option<Vec<u8>> {
        let service = &self.service;
        let args: String = args.iter().map(|(k, v)| format!("<{k}>{v}</{k}>")).collect();
        let body = format!(
            "<?xml version=\"1.0\"?>\r\n<s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\" s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\"><s:Body><u:{action} xmlns:u=\"{service}\">{args}</u:{action}></s:Body></s:Envelope>\r\n"
        );
        let (host, port, path) = split_url(&self.control)?;
        let port_suffix = if port == 80 {
            String::new()
        } else {
            format!(":{port}")
        };
        let request = format!(
            "POST {path} HTTP/1.1\r\nHost: {host}{port_suffix}\r\nUser-Agent: UPnP/1.1\r\nContent-Length: {}\r\nContent-Type: text/xml; charset=\"utf-8\"\r\nSOAPAction: \"{service}#{action}\"\r\nConnection: Close\r\nCache-Control: no-cache\r\nPragma: no-cache\r\n\r\n{body}",
            body.len()
        );
        exchange(host, port, &request).await.map(|(answer, _)| answer)
    }
}

/// The document at `url` and our address on the connection.
// miniupnpc: miniwget.c miniwget3
async fn get(url: &str) -> Option<(Vec<u8>, IpAddr)> {
    let (host, port, path) = split_url(url)?;
    let request = format!(
        "GET {path} HTTP/1.1\r\nHost: {host}:{port}\r\nConnection: Close\r\nUser-Agent: UPnP/1.1\r\n\r\n"
    );
    exchange(host, port, &request).await
}

/// Sends `request` whole and reads the response's body; `None` when there is none.
async fn exchange(host: Ipv4Addr, port: u16, request: &str) -> Option<(Vec<u8>, IpAddr)> {
    let connect = TcpStream::connect((host, port));
    let mut stream = timeout(CONNECT_TIMEOUT, connect).await.ok()?.ok()?;
    let local = stream.local_addr().ok()?.ip();
    timeout(CONNECT_TIMEOUT, stream.write_all(request.as_bytes())).await.ok()?.ok()?;
    let mut response = Vec::new();
    let mut buf = [0; 2048];
    let start = Instant::now();
    let mut framing = Framing::default();
    let mut whole = None;
    while response.len() < MAX_RESPONSE && start.elapsed() < RESPONSE_TIMEOUT && whole != Some(true)
    {
        match timeout(READ_TIMEOUT, stream.read(&mut buf)).await {
            Ok(Ok(n)) if n > 0 => response.extend_from_slice(&buf[..n]),
            _ => break,
        }
        whole = framing.whole(&response);
    }
    // One cut short may have lost its `errorCode`. miniupnpc takes it as it is.
    if whole == Some(false) {
        return None;
    }
    let body = body(&response);
    (!body.is_empty()).then_some((body, local))
}

/// The headers as text and the rest; `None` until the headers have ended.
fn split_headers(response: &[u8]) -> Option<(String, &[u8])> {
    let ends =
        |end: &[u8]| response.windows(end.len()).position(|w| w == end).map(|at| at + end.len());
    let at = [ends(b"\r\n\r\n"), ends(b"\n\n")].into_iter().flatten().min()?;
    Some((String::from_utf8_lossy(&response[..at]).into_owned(), &response[at..]))
}

fn header<'a>(headers: &'a str, name: &str) -> Option<&'a str> {
    let fields = headers.lines().skip(1).filter_map(|l| l.split_once(':'));
    fields.filter(|(key, _)| key.eq_ignore_ascii_case(name)).last().map(|(_, value)| value.trim())
}

fn is_chunked(headers: &str) -> bool {
    let encoding = header(headers, "transfer-encoding").unwrap_or_default();
    encoding.get(..7).is_some_and(|e| e.eq_ignore_ascii_case("chunked"))
}

/// The body's length by `Content-Length`; miniupnpc reads to the end for 0.
fn content_length(headers: &str) -> Option<usize> {
    header(headers, "content-length")?.parse().ok().filter(|&n| n > 0)
}

/// How far a growing response has been framed, so that a read costs no more than its own bytes.
#[derive(Default)]
struct Framing {
    body: Option<Body>,
    /// Where the headers, or the size line of the next chunk, start.
    at: usize,
    /// Up to where their end has been looked for.
    searched: usize,
    /// The length below which there is nothing new to learn.
    need: usize,
}

#[derive(Clone, Copy)]
enum Body {
    /// Ends with the connection.
    Open,
    /// Ends at `need`.
    Sized,
    Chunked,
}

impl Framing {
    /// Whether `response`, which has only grown since the last call, is whole by its chunks or its
    /// `Content-Length`; `None` when it has neither, so that it lasts until the connection ends.
    fn whole(&mut self, response: &[u8]) -> Option<bool> {
        if self.body.is_none() {
            // The end may have begun in the last three bytes of the read before.
            let new = &response[self.searched.saturating_sub(3)..];
            self.searched = response.len();
            if !new.windows(2).any(|w| w == b"\n\n") && !new.windows(4).any(|w| w == b"\r\n\r\n") {
                return None;
            }
            let (headers, rest) = split_headers(response)?;
            self.at = response.len() - rest.len();
            self.searched = self.at;
            self.body = Some(if is_chunked(&headers) {
                Body::Chunked
            } else if let Some(n) = content_length(&headers) {
                self.need = self.at.saturating_add(n);
                Body::Sized
            } else {
                Body::Open
            });
        }
        match self.body? {
            Body::Open => None,
            Body::Sized => Some(response.len() >= self.need),
            Body::Chunked => Some(self.last_chunk(response)),
        }
    }

    /// Whether the last chunk is there.
    fn last_chunk(&mut self, response: &[u8]) -> bool {
        while response.len() >= self.need {
            let Some(line) = response[self.searched..].iter().position(|&b| b == b'\n') else {
                self.searched = response.len();
                return false;
            };
            let line = self.searched + line;
            let Some(size) = chunk_size(&response[self.at..line]) else {
                return true;
            };
            let end = (line + 1).saturating_add(size);
            // The line end after the chunk, or the shortest size line when there is none.
            self.need = end.saturating_add(2);
            if response.len() >= self.need {
                self.at = response.len() - after_line_end(&response[end..]).len();
                self.searched = self.at;
            }
        }
        false
    }
}

// miniupnpc: miniwget.c getHTTPResponse
fn body(response: &[u8]) -> Vec<u8> {
    let Some((headers, rest)) = split_headers(response) else {
        return Vec::new();
    };
    let mut body = if is_chunked(&headers) {
        unchunk(rest)
    } else {
        rest.to_vec()
    };
    body.truncate(content_length(&headers).unwrap_or(usize::MAX));
    body
}

/// The chunks in `rest` joined.
fn unchunk(mut rest: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    while let Some(end) = rest.iter().position(|&b| b == b'\n') {
        let Some(size) = chunk_size(&rest[..end]) else {
            break;
        };
        let data = &rest[end + 1..];
        out.extend_from_slice(&data[..size.min(data.len())]);
        rest = after_line_end(data.get(size..).unwrap_or_default());
    }
    out
}

/// The size a chunk's first line gives; `None` for the last chunk and for no size at all.
fn chunk_size(line: &[u8]) -> Option<usize> {
    let digits = line.split(|b| !b.is_ascii_hexdigit()).next()?;
    usize::from_str_radix(str::from_utf8(digits).ok()?, 16).ok().filter(|&size| size > 0)
}

/// `rest` without the line end it may start with.
fn after_line_end(rest: &[u8]) -> &[u8] {
    let rest = rest.strip_prefix(b"\r").unwrap_or(rest);
    rest.strip_prefix(b"\n").unwrap_or(rest)
}

/// Whether `text` has no space, line end or other control character.
fn is_one_word(text: &str) -> bool {
    !text.bytes().any(|b| b <= b' ' || b == 0x7f)
}

/// `url`'s host, port and path, which must be there. It takes no host name, so that nothing is
/// looked up, and no URL that would break the request's lines.
// miniupnpc: miniwget.c parseURL
fn split_url(url: &str) -> Option<(Ipv4Addr, u16, &str)> {
    let rest = url.strip_prefix("http://").filter(|_| is_one_word(url))?;
    let (host, path) = rest.split_at(rest.find('/')?);
    let (host, port) = match host.split_once(':') {
        Some((host, port)) => (host, port.parse().ok()?),
        None => (host, 80),
    };
    Some((host.parse().ok()?, port, path))
}

/// `url` as it is, or on the host of `base`, by default of `location`.
// miniupnpc: miniupnpc.c build_absolute_url
fn absolute_url(base: &str, location: &str, url: &str) -> String {
    if url.starts_with("http://") {
        return url.to_owned();
    }
    let base = if base.is_empty() {
        location
    } else {
        base
    };
    let host_end = base.get(7..).and_then(|rest| rest.find('/')).map_or(base.len(), |at| at + 7);
    let slash = if url.starts_with('/') {
        ""
    } else {
        "/"
    };
    format!("{}{slash}{url}", &base[..host_end])
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct WanService {
    kind: String,
    control: String,
}

/// What Core needs of a device description.
#[derive(Debug, Default, PartialEq, Eq)]
struct Description {
    base: String,
    is_igd: bool,
    /// The WAN IP or PPP connection services: the first, and the last of any others.
    wan: Vec<WanService>,
}

impl Description {
    // miniupnpc: igd_desc_parse.c
    fn parse(xml: &[u8]) -> Self {
        let mut out = Self::default();
        let mut service = WanService::default();
        let mut element = Vec::new();
        parse_xml(xml, |event| match event {
            Xml::Start(name) => {
                element = name.to_vec();
                if name == b"service" {
                    service = WanService::default();
                }
            }
            Xml::Text(text) => {
                let field = match element.as_slice() {
                    b"URLBase" => &mut out.base,
                    b"serviceType" => &mut service.kind,
                    b"controlURL" => &mut service.control,
                    _ => return,
                };
                let text = &text[..text.len().min(MAX_FIELD)];
                *field = String::from_utf8_lossy(text).into_owned();
            }
            Xml::End(b"service") => {
                let kind = service.kind.strip_prefix("urn:schemas-upnp-org:service:");
                match kind.and_then(|k| k.split_once(':')) {
                    Some(("WANCommonInterfaceConfig", _)) => out.is_igd = true,
                    Some(("WANIPConnection" | "WANPPPConnection", _)) => {
                        out.wan.truncate(1);
                        out.wan.push(service.clone());
                    }
                    _ => {}
                }
            }
            Xml::End(_) => {}
        });
        out
    }
}

/// The last value of the innermost element `name` in a SOAP answer; an empty one counts.
// miniupnpc: upnpreplyparse.c
fn value(xml: &[u8], name: &str) -> Option<String> {
    let mut found = None;
    let mut open: Option<(Vec<u8>, String)> = None;
    parse_xml(xml, |event| match event {
        Xml::Start(name) => open = Some((name.to_vec(), String::new())),
        Xml::Text(text) => {
            if let Some((_, value)) = &mut open {
                *value = String::from_utf8_lossy(text).into_owned();
            }
        }
        Xml::End(_) => {
            if let Some((element, value)) = open.take()
                && element == name.as_bytes()
            {
                found = Some(value);
            }
        }
    });
    found
}

enum Xml<'a> {
    /// An element's name without its namespace.
    Start(&'a [u8]),
    /// The text right after a start tag, up to the end tag.
    Text(&'a [u8]),
    /// An end tag's name, with its namespace.
    End(&'a [u8]),
}

/// miniupnpc's lenient XML reader: no nesting check, no entities, attributes skipped, and an
/// element closed by its own start tag has no `End`.
// miniupnpc: minixml.c
fn parse_xml<'a>(xml: &'a [u8], mut each: impl FnMut(Xml<'a>)) {
    let mut rest = xml;
    // Skips to the first of `ends`, returning what is before it.
    fn until<'b>(rest: &mut &'b [u8], ends: &[u8]) -> Option<&'b [u8]> {
        let at = rest.iter().position(|b| ends.contains(b))?;
        let (before, after) = rest.split_at(at);
        *rest = after;
        Some(before)
    }
    fn past<'b>(rest: &mut &'b [u8], end: &[u8]) -> Option<&'b [u8]> {
        let at = rest.windows(end.len()).position(|w| w == end)?;
        let before = &rest[..at];
        *rest = &rest[at + end.len()..];
        Some(before)
    }
    let mut step = || -> Option<()> {
        until(&mut rest, b"<")?;
        if rest.starts_with(b"<!--") {
            rest = &rest[4..];
            past(&mut rest, b"-->")?;
            return Some(());
        }
        rest = &rest[1..];
        if rest.starts_with(b"?") {
            return Some(());
        }
        if let Some(end) = rest.strip_prefix(b"/") {
            rest = end;
            each(Xml::End(past(&mut rest, b">")?));
            return Some(());
        }
        let name = until(&mut rest, b" \t\r\n>/")?;
        let name = name.rsplit(|&b| b == b':').next().unwrap_or(name);
        if name.is_empty() {
            return Some(());
        }
        each(Xml::Start(name));
        loop {
            until(&mut rest, b">/\"'")?;
            let c = rest[0];
            rest = &rest[1..];
            match c {
                b'>' => break,
                b'/' => return Some(()),
                quote => past(&mut rest, &[quote])?,
            };
        }
        let text = rest;
        let blank = rest.iter().take_while(|b| b" \t\r\n".contains(b)).count();
        if let Some(cdata) = rest[blank..].strip_prefix(b"<![CDATA[") {
            rest = cdata;
            each(Xml::Text(past(&mut rest, b"]]>")?));
            return Some(());
        }
        until(&mut rest, b"<")?;
        let text = &text[..text.len() - rest.len()];
        if !text.is_empty() && rest.get(1) == Some(&b'/') {
            each(Xml::Text(text));
        }
        Some(())
    };
    while step().is_some() {}
}

/// Whether `ip` is an IPv4 address outside the private and reserved blocks.
// miniupnpc: addr_is_reserved.c
fn is_public(ip: Ipv4Addr) -> bool {
    const RESERVED: [([u8; 4], u32); 18] = [
        ([0, 0, 0, 0], 8),
        ([10, 0, 0, 0], 8),
        ([100, 64, 0, 0], 10),
        ([127, 0, 0, 0], 8),
        ([169, 254, 0, 0], 16),
        ([172, 16, 0, 0], 12),
        ([192, 0, 0, 0], 24),
        ([192, 0, 2, 0], 24),
        ([192, 31, 196, 0], 24),
        ([192, 52, 193, 0], 24),
        ([192, 88, 99, 0], 24),
        ([192, 168, 0, 0], 16),
        ([192, 175, 48, 0], 24),
        ([198, 18, 0, 0], 15),
        ([198, 51, 100, 0], 24),
        ([203, 0, 113, 0], 24),
        ([224, 0, 0, 0], 4),
        ([240, 0, 0, 0], 4),
    ];
    let ip = u32::from(ip);
    !RESERVED.iter().any(|&(block, bits)| (ip ^ u32::from_be_bytes(block)) >> (32 - bits) == 0)
}

// miniupnpc: upnperrors.c strupnperror
fn error_text(code: i32) -> &'static str {
    match code {
        UNKNOWN_ERROR => "Miniupnpc Unknown Error",
        HTTP_ERROR => "Miniupnpc HTTP error",
        0 => "Success",
        401 => "Invalid Action",
        402 => "Invalid Args",
        501 => "Action Failed",
        600 => "Argument Value Invalid",
        601 => "Argument Value Out of Range",
        602 => "Optional Action Not Implemented",
        603 => "Out of Memory",
        604 => "Human Intervention Required",
        605 => "String Argument Too Long",
        606 => "Action not authorized",
        701 => "PinholeSpaceExhausted",
        702 => "FirewallDisabled",
        703 => "InboundPinholeNotAllowed",
        704 => "NoSuchEntry",
        705 => "ProtocolNotSupported",
        706 => "InternalPortWildcardingNotAllowed",
        707 => "ProtocolWildcardingNotAllowed",
        708 => "InvalidLayer2Address",
        709 => "NoTrafficReceived",
        713 => "SpecifiedArrayIndexInvalid",
        714 => "NoSuchEntryInArray",
        715 => "WildCardNotPermittedInSrcIP",
        716 => "WildCardNotPermittedInExtPort",
        718 => "ConflictInMappingEntry",
        724 => "SamePortValuesRequired",
        725 => "OnlyPermanentLeasesSupported",
        726 => "RemoteHostOnlySupportsWildcard",
        727 => "ExternalPortOnlySupportsWildcard",
        728 => "NoPortMapsAvailable",
        729 => "ConflictWithOtherMechanisms",
        730 => "PortMappingNotFound",
        731 => "ReadOnly",
        732 => "WildCardNotPermittedInIntPort",
        733 => "InconsistentParameters",
        _ => "UnknownError",
    }
}

#[cfg(test)]
#[path = "upnp_tests.rs"]
mod tests;
