use std::sync::Arc;

use parking_lot::Mutex;

use super::*;

const PORT: u16 = 9999;

fn answer(opcode: u8, result: u16, value: [u8; 8]) -> [u8; 16] {
    let mut out = [0; 16];
    out[1] = opcode;
    out[2..4].copy_from_slice(&result.to_be_bytes());
    out[8..].copy_from_slice(&value);
    out
}

fn mapped(private: u16, public: u16, lifetime: u32) -> [u8; 16] {
    let request = mapping_request(private, public, lifetime);
    answer(130, 0, request[4..].try_into().unwrap())
}

/// What a scripted gateway does with a request.
type Script = Box<dyn FnMut(&[u8]) -> Vec<Vec<u8>> + Send>;

/// Runs `process_on` against a gateway that answers each request as `script` says, until it
/// ends or `interrupt_after` has passed. Returns the requests and the addresses learned.
async fn drive(
    mut script: Script,
    interrupt_after: Duration,
) -> (Vec<Vec<u8>>, Vec<Service>, Duration) {
    let gateway = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let port = gateway.local_addr().unwrap().port();
    let requests = Arc::new(Mutex::new(Vec::new()));
    let seen = Arc::clone(&requests);
    let server = tokio::spawn(async move {
        let mut buf = [0; 64];
        loop {
            let (n, from) = gateway.recv_from(&mut buf).await.unwrap();
            seen.lock().push(buf[..n].to_vec());
            for reply in script(&buf[..n]) {
                gateway.send_to(&reply, from).await.unwrap();
            }
        }
    });
    let learned = Mutex::new(Vec::new());
    let (tx, mut rx) = watch::channel(false);
    let start = Instant::now();
    tokio::spawn(async move {
        tokio::time::sleep(interrupt_after).await;
        let _ = tx.send(true);
        std::future::pending::<()>().await;
    });
    let learn = |s| learned.lock().push(s);
    process_on(Some(Ipv4Addr::LOCALHOST), port, PORT, Some(&learn), &mut rx).await;
    let took = start.elapsed();
    // Lets the gateway read the last request.
    tokio::time::sleep(Duration::from_millis(1)).await;
    server.abort();
    let requests = requests.lock().clone();
    (requests, learned.into_inner(), took)
}

const FOREVER: Duration = Duration::from_secs(1 << 30);

#[tokio::test(start_paused = true)]
async fn maps_renews_and_removes() {
    let script = Box::new(|request: &[u8]| {
        vec![match request[1] {
            0 => answer(128, 0, [203, 0, 113, 7, 0, 0, 0, 0])[..12].to_vec(),
            // The gateway picks another port.
            _ => mapped(PORT, 40000, 3600).to_vec(),
        }]
    });
    let (requests, learned, took) = drive(script, REANNOUNCE_PERIOD * 5 / 2).await;
    let want = [
        vec![0, 0],
        mapping_request(PORT, PORT, 3600).to_vec(),
        // A renewal asks for the port it got.
        mapping_request(PORT, 40000, 3600).to_vec(),
        mapping_request(PORT, 40000, 3600).to_vec(),
        mapping_request(PORT, 40000, 0).to_vec(),
    ];
    assert_eq!(requests, want);
    assert_eq!(requests[1], [0, 2, 0, 0, 0x27, 0x0f, 0x27, 0x0f, 0, 0, 0x0e, 0x10]);
    let ip = NetAddr::from_ip("203.0.113.7".parse().unwrap());
    assert_eq!(learned, [Service::new(ip, 40000)], "learned once");
    assert_eq!(took, REANNOUNCE_PERIOD * 5 / 2);
}

#[tokio::test(start_paused = true)]
async fn a_silent_gateway_gets_nine_requests_over_128_seconds() {
    let (requests, learned, took) = drive(Box::new(|_| Vec::new()), FOREVER).await;
    assert_eq!(requests, vec![vec![0, 0]; 9]);
    assert!(learned.is_empty());
    // 250 ms * (2^9 - 1).
    assert_eq!(took.as_millis(), 127_750);
}

#[tokio::test(start_paused = true)]
async fn an_interrupt_ends_the_wait_for_an_answer() {
    let (_, _, took) = drive(Box::new(|_| Vec::new()), Duration::from_secs(1)).await;
    assert_eq!(took, Duration::from_secs(1));
}

/// Core sends the removal after a failed mapping too, for external port 0 when none was mapped.
#[tokio::test(start_paused = true)]
async fn a_refused_or_expired_mapping_ends_the_attempt() {
    for refusal in [answer(130, 2, [0; 8]), mapped(PORT, PORT, 0)] {
        let script = Box::new(move |request: &[u8]| match request[1] {
            0 => vec![answer(128, 0, [203, 0, 113, 7, 0, 0, 0, 0]).to_vec()],
            _ if request[8..] == [0; 4] => Vec::new(),
            _ => vec![refusal.to_vec()],
        });
        let (requests, learned, _) = drive(script, FOREVER).await;
        assert_eq!(requests.len(), 3);
        assert_eq!(requests[2], mapping_request(PORT, 0, 0));
        assert!(learned.is_empty());
    }
}

/// Answers to a resent request, for another port or cut short do not end the wait for this one.
#[tokio::test(start_paused = true)]
async fn late_answers_are_skipped() {
    let address = answer(128, 0, [203, 0, 113, 7, 0, 0, 0, 0]).to_vec();
    let script = Box::new(move |request: &[u8]| match request[1] {
        0 => vec![address[..11].to_vec(), address.clone(), address.clone()],
        _ => vec![
            answer(128, 3, [0; 8]).to_vec(),
            mapped(PORT + 1, 1, 3600).to_vec(),
            mapped(PORT, PORT, 3600)[..15].to_vec(),
            Vec::new(),
            mapped(PORT, PORT, 3600).to_vec(),
        ],
    });
    let (requests, learned, _) = drive(script, Duration::from_secs(60)).await;
    assert_eq!(requests.len(), 3);
    let ip = NetAddr::from_ip("203.0.113.7".parse().unwrap());
    assert_eq!(learned, [Service::new(ip, PORT)]);
}

#[tokio::test]
async fn no_gateway_and_a_closed_port_are_told_apart() {
    use std::io::ErrorKind;
    assert_eq!(Client::connect(None, 1).await.err(), Some(Error::CannotGetGateway));
    assert_eq!(recv_error(&ErrorKind::ConnectionRefused.into()), Error::NoGatewaySupport);
    assert_eq!(recv_error(&ErrorKind::Other.into()), Error::RecvFrom);
}

#[test]
fn errors_have_libnatpmps_numbers() {
    let with = |version: u8, opcode: u8, result: u16| {
        let mut buf = answer(opcode, result, [0; 8]);
        buf[0] = version;
        parse(&[0, 0], &buf).unwrap().unwrap_err() as i32
    };
    assert_eq!(with(1, 128, 0), -14);
    assert_eq!(with(0, 127, 0), -15);
    assert_eq!(with(0, 131, 2), -15);
    assert_eq!(
        [1, 2, 3, 4, 5, 6, 99].map(|r| with(0, 128, r)),
        [-14, -51, -52, -53, -15, -49, -49]
    );
    assert_eq!(Error::NotAuthorized.to_string(), "-51");
}
