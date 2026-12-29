use std::net::UdpSocket;
use std::time::Duration;

use super::*;
use crate::init::{test_args, test_logger};
use crate::logging::CoreSubscriber;

/// A statsd server on a free port of 127.0.0.1.
fn server() -> (UdpSocket, u16) {
    let socket = UdpSocket::bind(("127.0.0.1", 0)).unwrap();
    socket.set_read_timeout(Some(Duration::from_secs(30))).unwrap();
    let port = socket.local_addr().unwrap().port();
    (socket, port)
}

fn receive(server: &UdpSocket) -> String {
    let mut buf = [0; 4096];
    let n = server.recv(&mut buf).unwrap();
    String::from_utf8(buf[..n].to_vec()).unwrap()
}

fn error(argv: &[&str]) -> String {
    let (logger, _) = test_logger();
    match StatsdClient::make(&test_args(argv), &logger) {
        Err(InitFailure::Error(text)) => text,
        Err(other) => panic!("{argv:?}: {other:?}"),
        Ok(client) => panic!("{argv:?} made a client: {}", client.is_some()),
    }
}

// Core: v24.0.7 src/stats/client.cpp:169-213
#[test]
fn the_host_argument_is_a_host_or_a_udp_url() {
    let host = |host: &str, port: Option<u16>| Ok((host.to_owned(), port));
    for (arg, parsed) in [
        ("127.0.0.1", host("127.0.0.1", None)),
        ("127.0.0.1:8126", host("127.0.0.1:8126", None)),
        ("udp://stats", host("stats", None)),
        ("UDP://stats/", host("stats", None)),
        ("udp://stats/a/b", host("stats", None)),
        ("udp://stats:9/", host("stats", Some(9))),
        ("udp://stats:9/a:b", host("stats:9/a:b", None)),
        ("udp://stats:0", host("stats", None)),
        ("udp://[::1]", host("::1", None)),
        ("udp://[::1]:9", host("::1", Some(9))),
        ("udp://::1", host("::1", None)),
        ("://stats", Err("No text before the scheme delimiter, malformed URL")),
        ("http://stats", Err("Unsupported URL scheme, must begin with udp://")),
        ("udp://", Err("No host specified, malformed URL")),
        ("udp://:9", Err("No host specified, malformed URL")),
        ("udp:///a", Err("No host specified, malformed URL")),
    ] {
        assert_eq!(parse_host(arg), parsed, "{arg}");
    }
}

#[test]
fn brackets_leave_a_host_name() {
    assert!(lookup_host("localhost").is_some());
    assert_eq!(lookup_host("[localhost]"), lookup_host("localhost"));
}

#[test]
fn one_delimiter_leaves_each_end() {
    for (given, part) in [("", ""), (".", ""), ("a", "a"), (".a.", "a"), ("..a.b..", ".a.b.")] {
        assert_eq!(undelimited(given), part, "{given}");
    }
}

#[test]
fn refused_options_are_core_s_init_errors() {
    let host = "-statshost=127.0.0.1";
    for (argv, why) in [
        (&[host, "-statsport=0"][..], "Port must be between 1 and 65535, supplied 0"),
        (&[host, "-statsport=65536"], "Port must be between 1 and 65535, supplied 65536"),
        (
            &[host, "-statsbatchsize=-1"],
            "-statsbatchsize cannot be configured with a negative value.",
        ),
        (
            &[host, "-statsduration=-1"],
            "-statsduration cannot be configured with a negative value.",
        ),
        (&["-statshost=127.0.0.1:8126"], "Unable to lookup host 127.0.0.1:8126"),
    ] {
        assert_eq!(error(argv), format!("Cannot init Statsd client ({why})"), "{argv:?}");
    }
    let onion = "pg6mmjiyjmcrsslvykfwnntlaru7p5svn6y2ymmju6nubxndf4pscryd.onion";
    assert_eq!(
        error(&[&format!("-statshost=udp://{onion}")]),
        format!("Cannot init Statsd client (Host {onion} on unsupported network)")
    );
}

/// With no queue, each metric is one datagram in Core's form, and no metric reaches the log.
#[test]
fn each_metric_is_one_message_without_a_queue() {
    let (server, port) = server();
    let (logger, lines) = test_logger();
    let args = test_args(&[
        &format!("-statshost=udp://127.0.0.1:{port}"),
        "-statsport=1",
        "-statsduration=0",
        "-statsprefix=node.",
        "-statssuffix=eu",
    ]);
    logger.set_stats(StatsdClient::make(&args, &logger).unwrap());
    assert!(logger.enable_category_str("all"));
    tracing::subscriber::with_default(CoreSubscriber::new(Arc::clone(&logger)), || {
        tracing::trace!(target: "stats", count = -3_i64, "a");
        tracing::trace!(target: "stats", gauge = 7_usize, "b.{}", "c");
        tracing::trace!(target: "stats", gauge = 0.5, "d");
        tracing::trace!(target: "stats", timing = 12_u64, "e_ms");
    });
    for message in
        ["node.a.eu:-3|c", "node.b.c.eu:7|g", "node.d.eu:0.500000|g", "node.e_ms.eu:12|ms"]
    {
        assert_eq!(receive(&server), message);
    }
    logger.set_stats(None);
    assert_eq!(
        *lines.lock().unwrap(),
        [
            "make: Supplied URL with port, ignoring -statsport\n".to_owned(),
            "Send interval is zero, not starting RawSender queueing thread.\n".to_owned(),
            format!("Started RawSender sending messages to 127.0.0.1:{port}\n"),
            format!("StatsdClient initialized to transmit stats to 127.0.0.1:{port}\n"),
            format!(
                "Stopped RawSender instance sending messages to 127.0.0.1:{port}. 4 successes, 0 \
                 failures.\n"
            ),
        ]
    );
}

/// A metric with a sample rate is sent at times, with its rate.
#[test]
fn a_sampled_metric_is_sent_at_its_rate() {
    let (server, port) = server();
    let (logger, _) = test_logger();
    let host = format!("-statshost=udp://127.0.0.1:{port}");
    let args = test_args(&[&host, "-statsduration=0"]);
    logger.set_stats(StatsdClient::make(&args, &logger).unwrap());
    tracing::subscriber::with_default(CoreSubscriber::new(Arc::clone(&logger)), || {
        for _ in 0..100 {
            tracing::trace!(target: "stats", count = 1, rate = 0.0001, "seldom");
            tracing::trace!(target: "stats", count = 1, rate = 0.5, "half");
        }
        tracing::trace!(target: "stats", count = 1, "last");
    });
    let mut messages = Vec::new();
    while messages.last().is_none_or(|m| m != "last:1|c") {
        messages.push(receive(&server));
    }
    let half = messages.iter().filter(|m| *m == "half:1|c|@0.50").count();
    assert!((20..80).contains(&half), "{half} of 100");
    let seldom = messages.iter().filter(|m| *m == "seldom:1|c|@0.00").count();
    assert!(seldom < 10, "{seldom} of 100");
    assert_eq!(messages.len(), half + seldom + 1, "{messages:?}");
}

/// The queue joins messages into datagrams under the batch size; a size of 0 joins none.
#[test]
fn queued_messages_are_joined_under_the_batch_size() {
    // 5 + 1 + 5 bytes stay under 12; one more message does not.
    let messages = ["a:1|c", "b:1|c", "c:1|c", "a message longer than a batch", "d:1|c"];
    let joined = ["a:1|c\nb:1|c", "c:1|c", "a message longer than a batch", "d:1|c"];
    for (batch_size, datagrams) in [(12, &joined[..]), (0, &messages)] {
        let mut queue = sender::Queue::default();
        for message in messages {
            queue.add(message.into(), batch_size);
        }
        assert!(queue.batches.iter().eq(datagrams.iter().map(|d| d.as_bytes())), "{batch_size}");
    }
}

/// The queue's thread sends what it holds at each interval, and the client's end sends the rest.
#[test]
fn queued_messages_are_sent_at_intervals_and_at_the_end() {
    let (server, port) = server();
    let (logger, lines) = test_logger();
    let make = |interval: &str| {
        let port = format!("-statsport={port}");
        let args = test_args(&["-statshost=127.0.0.1", &port, interval]);
        StatsdClient::make(&args, &logger).unwrap().unwrap()
    };
    let client = make("-statsduration=20");
    for message in ["a:1|c", "b:1|c"] {
        client.sender.send(message.into());
        assert_eq!(receive(&server), message);
    }
    drop(client);
    let client = make("-statsduration=3600000");
    client.sender.send("c:1|c".into());
    drop(client);
    assert_eq!(receive(&server), "c:1|c");
    let lines = lines.lock().unwrap();
    assert!(lines.iter().any(|l| l.starts_with("Started threaded RawSender")), "{lines:?}");
    assert!(lines.last().unwrap().ends_with("1 successes, 0 failures.\n"), "{lines:?}");
}

#[test]
fn without_a_host_no_metric_is_enabled() {
    let (logger, lines) = test_logger();
    assert!(StatsdClient::make(&test_args(&[]), &logger).unwrap().is_none());
    assert!(logger.enable_category_str("all"));
    tracing::subscriber::with_default(CoreSubscriber::new(Arc::clone(&logger)), || {
        assert!(!tracing::event_enabled!(target: "stats", tracing::Level::TRACE));
        tracing::trace!(target: "stats", count = 1, "a");
    });
    assert_eq!(
        *lines.lock().unwrap(),
        ["Transmitting stats are disabled, will not init Statsd client\n"]
    );
}
