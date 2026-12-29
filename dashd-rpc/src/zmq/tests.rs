use super::codec::{self, MAX_FRAME, encode_multipart};
use super::peer::{MAX_OUTPUT, MAX_SUBSCRIPTIONS};
use super::*;

/// A peer's greeting, written out from RFC 23 §"The Greeting".
fn greeting(major: u8, minor: u8, mechanism: &[u8]) -> Vec<u8> {
    let mut g = vec![0xFF, 0, 0, 0, 0, 0, 0, 0, 1, 0x7F, major, minor];
    let mut mech = [0; 20];
    mech[..mechanism.len()].copy_from_slice(mechanism);
    g.extend(mech);
    g.push(0);
    g.extend([0; 31]);
    g
}

fn command(name: &[u8], data: &[u8]) -> Vec<u8> {
    let len = 1 + name.len() + data.len();
    let mut f = vec![0x04, len as u8, name.len() as u8];
    f.extend(name);
    f.extend(data);
    f
}

fn property(name: &[u8], value: &[u8]) -> Vec<u8> {
    let mut p = vec![name.len() as u8];
    p.extend(name);
    p.extend((value.len() as u32).to_be_bytes());
    p.extend(value);
    p
}

fn ready(socket_type: &[u8]) -> Vec<u8> {
    command(b"READY", &property(b"Socket-Type", socket_type))
}

fn message(body: &[u8], more: bool) -> Vec<u8> {
    let mut f = vec![u8::from(more), body.len() as u8];
    f.extend(body);
    f
}

fn fed(input: &[u8]) -> Peer {
    let mut peer = Peer::new();
    peer.feed(input);
    peer
}

fn active(minor: u8) -> Peer {
    let peer = fed(&[greeting(3, minor, b"NULL"), ready(b"SUB")].concat());
    assert_eq!(peer.state(), State::Active);
    peer
}

fn closed(input: &[u8]) -> CloseReason {
    match fed(input).state() {
        State::Closed(reason) => reason,
        other => panic!("not closed: {other:?}"),
    }
}

#[test]
fn greeting_is_rfc_23_byte_for_byte() {
    let mut expected = vec![0xFF, 0, 0, 0, 0, 0, 0, 0, 0, 0x7F, 3, 1];
    expected.extend(b"NULL");
    expected.extend([0; 16]);
    expected.push(0);
    expected.extend([0; 31]);
    assert_eq!(codec::greeting().to_vec(), expected);
    assert_eq!(Peer::new().take_output(), expected);
}

#[test]
fn ready_is_sent_after_the_peer_greeting_byte_for_byte() {
    let mut peer = Peer::new();
    peer.take_output();
    peer.feed(&greeting(3, 1, b"NULL")[..63]);
    assert_eq!((peer.state(), peer.take_output()), (State::Greeting, vec![]));
    peer.feed(&[0]);
    assert_eq!(peer.state(), State::Handshake);
    let mut expected = vec![0x04, 25, 5];
    expected.extend(b"READY");
    expected.push(11);
    expected.extend(b"Socket-Type");
    expected.extend([0, 0, 0, 3]);
    expected.extend(b"PUB");
    assert_eq!(peer.take_output(), expected);
    assert_eq!(expected, ready(b"PUB"));
}

#[test]
fn frames_short_long_and_more() {
    let mut out = Vec::new();
    encode_multipart(&mut out, &[b"abc", &[7; 256], b""]);
    let mut expected = vec![0x01, 3, b'a', b'b', b'c', 0x03, 0, 0, 0, 0, 0, 0, 1, 0];
    expected.extend([7; 256]);
    expected.extend([0x00, 0]);
    assert_eq!(out, expected);

    let mut out = Vec::new();
    encode_notification(&mut out, b"hashblock", &[0xAA; 32], 0x0102_0304);
    let mut expected = vec![0x01, 9];
    expected.extend(b"hashblock");
    expected.extend([0x01, 32]);
    expected.extend([0xAA; 32]);
    expected.extend([0x00, 4, 0x04, 0x03, 0x02, 0x01]);
    assert_eq!(out, expected);
}

#[test]
fn zmtp_3_0_subscribes_with_messages_not_commands() {
    let mut peer = active(0);
    peer.feed(&[0x00, 5, 0x01, b'h', b'a', b's', b'h']);
    assert_eq!(peer.subscriptions(), [b"hash".to_vec()]);
    peer.feed(&command(b"SUBSCRIBE", b"raw"));
    peer.feed(&command(b"CANCEL", b"hash"));
    assert_eq!(peer.subscriptions(), [b"hash".to_vec()]);
    peer.feed(&message(&[0x00, b'h', b'a', b's', b'h'], false));
    assert!(peer.subscriptions().is_empty());
    assert_eq!(peer.state(), State::Active);
}

#[test]
fn zmtp_3_1_subscribe_and_cancel_commands() {
    let mut peer = active(1);
    let subscribe = [&[0x04, 14, 9][..], b"SUBSCRIBE", b"hash"].concat();
    assert_eq!(subscribe, command(b"SUBSCRIBE", b"hash"));
    peer.feed(&subscribe);
    assert_eq!(peer.subscriptions(), [b"hash".to_vec()]);
    let cancel = [&[0x04, 11, 6][..], b"CANCEL", b"hash"].concat();
    assert_eq!(cancel, command(b"CANCEL", b"hash"));
    peer.feed(&cancel);
    assert!(peer.subscriptions().is_empty());
    peer.feed(&message(b"\x01raw", false));
    assert_eq!(peer.subscriptions(), [b"raw".to_vec()]);
}

#[test]
fn a_later_version_is_served_as_3_1() {
    let mut peer = fed(&[greeting(4, 0, b"NULL"), ready(b"XSUB")].concat());
    peer.feed(&command(b"SUBSCRIBE", b""));
    assert!(peer.wants(b"anything"));
}

#[test]
fn ping_is_answered_with_its_context() {
    let mut peer = active(1);
    peer.take_output();
    peer.feed(&command(b"PING", b"\x00\x0aab"));
    assert_eq!(peer.take_output(), [&[0x04, 7, 4][..], b"PONG", b"ab"].concat());
    assert_eq!(
        closed(&[greeting(3, 1, b"NULL"), ready(b"SUB"), command(b"PING", b"\x00")].concat()),
        CloseReason::Command
    );

    let ping = command(b"PING", &[0; 18]);
    let pong_len = 2 + 5 + 16;
    let fit = (MAX_OUTPUT - active(1).take_output().len()) / pong_len;
    let mut peer = active(1);
    for _ in 0..fit {
        peer.feed(&ping);
    }
    assert_eq!(peer.state(), State::Active);
    peer.feed(&ping);
    assert_eq!(peer.state(), State::Closed(CloseReason::OutputFull));
}

#[test]
fn refusals_in_the_greeting() {
    let good = greeting(3, 1, b"NULL");
    for (at, byte) in [(0, 0xFE), (9, 0x7E), (9, 0x00)] {
        let mut g = good.clone();
        g[at] = byte;
        assert_eq!(closed(&g[..=at]), CloseReason::Signature, "byte {at}");
    }
    assert_eq!(closed(&greeting(1, 0, b"")[..11]), CloseReason::Version(1));
    assert_eq!(closed(&greeting(2, 0, b"NULL")[..11]), CloseReason::Version(2));
    for mech in [&b"PLAIN"[..], b"CURVE", b"NULLX", b"null"] {
        assert_eq!(closed(&greeting(3, 1, mech)), CloseReason::Mechanism);
    }
    assert_eq!(closed(&greeting(3, 1, b"CURVE")[..13]), CloseReason::Mechanism);
    let mut g = good.clone();
    g[32] = 2;
    assert_eq!(closed(&g), CloseReason::Greeting);
    let mut g = good.clone();
    g[63] = 1;
    assert_eq!(closed(&g), CloseReason::Greeting);
}

#[test]
fn long_frames_up_to_the_cap_are_accepted() {
    for len in [256, 300, MAX_FRAME] {
        let mut peer = active(1);
        let mut prefix = vec![b't'; len - 1];
        prefix[0] = b'h';
        let mut frame = vec![0x02];
        frame.extend((len as u64).to_be_bytes());
        frame.push(0x01);
        frame.extend(&prefix);
        peer.feed(&frame);
        assert_eq!(peer.state(), State::Active, "len {len}");
        assert_eq!(peer.subscriptions(), &[prefix.clone()], "len {len}");
        assert!(peer.wants(&[&prefix[..], b"x"].concat()));
    }
    let mut peer = active(1);
    let mut cmd = vec![0x06];
    cmd.extend((MAX_FRAME as u64).to_be_bytes());
    cmd.push(9);
    cmd.extend(b"SUBSCRIBE");
    cmd.extend(vec![b'z'; MAX_FRAME - 10]);
    peer.feed(&cmd);
    assert_eq!(peer.state(), State::Active);
    assert_eq!(peer.subscriptions(), &[vec![b'z'; MAX_FRAME - 10]]);
}

#[test]
fn refusals_in_frames() {
    let start = [greeting(3, 1, b"NULL"), ready(b"SUB")].concat();
    let refused = |frame: &[u8]| closed(&[&start[..], frame].concat());
    for bit in 3..8 {
        assert_eq!(refused(&[1 << bit, 0]), CloseReason::Flags, "bit {bit}");
    }
    assert_eq!(refused(&[0x05, 6, 5, b'H', b'E', b'L', b'L', b'O']), CloseReason::Flags);
    let over = (MAX_FRAME as u64 + 1).to_be_bytes();
    assert_eq!(refused(&[&[0x02][..], &over].concat()), CloseReason::FrameTooLarge);
    assert_eq!(
        refused(&[0x06, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF]),
        CloseReason::FrameTooLarge
    );
    assert_eq!(refused(&[0x04, 0]), CloseReason::Command);
    assert_eq!(refused(&[0x04, 2, 5, b'R']), CloseReason::Command);
    assert_eq!(refused(&command(b"ERROR", b"\x03bye")), CloseReason::PeerError);

    let mut peer = active(1);
    for i in 0..MAX_SUBSCRIPTIONS {
        peer.feed(&command(b"SUBSCRIBE", &[i as u8]));
    }
    assert_eq!(peer.state(), State::Active);
    peer.feed(&message(b"\x01x", false));
    assert_eq!(peer.state(), State::Closed(CloseReason::Subscriptions));
}

#[test]
fn refusals_in_the_handshake() {
    let g = greeting(3, 1, b"NULL");
    let handshake = |frame: &[u8]| closed(&[&g[..], frame].concat());
    for socket_type in [&b"PUB"[..], b"REQ", b"XPUB", b"sub", b""] {
        assert_eq!(handshake(&ready(socket_type)), CloseReason::SocketType);
    }
    assert_eq!(handshake(&command(b"READY", b"")), CloseReason::Command);
    assert_eq!(handshake(&command(b"READY", &property(b"Identity", b"x"))), CloseReason::Command);
    let twice = [property(b"Socket-Type", b"SUB"), property(b"socket-type", b"SUB")].concat();
    assert_eq!(handshake(&command(b"READY", &twice)), CloseReason::Command);
    let bad_name = [property(b"Bad Name", b""), property(b"Socket-Type", b"SUB")].concat();
    assert_eq!(handshake(&command(b"READY", &bad_name)), CloseReason::Command);
    let truncated = property(b"Socket-Type", b"SUB");
    assert_eq!(
        handshake(&command(b"READY", &truncated[..truncated.len() - 1])),
        CloseReason::Command
    );
    assert_eq!(handshake(&message(b"\x01", false)), CloseReason::Unexpected);
    assert_eq!(handshake(&command(b"SUBSCRIBE", b"")), CloseReason::Unexpected);
    assert_eq!(handshake(&command(b"ERROR", b"\x00")), CloseReason::PeerError);
}

#[test]
fn unknown_properties_and_non_subscription_messages_are_ignored() {
    let metadata =
        [property(b"Identity", b"me"), property(b"socket-TYPE", b"XSUB"), property(b"X-Hi", b"")]
            .concat();
    let mut peer = fed(&[greeting(3, 1, b"NULL"), command(b"READY", &metadata)].concat());
    assert_eq!(peer.state(), State::Active);
    peer.feed(
        &[
            message(b"\x01a", true),
            message(b"\x01b", false),
            message(b"\x02c", false),
            message(b"", false),
        ]
        .concat(),
    );
    peer.feed(&[command(b"PONG", b""), command(b"READY", b""), command(b"X", b"")].concat());
    assert!(peer.subscriptions().is_empty());
    assert_eq!(peer.state(), State::Active);
}

#[test]
fn prefix_matching_empty_duplicates_and_cancel() {
    let mut peer = fed(&greeting(3, 1, b"NULL"));
    assert!(!peer.wants(b"hashblock"));
    peer.feed(&ready(b"SUB"));
    assert!(!peer.wants(b"hashblock"));
    peer.feed(&command(b"SUBSCRIBE", b"hash"));
    assert!(
        peer.wants(b"hashblock")
            && peer.wants(b"hash")
            && !peer.wants(b"has")
            && !peer.wants(b"rawtx")
    );
    peer.feed(&command(b"SUBSCRIBE", b"hash"));
    peer.feed(&command(b"CANCEL", b"hash"));
    assert!(peer.wants(b"hashtx"));
    peer.feed(&command(b"CANCEL", b"hash"));
    peer.feed(&command(b"CANCEL", b"hash"));
    assert!(!peer.wants(b"hashtx"));
    peer.feed(&command(b"SUBSCRIBE", b""));
    assert!(peer.wants(b"rawtx") && peer.wants(b""));
    peer.feed(&command(b"CANCEL", b""));
    assert!(!peer.wants(b"rawtx"));
}

/// Inputs ending in every state, including a close and a partial frame.
fn sessions() -> Vec<Vec<u8>> {
    let start = [greeting(3, 1, b"NULL"), ready(b"SUB")].concat();
    let traffic = [
        command(b"SUBSCRIBE", b"hash"),
        message(b"\x01raw", false),
        command(b"PING", b"\x00\x01ctx"),
        message(b"\x01x", true),
        message(b"\x00raw", false),
        command(b"CANCEL", b"hash"),
        command(b"SUBSCRIBE", b"sequence"),
    ]
    .concat();
    vec![
        [&start[..], &traffic, &[0x02, 0, 0, 0, 0, 0, 0][..]].concat(),
        [&greeting(3, 0, b"NULL")[..], &ready(b"XSUB"), &traffic, &[0x00, 5, 1]].concat(),
        [&start[..], &traffic, &[0x40, 0], &traffic].concat(),
        [&greeting(3, 1, b"NULL")[..], &ready(b"PUB"), &traffic].concat(),
        greeting(3, 1, b"PLAIN"),
        greeting(2, 0, b"")[..20].to_vec(),
    ]
}

#[test]
fn every_split_gives_the_same_peer() {
    for input in sessions() {
        let whole = fed(&input);
        for at in 0..=input.len() {
            let mut peer = Peer::new();
            peer.feed(&input[..at]);
            peer.feed(&input[at..]);
            assert_eq!(peer, whole, "split at {at}");
        }
        let mut peer = Peer::new();
        for b in &input {
            peer.feed(std::slice::from_ref(b));
            assert!(peer.buffered() <= Peer::MAX_BUFFERED);
        }
        assert_eq!(peer, whole);
    }
}

#[test]
fn the_sessions_end_where_expected() {
    let ends: Vec<State> = sessions().iter().map(|s| fed(s).state()).collect();
    assert_eq!(
        ends,
        [
            State::Active,
            State::Active,
            State::Closed(CloseReason::Flags),
            State::Closed(CloseReason::SocketType),
            State::Closed(CloseReason::Mechanism),
            State::Closed(CloseReason::Version(2)),
        ]
    );
    let peer = fed(&sessions()[0]);
    assert_eq!(peer.subscriptions(), [b"raw".to_vec(), b"sequence".to_vec()]);
    assert_eq!(peer.buffered(), 7);
    let peer = fed(&sessions()[1]);
    assert_eq!(peer.subscriptions(), [b"raw".to_vec()]);
    assert_eq!(peer.buffered(), 3);
}
