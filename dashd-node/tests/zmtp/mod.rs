//! A ZMQ SUB peer written from RFC 23/ZMTP 3.1 and RFC 29/PUBSUB, as libzmq 4.3's SUB speaks to a
//! PUB: the NULL mechanism, READY with `Socket-Type: SUB`, and each subscription as a message
//! `0x01` + prefix. Core's notifications are three frames: topic, body, LE `uint32` sequence.

use std::io::{self, ErrorKind, Read as _, Write as _};
use std::net::{SocketAddr, TcpStream};
use std::time::Duration;

pub struct Sub {
    stream: TcpStream,
    timeout: Duration,
}

/// How long the rest of a message may take once its first byte is here.
const REST: Duration = Duration::from_secs(60);

/// One notification: topic, body and sequence number.
pub type Message = (String, Vec<u8>, u32);

impl Sub {
    /// Connects to `addr`, exchanges greetings and READYs, and subscribes to each of `topics`.
    pub fn connect(addr: SocketAddr, topics: &[&str], timeout: Duration) -> Sub {
        Self::over(TcpStream::connect(addr).expect("the PUB socket listens"), topics, timeout)
    }

    /// [`connect`](Self::connect) over a connection to the PUB socket.
    pub fn over(stream: TcpStream, topics: &[&str], timeout: Duration) -> Sub {
        stream.set_read_timeout(Some(timeout)).unwrap();
        let mut sub = Sub {
            stream,
            timeout,
        };
        let mut greeting = vec![0xFF, 0, 0, 0, 0, 0, 0, 0, 1, 0x7F, 3, 1];
        greeting.extend(b"NULL");
        greeting.extend([0; 48]);
        sub.stream.write_all(&greeting).unwrap();
        // libzmq closes a connection whose frames come along with the greeting.
        let mut greeting = [0; 64];
        sub.stream.read_exact(&mut greeting).unwrap();
        assert_eq!((greeting[0], greeting[9], greeting[10]), (0xFF, 0x7F, 3), "a ZMTP 3 greeting");
        assert_eq!(&greeting[12..17], b"NULL\0");
        let mut out = Vec::new();
        let mut ready = b"\x05READY\x0bSocket-Type".to_vec();
        ready.extend(3u32.to_be_bytes());
        ready.extend(b"SUB");
        out.extend([0x04, ready.len() as u8]);
        out.extend(ready);
        for topic in topics {
            out.extend([0x00, topic.len() as u8 + 1, 0x01]);
            out.extend(topic.as_bytes());
        }
        sub.stream.write_all(&out).unwrap();
        let (flags, body) = sub.frame().unwrap();
        assert_eq!(flags, 0x04, "READY");
        assert!(body.starts_with(b"\x05READY\x0bSocket-Type\0\0\0\x03PUB"));
        sub
    }

    /// How long [`recv`](Self::recv) waits for a message to begin.
    pub fn set_timeout(&mut self, timeout: Duration) {
        self.timeout = timeout;
    }

    /// RFC 23 §"Framing": flags, a 1-byte or (LONG) 8-byte big-endian size, the body.
    fn frame(&mut self) -> io::Result<(u8, Vec<u8>)> {
        let mut flags = [0];
        self.stream.read_exact(&mut flags)?;
        let len = if flags[0] & 0x02 != 0 {
            let mut size = [0; 8];
            self.stream.read_exact(&mut size)?;
            usize::try_from(u64::from_be_bytes(size)).unwrap()
        } else {
            let mut size = [0];
            self.stream.read_exact(&mut size)?;
            usize::from(size[0])
        };
        let mut body = vec![0; len];
        self.stream.read_exact(&mut body)?;
        Ok((flags[0], body))
    }

    /// The next notification, skipping commands. A timeout means that none began in time.
    ///
    /// # Panics
    /// When a message stops half way for [`REST`].
    pub fn recv(&mut self) -> io::Result<Message> {
        let mut parts = Vec::new();
        loop {
            if parts.is_empty() {
                self.stream.set_read_timeout(Some(self.timeout))?;
                self.stream.peek(&mut [0])?;
                self.stream.set_read_timeout(Some(REST))?;
            }
            let (flags, body) = self.frame().inspect_err(|e| {
                let stalled = [ErrorKind::WouldBlock, ErrorKind::TimedOut].contains(&e.kind());
                assert!(!stalled, "a message stopped half way");
            })?;
            if flags & 0x04 != 0 {
                continue;
            }
            parts.push(body);
            if flags & 0x01 == 0 {
                break;
            }
        }
        let [topic, body, sequence] = <[Vec<u8>; 3]>::try_from(parts).expect("three frames");
        let topic = String::from_utf8(topic).expect("an ASCII topic");
        let sequence = u32::from_le_bytes(sequence[..].try_into().expect("a 4-byte sequence"));
        Ok((topic, body, sequence))
    }
}
