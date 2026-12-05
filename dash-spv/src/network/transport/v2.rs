//! BIP324 V2 packet codec for the Dash P2P protocol.
//!
//! Each packet on the wire is:
//! - 3 bytes: Encrypted length
//! - 1 byte: Header (flags, set by the bip324 cipher)
//! - Variable: Contents (a short message ID + payload, or `0x00` + 12-byte command + payload)
//! - 16 bytes: Authentication tag (ChaCha20-Poly1305)
//!
//! The contents are encoded by [`NetworkMessage::consensus_encode_v2`].

use bip324::{InboundCipher, OutboundCipher, PacketType, NUM_HEADER_BYTES, NUM_LENGTH_BYTES};
use dashcore::consensus::encode;
use dashcore::network::message::{CommandString, NetworkMessage, RawNetworkMessage, MAX_MSG_SIZE};
use tokio_util::bytes::BytesMut;
use tokio_util::codec::Decoder;

use super::Frame;

/// Extended command length in bytes.
const COMMAND_LEN: usize = 12;

/// Authentication tag length in bytes.
const TAG_LEN: usize = 16;

/// Largest packet (header + contents + tag) a peer may announce: a maximum-size
/// payload in the extended format.
const MAX_PACKET_LEN: usize = NUM_HEADER_BYTES + 1 + COMMAND_LEN + MAX_MSG_SIZE + TAG_LEN;

/// Encrypt `message` into one complete V2 packet.
pub(crate) fn encrypt_message(cipher: &mut OutboundCipher, message: &NetworkMessage) -> Vec<u8> {
    cipher.encrypt_to_vec(&message.consensus_encode_v2(), PacketType::Genuine, None)
}

/// Frames V2 packets off a byte stream, yielding each decoded message with the
/// number of bytes its packet took on the wire.
///
/// Decoy packets are skipped, as are messages Dash Core drops: unassigned short IDs
/// and malformed commands. A message that fails to parse is yielded as skipped, since
/// its packet was decrypted whole. Any error leaves the inbound cipher unusable, so the
/// connection must be closed.
pub(crate) struct V2Decoder {
    magic: u32,
    cipher: InboundCipher,
    /// Decrypted length of the packet being buffered. `decrypt_packet_len` advances
    /// the cipher, so it must run exactly once per packet even across partial reads.
    packet_len: Option<usize>,
}

impl V2Decoder {
    /// `magic` is stamped on the decoded messages so they look like V1 frames to callers.
    pub(crate) fn new(magic: u32, cipher: InboundCipher) -> Self {
        Self {
            magic,
            cipher,
            packet_len: None,
        }
    }
}

impl Decoder for V2Decoder {
    type Item = Frame;
    type Error = encode::Error;

    fn decode(&mut self, src: &mut BytesMut) -> Result<Option<Self::Item>, Self::Error> {
        loop {
            let packet_len = match self.packet_len {
                Some(len) => len,
                None => {
                    let Some(&len_bytes) = src.first_chunk::<NUM_LENGTH_BYTES>() else {
                        return Ok(None);
                    };
                    let len = self.cipher.decrypt_packet_len(len_bytes);
                    if len > MAX_PACKET_LEN {
                        return Err(encode::Error::ParseFailed("V2 packet exceeds MAX_MSG_SIZE"));
                    }
                    self.packet_len = Some(len);
                    len
                }
            };

            let total_len = NUM_LENGTH_BYTES + packet_len;
            if src.len() < total_len {
                src.reserve(total_len - src.len());
                return Ok(None);
            }
            let packet = src.split_to(total_len);
            self.packet_len = None;

            let (packet_type, plaintext) = self
                .cipher
                .decrypt_to_vec(&packet[NUM_LENGTH_BYTES..], None)
                .map_err(|_| encode::Error::ParseFailed("V2 packet failed authentication"))?;
            if packet_type == PacketType::Decoy {
                continue;
            }
            let contents = plaintext.get(NUM_HEADER_BYTES..).unwrap_or_default();
            match NetworkMessage::consensus_decode_v2(contents) {
                Ok(Some(payload)) => {
                    let raw = RawNetworkMessage {
                        magic: self.magic,
                        payload,
                    };
                    return Ok(Some(Frame::Message(raw, total_len as u64)));
                }
                Ok(None) => {}
                Err(error) => {
                    let command = NetworkMessage::split_v2(contents)
                        .and_then(|(command, _)| CommandString::try_from(command).ok());
                    return Ok(Some(Frame::Skipped {
                        command,
                        size: total_len as u64,
                        error,
                    }));
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use bip324::futures::handshake;
    use bip324::Role;
    use dashcore::network::message::CommandString;
    use dashcore::Network;
    use tokio::io::{duplex, split};

    use super::*;

    /// Returns the initiator's inbound cipher and the responder's outbound cipher of one session.
    async fn cipher_pair(magic: [u8; 4]) -> (InboundCipher, OutboundCipher) {
        let (initiator, responder) = duplex(4096);
        let (initiator_read, mut initiator_write) = split(initiator);
        let (responder_read, mut responder_write) = split(responder);
        let ((inbound, ..), (_, outbound, ..)) = tokio::try_join!(
            handshake(magic, Role::Initiator, None, None, initiator_read, &mut initiator_write),
            handshake(magic, Role::Responder, None, None, responder_read, &mut responder_write),
        )
        .unwrap();
        (inbound, outbound)
    }

    fn unknown(payload_len: usize) -> NetworkMessage {
        NetworkMessage::Unknown {
            command: CommandString::try_from_static("custom").unwrap(),
            payload: vec![0; payload_len],
        }
    }

    #[tokio::test]
    async fn packets_up_to_the_maximum_size_decode() {
        let magic = Network::Mainnet.magic();
        let (inbound, mut outbound) = cipher_pair(magic.to_le_bytes()).await;
        let mut decoder = V2Decoder::new(magic, inbound);

        let largest = unknown(MAX_MSG_SIZE);
        let mut src = BytesMut::from(&encrypt_message(&mut outbound, &largest)[..]);
        assert_eq!(src.len(), NUM_LENGTH_BYTES + MAX_PACKET_LEN);
        let Some(Frame::Message(raw, _)) = decoder.decode(&mut src).unwrap() else {
            panic!("the largest packet did not decode");
        };
        assert_eq!(raw.payload, largest);

        let mut src =
            BytesMut::from(&encrypt_message(&mut outbound, &unknown(MAX_MSG_SIZE + 1))[..]);
        assert!(matches!(
            decoder.decode(&mut src),
            Err(encode::Error::ParseFailed("V2 packet exceeds MAX_MSG_SIZE"))
        ));
    }

    /// A decrypted message that fails to parse is skipped, and the packet after it decodes.
    #[tokio::test]
    async fn a_message_failing_to_parse_is_skipped() {
        let magic = Network::Mainnet.magic();
        let (inbound, mut outbound) = cipher_pair(magic.to_le_bytes()).await;
        let mut decoder = V2Decoder::new(magic, inbound);

        let mut truncated_ping = vec![0];
        truncated_ping.extend_from_slice(b"ping");
        truncated_ping.resize(1 + COMMAND_LEN, 0);
        truncated_ping.extend_from_slice(&[1, 2, 3]);
        let packet = outbound.encrypt_to_vec(&truncated_ping, PacketType::Genuine, None);
        let mut src = BytesMut::from(&packet[..]);
        src.extend_from_slice(&encrypt_message(&mut outbound, &NetworkMessage::Ping(7)));

        let Some(Frame::Skipped {
            command,
            size,
            ..
        }) = decoder.decode(&mut src).unwrap()
        else {
            panic!("the truncated ping was not skipped");
        };
        assert_eq!(command.as_ref().map(AsRef::as_ref), Some("ping"));
        assert_eq!(size, packet.len() as u64);
        let Some(Frame::Message(raw, _)) = decoder.decode(&mut src).unwrap() else {
            panic!("the packet after the skipped one did not decode");
        };
        assert_eq!(raw.payload, NetworkMessage::Ping(7));
    }
}
