//! ChainLocks, InstantSend locks and the masternode list messages. Each crosses as Dash Core's
//! serialization, the masternode list messages in the layout of protocol 70230 and later, the
//! one this crate reads and writes. base-sdk's messages in an older layout are refused.

use dash_p2p_core::{ClSig, IsdLock};

use super::{BridgeError, from_base_exact, to_base};
use crate::network::message_qrinfo::QRInfo;
use crate::network::message_sml::MnListDiff;
use crate::{ChainLock, InstantLock};

macro_rules! message_pair {
    ($to:ident, $from:ident, $core:ty, $base:ty, $kind:literal, $name:literal) => {
        #[doc = concat!("base-sdk's ", $name, ".")]
        ///
        /// # Errors
        ///
        /// [`BridgeError::ToBase`] if base-sdk refuses the bytes this crate wrote.
        pub fn $to(value: &$core) -> Result<$base, BridgeError> {
            to_base($kind, value)
        }

        #[doc = concat!("This crate's ", $name, ".")]
        ///
        /// # Errors
        ///
        /// [`BridgeError::FromBase`] if this crate refuses the bytes base-sdk wrote, or base-sdk
        /// doesn't read them as the same value.
        pub fn $from(value: &$base) -> Result<$core, BridgeError> {
            from_base_exact($kind, value)
        }
    };
}

message_pair!(chain_lock_to_base, chain_lock_from_base, ChainLock, ClSig, "clsig", "ChainLock");
message_pair!(
    instant_lock_to_base,
    instant_lock_from_base,
    InstantLock,
    IsdLock,
    "isdlock",
    "InstantSend lock"
);
message_pair!(
    mn_list_diff_to_base,
    mn_list_diff_from_base,
    MnListDiff,
    dash_p2p_core::MnListDiff,
    "mnlistdiff",
    "masternode list diff"
);
message_pair!(
    qr_info_to_base,
    qr_info_from_base,
    QRInfo,
    dash_p2p_core::QrInfo,
    "qrinfo",
    "quorum rotation info"
);
