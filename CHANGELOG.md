# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## Unreleased

### Platform impact

- **Withdrawals: switch the vote extension to `instance_hash()` before emitting version 2 asset
  unlocks.** Platform's unsigned withdrawal transactions
  (`rs-drive-abci/src/platform_types/withdrawal/unsigned_withdrawal_txs/v0/mod.rs`) use
  `tx.txid()` as the message the quorum signs. Dash Core v24 verifies the quorum signature of an
  asset unlock over the full serialization with `quorumSig` empty (`evo/assetlocktx.cpp`), which
  for a version 2 payload is `instance_hash()`, no longer `txid()`. Version 1 unlocks, which
  Platform builds today, are unaffected (`txid() == instance_hash()`); version 2 unlocks signed
  over `txid()` would fail with `bad-assetunlock-not-verified`. Stored version 2 unlock records
  keyed by the full hash get a different `txid()` too.
- **`BlockHash` is X11 whatever features are on.** Platform crates that took a `dashcore`
  `Header`'s `block_hash()` as a sha256d value, because they did not enable
  `core-block-hash-use-x11`, now get Dash Core's block hash. Mobile builds that need
  `dashcore_hashes`' `x11` feature no longer compile the C `rs-x11-hash`, so
  `CARGO_NDK_SYSROOT_PATH` is not required for it.

### Added

- `dash-kv-sqlite` stores a per-row CRC-32 checksum (`c INTEGER`) on every column-family put and verifies it on every read (including the schema record on open), returning `ErrorKind::Corruption` on mismatch while keeping existing rows (`NULL`) and older builds compatible; `dash-spv` clears its storage at the next open, or resets only the masternode rows, when such a row is found damaged
- `dashcore` decodes and encodes everything Dash Core v24 puts on the wire, byte for byte:
  special transaction types 10-12 (`ProviderDissolvePayload`, `ProviderUpdateSharePayload`,
  `ProviderUpdateSharedRegistrarPayload`), ProRegTx version 3 (extended addresses, DIP-0026
  payouts, shared masternode `CollateralShare`s with join signatures and early-exit terms),
  ProUpServTx and ProUpRegTx version 3, CbTx version 4 `merkleRootAssetUnlocks`, and asset lock
  and unlock version 2
- `Transaction::instance_hash`, `Transaction::has_stable_txid`, `Transaction::is_special_version`,
  `Block::compute_asset_unlocks_merkle_root` and `TransactionPayload::size` (the encoded payload
  without its length prefix)
- `Inventory::AssetUnlock` (`MSG_ASSET_UNLOCK`, 34), `ASSET_UNLOCK_INV_VERSION`,
  `COINJOIN_REBALANCE_VERSION` and `MAX_BASE_BLOCK_HASHES`
- The rest of Dash Core v24's `version.h` gates (`MIN_PEER_PROTO_VERSION`, `ADDRV2_PROTO_VERSION`
  and so on up to `ASSET_UNLOCK_INV_VERSION`), `inv_type` (Core's `GetDataMsg` numbers),
  `INVENTORY_TYPES`, `ServiceFlags::to_strings`, `MAX_PROTOCOL_MESSAGE_LENGTH`,
  `MAX_COMPACT_SIZE`, `opcodes::get_op_name` and the DIP-0020 opcode names (`OP_SPLIT`, `OP_NUM2BIN`,
  `OP_BIN2NUM`, `OP_CHECKDATASIG` and `OP_CHECKDATASIGVERIFY`) as aliases. `dash/tests/core_v24_protocol_tables.rs` checks
  them against `dash/tests/data/core_v24_protocol_tables.json`, which
  `contrib/node/core-protocol-tables.py` extracts from the v24.0.0-rc.3 sources
- `key-wallet` matches version 3 provider payouts (DIP-0026 payouts, share refund and reward
  scripts, ProUpShareTx reward scripts) against wallet scripts
- `key-wallet`'s `TransactionBuilder` prices a special payload at its encoded size (version 3
  ProTx layouts and types 10-12 included) instead of fixed per-type estimates, counting the
  signatures a placeholder can't carry yet: 75 bytes for the ECDSA signature of a ProRegTx,
  ProUpRegTx or ProUpShareTx and 65 per missing join signature of a shared ProRegTx.
  ProUpSharedRegTx and ProDisTx placeholders must carry one signature per signer
- Test vectors produced by dashd v24.0.0-rc.3 on regtest (`dash/tests/data/core_v24_*.json`) and
  the tooling that generates them (`dash/contrib/core-vectors`)
- `ExtNetInfo::validate_primary_ports` in `dashcore`, which checks Dash Core v24.0.0's mainnet
  rule that each purpose's first entry uses that purpose's standard port, and
  `ExtNetInfoError::Malformed`, which it returns for an entry Core reads as invalid
- `dashcore::bridge`, behind the feature `base-sdk-bridge`: conversions to and from base-sdk's
  hashes, scripts, transactions, special transaction payloads, blocks, keys, addresses, ChainLocks,
  InstantSend locks and masternode list messages
- `rdashd -help` lists `-spv` to run an SPV client instead of a full node
- `rdashd -spv` has a full node's wallets and wallet commands, over the same files. They replace the
  watch-only `-spvwallet`, which is gone. `rdashd/doc/spv.md` lists what differs from a full node
- `DashSpvClient::header_reader` in `dash-spv`: the stored header chain for a caller that cannot wait
  on the client (`HeaderReader`)
- `WalletInterface::monitored_extra_scripts` in `key-wallet-manager`: the monitored scripts without an
  address, such as P2PK. `dash-spv`'s mempool bloom filter gets their data pushes

### Changed

- **Breaking:** `DashSpvClient::get_quorum_at_height` returns the new `SpvError::QuorumUnavailable`
  when it cannot decide whether the quorum exists, with the same text as before. Only a quorum
  proved absent is `SpvError::QuorumLookupError` now. `dash-spv-ffi`'s codes and texts are unchanged
- **Breaking:** the `mnlistdiff_*`, `qrinfo_*`, `clsig_*` and `isdlock_*` functions of
  `dash_spv::bridge::messages` are `dashcore::bridge`'s and return its `BridgeError`, which
  converts into `dash_spv::bridge::BridgeError`
- **Breaking:** `dash-spv`'s network is now `SpvRouter`, on the node's `dash-p2p`, and
  `DashSpvClient`'s network parameter defaults to it. Build a client with
  `DashSpvClient::with_router(config, RouterDeps::new(), wallet, handlers)` inside a Tokio runtime
  (`RouterDeps::with` takes your own runtime, resolver and clock) and end it with
  `DashSpvClient::shutdown`, which saves the peer addresses and bans the router now keeps in the
  client's store. `stop` still pauses a client you will `run` again.
  `ClientConfig::with_persist_addrman(false)` keeps only the bans. `dash-spv-ffi`'s C API is
  unchanged; its client is on the router
- **Breaking:** `PeerNetworkManager` needs the new `legacy-net` feature of `dash-spv`, off by
  default, as does the `bip324` dependency. It will be removed in the next release
- **Breaking:** `dash-spv` and `dash-spv-ffi` no longer depend on `clap`. The `dash-spv` and
  `dash-spv-ffi` binaries moved to the new `dash-spv-cli` crate (`cargo run -p dash-spv-cli --bin
  dash-spv`), with the same names and arguments; `MempoolStrategy` no longer implements
  `clap::ValueEnum`
- **Breaking:** `dash-spv` file logging (`LogFileConfig`, rotation) needs the new `log-file`
  feature, and reading the filter from `RUST_LOG` the new `env-filter` feature. Both are off by
  default and `dash-spv-ffi` passes them through. Without `log-file`, `init_logging` with a log
  file returns the new `LoggingError::FileLoggingUnavailable` (and `dash_spv_ffi_init_logging`
  a runtime error); without `env-filter`, a null or absent level means INFO
- `dash-spv` and `dash-spv-ffi` enable only the `tokio` features they use, not `full`; the `test-utils`
  feature of `dash-spv` enables `tokio/process` and `log-file`
- **Breaking:** `Transaction::txid()` of an asset unlock whose 145-byte payload has version 2 or
  higher hashes the serialization with the quorum signing info (the last 132 bytes) zeroed, so
  re-signed instances share one txid. This is the Dash Core v24 rule, which Core applies to the
  bytes whether or not V24 is active. Dash Core before v24 (such as v23.1.8) has no such rule: its
  txid of these transactions is the full-serialization hash, and it rejects asset unlock payloads
  above version 1, so they only occur where V24 is active. `Transaction::instance_hash()` hashes
  the full serialization; code that signs over or announces a specific instance must use it.
  This also changes `Block::compute_merkle_root` for blocks with such transactions.
  `HeaderAndShortIds::from_block` derives the BIP152 short IDs from `instance_hash()`, as Core does
- **Breaking:** special transaction payloads are read through their length prefix. A payload that
  does not decode exactly as its type (unknown type, newer payload version, trailing bytes) is
  kept as `TransactionPayload::RawPayloadType(type, bytes)`, with `tx_type()` returning the type
  it announces (`TransactionType::Unknown(type)` for 0 and for one this crate doesn't know),
  instead of failing or misaligning the block
- **Breaking:** like Dash Core, the version is a signed 16-bit integer and only versions 3 and up
  carry a payload. Type bits on lower versions are kept as
  `ClassicalWithNonStandardVersionTypeBytes` (before, only on version 0), and special
  transactions never use BIP144 framing
- **Breaking:** new variants on `TransactionType`, `TransactionPayload` and `Inventory`, and new
  public fields on `ProviderRegistrationPayload`, `ProviderUpdateServicePayload`,
  `ProviderUpdateRegistrarPayload` and `CoinbasePayload`
- **Breaking:** `ExtNetInfo` (the `net_info` of ProTx version 3 and of SML entries) decodes as
  Dash Core does. A service address Core can't read or rejects (`CService::IsValid`), a domain
  that fails `DomainPort::IsValid` become `NetInfoEntry::Malformed(bytes)`, stopping where Core
  stops reading, an unknown entry type becomes `NetInfoEntry::UnknownType`, and unknown purpose
  codes become `NetInfoPurpose::Unknown`, instead of failing the payload; a domain over 253 bytes
  fails it, as in Core. `ExtNetInfo::purposes` keeps the lists as decoded, so the transaction
  re-encodes to the same bytes; `ExtNetInfo::canonical()` and `ExtNetInfo::entries_for()` give
  the map Core holds, where a repeated purpose is ignored after its first list and invalid
  entries are `Invalid`
- **Breaking:** `base_payload_hash()` of ProRegTx and ProUpServTx version 3, and so the ProRegTx
  collateral sign string, cover `net_info` as Core serializes it again
  (`ExtNetInfo::canonical()`), not as it was on the wire, matching the hash Core signs and
  verifies
- **Breaking:** for ProRegTx and ProUpServTx versions 1 and 2, `base_payload_hash()` writes a
  service address Core rejects (`CService::IsValid`: `0.0.0.0`, `255.255.255.255`, `::`,
  `2001:db8::/32`, Tor v2 and internal addresses) as no address, all zeros, as Core's
  `MnNetInfo` serializes it again. Valid addresses hash as before. Likewise
  `MasternodeListEntry::calculate_entry_hash` hashes the service address as Core serializes the
  entry it holds (`CalcHash`), which only differs from the wire for entries Core doesn't send
- **Breaking:** `key-wallet-ffi`: `FFISpecialTransactionPayload::payload_type` is
  `FFI_SPECIAL_PAYLOAD_TYPE_RAW` (`0xFFFF`) for a payload kept as raw bytes (an unknown type, a
  known type whose payload doesn't decode, or the type bytes of a transaction below version 3)
  instead of its type, so a typed pointer is non-null exactly when `payload_type` is 1 to 4. The
  typed views don't expose the version 3 addresses, payouts and shares yet
- **Breaking:** the P2P protocol surface equals Dash Core v24 (BS18). `PROTOCOL_VERSION` is
  70242 (was 70237), the value of `VersionMessage::new` and of the `getheaders` and `getblocks`
  constructors (`dash-spv` keeps sending 70237 in its `version` message, see below). `Inventory` has one
  variant per Core `GetDataMsg` type and `Inventory::Unknown` for every number Core has no type
  for, in place of `Inventory::Error`, `WTx`, `WitnessTransaction` and `WitnessBlock`; its `Display` is
  `CInv::ToString`. `ServiceFlags::GETUTXO` and `WITNESS` are gone (Core v24 has neither) and its
  `Display` lists Core's names. `MAX_MSG_SIZE` is `MAX_PROTOCOL_MESSAGE_LENGTH` (3 MiB, was 5,000,000 bytes),
  and `RawNetworkMessage` refuses a header announcing more before it reads the payload; vectors
  and strings longer than `MAX_COMPACT_SIZE` (32 MiB, Core's `MAX_SIZE`) are refused from their
  length prefix. Downstream `dash-spv` and `key-wallet` compile unchanged
- `dash-spv` keeps advertising protocol version 70237 in its `version` message
  (`SPV_ADVERTISED_PROTOCOL_VERSION`), although `PROTOCOL_VERSION` is 70242: peers at 70241 and
  above announce promotion/demotion DSTXes as `MSG_DSTX` and version 2 asset unlocks as
  `MSG_ASSET_UNLOCK` (`net_processing.cpp` `CanAnnounceDstxTo`, `GetTxAnnouncement`), which its
  mempool manager does not act on until BL-111
- **Breaking:** no BIP144 (segwit) serialization: `Transaction` neither writes nor reads the
  marker and flag, and `HeaderAndShortIds::from_block` builds BIP152 version 1 only. Dash Core
  has no witness data, so the bytes after the version are always the input count; `size()`,
  `weight()` and `vsize()` of a transaction and block no longer count witness bytes, so `size()`
  equals the serialized length. `Transaction::wtxid()` is the hash of the full serialization, Core's
  `GetInstanceHash()`: it differs from `txid()` for version 2+ asset unlocks, and `instance_hash()`
  returns the same value as a `Txid`
- **Breaking:** `predict_weight` and `InputWeightPrediction` predict four times the serialized size,
  as `Transaction::weight()` returns, and ignore witness element lengths (Dash serializes no
  witnesses). `InputWeightPrediction::P2WPKH_MAX`, `P2TR_KEY_DEFAULT_SIGHASH`,
  `P2TR_KEY_NON_DEFAULT_SIGHASH` and `ground_p2wpkh` are deprecated: they model Bitcoin segwit spends
  and now predict an input with an empty script. Use `InputWeightPrediction::new` with the length of
  the `script_sig`
- Decoding a `Vec<u8>`, `Box<[u8]>`, `String` or any other vector reads every length up to
  `MAX_COMPACT_SIZE` (32 MiB) through `consensus_decode` as well as `deserialize`, as Dash Core does;
  `MAX_VEC_SIZE` (4,000,000) only bounds what is allocated ahead of the data. Before, the streaming
  path stopped at 4,000,000 bytes and `String` failed above that through both
- `BlockTransactionsRequest` (`getblocktxn`) decodes as Dash Core does: the index count and every
  differential are `ReadCompactSize` (32 MiB range), a request of 50,000 indexes is accepted
  (the in-memory size limit on the count is gone), and the absolute index must not exceed
  `u16::MAX`, so 65,536 is refused as "differential value overflow". Encoding indexes that are not
  increasing, or above `u16::MAX` (which Core cannot represent), returns an `InvalidInput` error
  instead of panicking, wrapping or emitting bytes Core rejects.
  `PrefilledTransaction` reads its index as a `ReadCompactSize` as well, and `HeaderAndShortIds`
  refuses more than `u16::MAX` short ids and prefilled transactions together ("indexes overflowed
  16 bits")
- A `headers2` message count above `MAX_COMPACT_SIZE` (32 MiB) is refused at the count, as Core's
  `ReadCompactSize` does, whether the message is read from the network or from a standalone stream
- ProRegTx, ProUpServTx, ProUpRegTx and ProUpRevTx payloads with version 0 or above 3 are kept
  raw. Dash Core reads only the version of such a payload and refuses it at validation
  (`bad-protx-version`). Typed decoding is not validation: it also doesn't check that BLS
  signatures Core reads eagerly are canonically encoded, which Core requires to extract the
  payload
- A `getqrinfo` message with more than 4096 base block hashes fails to decode, as in Dash Core
- A CbTx whose `bestCLHeightDiff` is over 0x02000000 (Core's `MAX_SIZE`) fails to decode, as in
  Dash Core
- **Breaking:** `Work` and `Target` serialize as their bare inner value rather
  than as a serde newtype struct. The JSON and bincode bytes are unchanged, but
  serializers that preserve newtypes, such as `serde_test` token streams, see
  the difference
- **Breaking:** `dash_spv::chain::ChainWork` wraps `Work`, so `as_bytes()`
  becomes `to_bytes()` and returns the 32 big-endian bytes by value
- **Breaking:** `EddsaPkHash` (`PlatformNodeId`) wraps
  `dash_pkc::eddsa::EddsaPkHash` and converts to and from it with `From`. Its
  bincode, serde, display and parsing forms are unchanged, but `from_bytes`,
  `to_bytes` and `as_bytes` are no longer `const fn`
- Bump the base SDK packages to `dashpay/base-sdk@33fcc59`
- **Breaking:** `BlockHash` is the X11 hash of the header in every build. It used to be the
  sha256d hash unless `dashcore`'s `core-block-hash-use-x11` feature was on; the feature is now
  an empty one, kept so existing manifests resolve. `Reject::hash` becomes `hash_x11::Hash`
  with it. Code that relied on the sha256d `BlockHash` of a default build, or on
  `BlockHash::from_raw_hash` with a `sha256d::Hash`, no longer compiles
- `rdashd` reads its address, transaction and other indexes with much less work, above all for
  `getaddressbalance` and `getaddresstxids` on addresses with few outputs. An index made by an earlier
  `rdashd` keeps most of its old files. To give all of it the faster format, build it again: see
  [Rewriting the databases](rdashd/doc/upgrade.md#rewriting-the-databases)

### Fixed

- `key-wallet` balances stop at `u64::MAX` instead of overflowing when a light client is sent
  unconfirmed payments worth more than that, and `SelectionStrategy::All` refuses coins worth more
  than `MAX_MONEY`
- `hash_x11::Hash::hash` of anything but 80 bytes was wrong: the C library behind it takes a
  pointer without a length and always read 80 bytes, so shorter inputs read out of bounds and
  longer ones hashed only a prefix
- `Transaction::size()` and `weight()` counted the payload length prefix as one byte for
  payloads of 253 bytes or more
- `dash-spv` finds the payments between a wallet's birth height and a higher stored anchor when the
  wallet had already synced past the anchor. It rewinds the wallet and scans it again from its
  birth, so the balance can read low until the scan is through. A `WalletInterface` that does not
  implement the new `wallet_birth_height` is not rewound
- `dash-spv` mempool monitoring fetches mixing transactions announced as `MSG_DSTX` and version 2
  asset unlocks announced as `MSG_ASSET_UNLOCK` by instance hash, tracks broadcast echoes for both,
  and settles their `getdata` accounting on `tx` replies
- `dashcore-rpc` reads more of what Dash Core v24 answers. `get_protx_info` sent the ProTx hash
  byte-reversed and never found it; `QuorumRotationInfo` looked for names Core does not use.
  **Breaking** in `dashcore-rpc-json`: `GetWalletInfoResult::time_first_key` and `keypool_oldest`
  are `None` for a wallet with descriptors, `GetBlockResult::cb_tx` is `None` before DIP3,
  `QuorumSnapshot::mn_skip_list` is `Vec<i32>`, and `QuorumRotationInfo` has
  `last_commitment_per_index` instead of `block_hash_list`, and the fourth cycle back as an `Option`
- On every network but mainnet, a wallet with birth height 0 no longer keeps `dash-spv` from
  starting at, or going back to, the birth height of the wallets beside it
- `dashcore-rpc-json` reads Dash Core v24 masternode answers without `-deprecatedrpc=service`:
  when `service` (or `address`) is absent, `Masternode`, `DMNState`, `QuorumMasternodeListItem`
  and `DMNStateDiff` fill it from `addresses.core_p2p`.
  **Breaking** in `dashcore-rpc-json`: `Masternode` and `QuorumMasternodeListItem` gain
  `addresses: Option<MasternodeAddresses>`, and `LoadWalletResult` gains
  `warnings: Option<Vec<String>>`
- `UnloadWalletResult` reads Dash Core v24's `{}` and `{"warnings": [...]}` answers beside the
  older forms, and `MasternodeDiff::deleted_mns` reads ProTx hashes as Core prints them.
  **Breaking** in `dashcore-rpc-json`: `UnloadWalletResult` gains `Warnings { warnings: Vec<String> }`,
  and `MasternodeDiff::deleted_mns` is `Vec<ProTxHash>` instead of `Vec<QuorumMasternodeListItem>`
- `dash-spv` rejects transactions whose individual or summed output values exceed `MAX_MONEY` both
  when received from peers in the mempool and in `broadcast_transaction` (with mempool tracking on
  or off), before applying them to the wallet or sending them
- `DashSpvClient`'s stop, a quorum lookup, a lock check or a header request could wait forever when
  the client's masternode or header task ended by itself at the same moment, as after a fail-stop

### Removed

- **Breaking:** `dashcore::blockdata::weight::Weight`, re-exported from `bitcoin-units` (now 0.7.0
  from crates.io), loses the deprecated `to_vbytes_floor` and `to_vbytes_ceil`; use `to_vb_floor`
  and `to_vb_ceil`, which return the same values

## 0.46.1 - 2026-11-23

### Highlights

- **InstantSend locks decided by the masternode engine:** a lock is verified only against a stored rotation cycle that may sign it, kept pending while its quorum is missing and dropped once a complete cycle refutes it, instead of waiting out its TTL (#1419, #1418, #1293, #1324).

### Added

- `InstantLock::hash`, `InstantLock::lock_inputs` and `BlsSecretKey::sign_digest` in `dashcore` and `dashcore-crypto` (#1418) @lklimek

### Changed

- Replace the unmaintained `chrono` with `time`, so rotated `dash-spv` log file names are stamped in UTC instead of local time (#1428) @xdustinface

### Fixed

- **Breaking:** the masternode list engine owns which stored cycles may sign InstantSend locks and when a cycle is complete. The InstantSend manager drops a refuted lock and keeps an undecided one pending. `ValidationError::MissingQuorumData` is new and `QRInfoFeedResult` gains `complete_cycle_height`. The engine snapshot format changes, so the first start after upgrading syncs the masternode lists once (#1419) @lklimek
- **Breaking:** refuse a `QRInfo` whose served `lastCommitmentPerIndex` entry is not in the list at its tip with the same entry hash, with the new `QuorumValidationError::CommitmentNotInList` (#1324) @PastaPastaPasta
- Read each quarter's ChainLock of a rotated quorum from the coinbase of its work block instead of the unverified `quorumsCLSigs` (#1293) @PastaPastaPasta
- Validate every received header batch for continuity, PoW and difficulty before routing it, so an unchecked header can no longer truncate the stored chain (#1304) @ZocoLini
- Don't strand header segments when the tip segment reopens (#1339) @xdustinface
- Keep the headers target at or above the stored tip (#1353) @xdustinface
- Apply a peer change when writing the target height fails (#1449) @PastaPastaPasta
- Time out the peer reader's ping and pong writes (#1340) @ZocoLini
- Mark addresses used on an InstantSend backfill (#1447) @PastaPastaPasta
- Check every account before a late lock backfills a record (#1454) @PastaPastaPasta
- Update the funding account's record of a spend without change when its InstantSend lock, block or ChainLock arrives (#1399) @romchornyi
- Re-emit a record a rescan finds owning more outputs (#1326) @PastaPastaPasta
- Return the next index of an exhausted single-pool account (#1341) @ZocoLini
- Reject an account xpub another account already uses (#1321) @ZocoLini
- Use only the first Platform HTTPS entry, as Dash Core does (#1423) @PastaPastaPasta
- Count the unsigned ProUpShareTx and shared ProRegTx signatures in `max_signed_size` (#1424) @PastaPastaPasta

## 0.46.0 - 2026-11-13

### Highlights

- **SPV network rewrite:** one `PeerNetworkManager` routes requests, controls flow by bytes in flight and swaps slow peers, which roughly halves mainnet sync time. Peers can talk over BIP324 v2 encrypted transport, and peer events stay consistent across `stop` (#902, #264, #1325, #1327).
- **Verified masternode lists:** every `MnListDiff` is checked against its block's coinbase before it applies, headers are checked against Dark Gravity Wave difficulty, ChainLocks are only verified with a verified quorum, and masternode sync recovers from bad, missing or refused diffs (#1200, #1161, #1168, #1211, #1258, #1254, #1284, #1306, #1307, #1308).
- **Faster restarts:** the masternode list engine is persisted as one compact snapshot instead of replaying stored messages, masternode lists share their maps and stay within a retention window, storage is versioned, and the checkpoints are generated from the network (#1221, #1227, #1066, #1072, #1084, #375).
- **Base SDK and rust-bitcoin crates:** keys, signatures, hashes, units, BLS and EdDSA, proof of work and network parameters come from `bitcoin-crypto`, `bitcoin_hashes` 1.x, `bitcoin_units`, `dash-pkc`, `dash-pow` and `dash-params` (#1036, #1108, #1151, #1214, #1223, #1288, #1320).
- **Smaller surface:** the `key-wallet-ffi` and `dash-spv-ffi` crates, SegWit and Taproot, BIP38, the vendored PSBT code and the `bitcoinconsensus` feature are removed, and `dash-spv` keeps its storage and sync modules private (#776, #1251, #400, #1111, #1041, #1318, #1176, #1189).
- **Secret hygiene:** mnemonic phrases, seeds and secret keys are returned in wiped buffers and no longer copied unwiped, and `Debug` and `Display` output no longer show chain codes, seeds or mnemonic words (#1225, #1265, #1266, #1267, #1271, #1274, #1279).

### Added

- BIP324 v2 encrypted P2P transport in `dash-spv`, chosen with `ClientConfig::with_transport_preference` (`V2Preferred` by default, `V2Only` or `V1Only`), and `NetworkMessage::consensus_encode_v2` and `consensus_decode_v2` in `dashcore`. It needs `bip324` 0.11.1 (#264, #1310) @PastaPastaPasta
- `ServiceFlags::P2P_V2` in `dashcore`, Dash Core's `NODE_P2P_V2` (bit 12) for the BIP324 transport (#1255) @PastaPastaPasta
- Restore externally persisted spent-output claims with `ManagedWalletInfo::restore_spent_outpoints` in `key-wallet`.
  Claims are held once per wallet and guard every account that holds funds, including one added later.
  It returns the restored outpoints the wallet still holds as UTXOs, which stay credited. (#1112) @lklimek
- Restore UTXOs from host storage into the account that owns their address with `ManagedWalletInfo::restore_utxos` in `key-wallet`. UTXOs no account reaches are returned to the caller (#1295) @PastaPastaPasta
- Extend the CoinJoin address pools of a fresh wallet before its first sync with `ManagedWalletInfo::extend_coinjoin_pools`, for wallets migrated from DashSync (#1105) @romchornyi
- `BuilderError::FundsAwaitingFinality` tells when only coins awaiting finality would fund a build restricted to final inputs (#1192) @ZocoLini
- Make `ManagedWalletInfo::transaction_is_settled` public (#1186) @ZocoLini
- DIP-13 application session authentication and encryption paths in `key-wallet` (#1049) @PastaPastaPasta
- `TxIn::claimed_p2pkh_address` returns the P2PKH address an input's scriptSig claims to spend from. The signature is not verified (#1282) @xdustinface
- `CoinbasePayload::from_coinbase_tx` reads a coinbase payload of a newer version as far as this crate knows its layout (#1306) @shumkov
- `BlsSignature::is_valid` and `CoinbasePayload::chain_lock_candidate` (#1284) @PastaPastaPasta
- Make `PublicKey::with_serialized` public (#1144) @kwvg
- `EcdsaPublicKey`, `EcdsaSecretKey`, `EcdsaSignature`, `EcdsaRecSignature`,
  `EcdsaError` and the `ECDSA_*_LEN` constants in `dashcore::ecdsa` (#1151) @kwvg
- `EcdsaSecretKey::generate` with the `rand` feature (#1151) @kwvg
- `EcdsaSignature::is_low_s` (#1214) @kwvg
- `TryFrom<&[u8]>` for `PublicKey` (#1151) @kwvg
- `Network::chain_params` in `dash-network`, the network's chain parameters (#1223) @kwvg
- `Network::addr_params` in `dash-network`, the network's address and key
  prefixes (#1223) @kwvg
- `pow::MAINNET_DGW_TOLERANT_HEIGHT`, the last mainnet height whose bits need
  only be within 50% of Dark Gravity Wave's (#1223) @kwvg
- `LLMQType::dkg_interval`, `LLMQType::active_window` and
  `LLMQType::dkg_window_at_cycle` (#1223) @kwvg
- `LlmqParams`, re-exported from `dash-params`, and
  `From<dash_params::LlmqType>` for `LLMQType` (#1223) @kwvg
- `ExtNetInfo::validate_ports_and_duplicates` in `dashcore`, which checks a version-3 address map
  against the port and duplicate-entry rules of Dash Core v24 and returns Core's status for the
  first rule it breaks, `ExtNetInfoError::Duplicate` or `ExtNetInfoError::BadPort` (#1226) @shumkov
- `NetInfoEntry::port` in `dashcore` (#1226) @shumkov
- **Breaking:** decode and encode special transaction types 10, 11 and 12 (#1156) @ZocoLini
- **Breaking:** a stable txid for version 2 asset unlocks, `Transaction::instance_hash` and `MSG_ASSET_UNLOCK` (#1157) @ZocoLini
- Version the `dash-spv` storage and migrate it on start (#1084) @ZocoLini
- `--birth-height` flag for the `dash-spv` CLI, which anchors the sync at the nearest checkpoint at or before it (#849) @xdustinface
- The `generate-checkpoints` binary, which builds the checkpoint files from the network (#375) @ZocoLini
- Trace segment cache hits and misses in `dash-spv` (#1089) @ZocoLini

### Changed

- **Breaking:** rewrite the `dash-spv` network layer around one `PeerNetworkManager` that de-duplicates and requeues requests, controls flow by bytes in flight, picks the least loaded peer, swaps slow peers and hedges stalled block requests. Mainnet sync takes about half the time. `DownloadCoordinator`, `MessageDispatcher`, `PeerPool`, peer reputation and peer storage are removed, framing moves to `RawNetworkMessageCodec` in `dashcore` behind a new `tokio` feature, and `rayon` is no longer used by `dash-spv` (#902) @ZocoLini
- **Breaking:** `NetworkEvent::PeersUpdated` loses `connected_count`. Use `addresses.len()`. Its `addresses` always list the current peers, and the event after `stop` lists none (#1327) @xdustinface
- **Breaking:** `dash-spv` persists the masternode list engine as one snapshot instead of replaying the stored `MnListDiff` and `QRInfo` messages on every start. Each shared entry is written once, and a snapshot that fails to read but still decodes is kept. The first start after upgrading syncs the masternode lists once. `get_quorum_at_height` only resolves heights within the engine's retention window (#1221, #1227, #1246, #1247) @ZocoLini @xdustinface
- **Breaking:** `DashSpvClient::latest_coinbase()` returns the coinbase payload of the newest diff the masternode list engine validated, instead of the unverified payload of the newest diff. The engine snapshot keeps it across restarts (#1202) @ZocoLini
- **Breaking:** resolve masternode engine heights from the header storage, which moves the masternode list engine into `dash-spv` (#1094) @ZocoLini
- **Breaking:** verify quorums inside the masternode list engine (#1076) @ZocoLini
- **Breaking:** share masternode and quorum maps between masternode lists (#1066) @ZocoLini
- Keep masternode lists within a retention window as the tip moves (#1072) @ZocoLini
- Keep the QRInfo cycle layout in the masternode list engine (#1061) @ZocoLini
- **Breaking:** generate the checkpoints from the network. A checkpoint is its height and the 25 headers that end at it, so the difficulty of the headers after it is checked from the first one on. This fixes the `time` and `bits` of the mainnet checkpoint at 750000 (#375) @ZocoLini
- **Breaking:** make the storage of `dash-spv` private and add header queries to `DashSpvClient` (#1176) @ZocoLini
- **Breaking:** make the `sync` module of `dash-spv` private. Its public types are re-exported at the crate root, and unused manager methods are removed (#1189) @ZocoLini
- **Breaking:** make the `validation` module of `dash-spv` private, and deny the `unnameable_types` lint across the workspace (#1248) @ZocoLini
- **Breaking:** truncate the whole storage above a fork in one call (#1203) @ZocoLini
- **Breaking:** wallets roll back above a fork: `WalletInfoInterface::truncate_above` and `WalletInterface::truncate_above` are new required methods, with `WalletEvent::ChainTruncated` and `TruncateBelowChainLock` errors (#1104) @ZocoLini
- **Breaking:** make `DashSpvClient::is_running` synchronous (#1177) @ZocoLini
- **Breaking:** `DerivationPath::application_encryption_path` takes the DIP-13 rotation level and returns a `Result`. The old layout is `application_encryption_path_without_rotation` (#1250) @PastaPastaPasta
- **Breaking:** `Mnemonic::phrase`, `Mnemonic::to_seed` and `Wallet::wallet_seed_bytes` return `Zeroizing` buffers (#1266) @PastaPastaPasta
- **Breaking:** the CLI and logging dependencies of `dash-spv` are optional, behind the `cli` and `logging` features, and shared dependencies are defined in the workspace (#1289) @ZocoLini
- **Breaking:** bump `rand` to 0.9, `getrandom` to 0.4 and `secp256k1` to 0.33, and drop the `secp256k1` context (#1042) @kwvg
- **Breaking:** BLS types sit behind newtypes in the `dashcore-crypto` crate and use `dash-pkc` instead of the `blsful` fork (#1036) @kwvg
- **Breaking:** EdDSA types sit behind newtypes and use `dash-pkc` (#1056) @kwvg
- Backport rust-bitcoin#5680, drop the unconstructed Ed25519 error variants and the base58 module (#1053) @kwvg
- **Breaking:** `LLMQType::params` returns `LlmqParams`, whose DKG fields are
  flat `u16`s (`dkg_interval`, `dkg_mining_window_start`, …), and
  `LlmqDevnetParams` takes `u16`s (#1223) @kwvg
- **Breaking:** `next_work_required` and `bits_meet_required` are free
  functions in `pow` that take a `Network` (#1223) @kwvg
- **Breaking:** `NetworkExt::known_genesis_block_hash` returns a `BlockHash`
  instead of an `Option`, and `Network::from_magic` is no longer `const` (#1223) @kwvg
- DNS seeds are fully qualified with a trailing dot, regtest queries
  `dummySeed.invalid.`, and testnet and regtest enable every LLMQ type Dash
  Core runs on them. As in Dash Core, regtest retires `llmq_test_instantsend`
  at its `DIP0024QuorumsHeight` (#1223) @kwvg
- **Breaking:** `dashcore_hashes` re-exports the hash primitives (`sha1`,
  `sha256`, `sha256d`, `sha512`, `sha512_256`, `ripemd160`, `hash160`, `hmac`,
  `siphash24`, `cmp`) from `bitcoin_hashes` 1.x, taken from the same
  `rust-bitcoin` revision as `bitcoin-crypto`. The raw types no longer
  implement bincode or accept byte and sequence forms in serde, and `Error` is
  `FromSliceError` (#1108, #1320) @kwvg @xdustinface
- **Breaking:** hash newtypes no longer have `hash`, `engine` or `from_engine`, and gain const
  `from_byte_array`, `to_byte_array` and `as_byte_array`. Hash through the inner type, as in
  `Txid::from_raw_hash(sha256d::Hash::hash(..))`. `HashEngine` uses `finalize()` without
  `midstate()`, `HmacEngine<T>` takes the engine type, and `sha256t_hash_newtype!` and
  `siphash24::State` are removed (#1320) @xdustinface
- **Breaking:** hex goes through `hex-conservative` 1.x, so `HexToArrayError`
  and `HexToBytesError` become `DecodeFixedLengthBytesError` and
  `DecodeVariableLengthBytesError` wherever `from_hex`, `FromStr` or a hex
  error variant carried them (#1110) @kwvg
- **Breaking:** `BlsPkBytes::from_hex` and `BlsSigBytes::from_hex` report
  `DecodeFixedLengthBytesError` instead of `hex::FromHexError`, and
  `dashcore_rpc_json::HexError` wraps `DecodeVariableLengthBytesError` (#1115) @kwvg
- **Breaking:** hashes honour the format precision, so `{:.8}` prints 8 digits (#1108) @kwvg
- **Breaking:** `hash_x11::Midstate` is replaced by `[u8; 32]`, and
  `hash_x11::HashEngine::n_bytes_hashed()` returns the bytes written (#1110) @kwvg
- **Breaking:** the absolute and relative lock time types, `Weight` and `ParseIntError` re-export
  `bitcoin_units`. Absolute `Time` is `MedianTimePast`, relative `Height` and `Time` are
  `NumberOfBlocks` and `NumberOf512Seconds`, and `absolute::LockTime::is_satisfied_by` requires a
  median time past greater than the lock, as Dash Core does (#1288) @kwvg
- **Breaking:** `EcdsaSighashType` comes from `bitcoin-crypto` and gains a
  `NonStandard` variant, which `from_consensus` returns for non-standard flags
  and which displays, parses and serializes as `0xNN`. The `from_standard` error
  is `NonStandardSighashTypeError`, and `sighash::Error` no longer derives `Copy`,
  `PartialOrd`, `Ord` or `Hash` (#1108) @kwvg
- **Breaking:** `ecdsa::Signature` and `ecdsa::SerializedSignature` come from
  `bitcoin-crypto`. `Signature` fields and human-readable serde keys are
  renamed from `sig` and `hash_ty` to `signature` and `sighash_type`.
  `signature` is a `secp256k1` signature.
  `DecodeError` and `ParseSignatureError` replace `ecdsa::Error`. Formatting
  flags apply to the whole encoding instead of being ignored (#1151) @kwvg
- **Breaking:** the `dashcore::ecdsa` newtypes replace the `secp256k1` keys and
  signatures in `PublicKey`, `PrivateKey`, `ExtendedPrivKey`, `ExtendedPubKey`,
  `RootExtendedPrivKey`, `RootExtendedPubKey`, `Wallet` key derivation,
  `AssetLockCreditKeys` and `Signer`. `EcdsaPublicKey` converts into
  `XOnlyPublicKey` and `EcdsaSecretKey` into `Keypair` (#1151) @kwvg
- **Breaking:** `key::XOnlyPublicKey`, `Keypair` and `Parity` come from `bitcoin-crypto`, whose
  `XOnlyPublicKey` keeps its parity (#1151) @kwvg
- **Breaking:** `PrivateKey` is no longer `Copy`. `to_bytes` and `to_wif` take
  `&self` instead of `self` (#1151) @kwvg
- **Breaking:** `Ecdsa(EcdsaError)` replaces `key::Error::Secp256k1` and
  `bip32::Error::Secp256k1`. `MessageSignatureError::InvalidEncoding` holds an
  `EcdsaError` instead of a `secp256k1::Error`. Failed verification reads
  "signature verification failed" instead of "signature failed verification" (#1151) @kwvg
- **Breaking:** `dashcore::eddsa` uses the `dash-pkc` types, so `EddsaPkBytes`
  and `EddsaSkBytes` no longer implement `BaseCodec` and `EddsaError` changes
  shape. Use `EddsaPublicKey::try_from`, `EddsaPkHash::from` and
  `EddsaSecretKey::public_key` instead of `EddsaPkBytes::validate`,
  `EddsaPkBytes::hash` and `EddsaSkBytes::public_key` (#1108) @kwvg
- **Breaking:** `dashcore-crypto` re-exports `dash-pkc` 0.2.
  `EddsaPublicKey::verify` and `EddsaSecretKey::sign` are renamed to
  `verify_message` and `sign_message`, the BLS and ECDSA types under
  `dash_pkc` split signing and verification into `_digest` and `_message`
  methods, and `dash_pkc`'s `BlsPkBytes`, `BlsSigBytes` and `BlsSkBytes` lose
  their scheme parameter (#1214) @kwvg
- **Breaking:** `EcdsaPublicKey::verify`, and `signer::verify_data_signature`
  with it, accept a high-S signature like its low-S twin, as Dash Core does.
  Check `EcdsaSignature::is_low_s` to refuse malleable signatures (#1214) @kwvg
- **Breaking:** `dash-pow` replaces `rs-x11-hash` for X11, so
  `dashcore_hashes` loses its `rs-x11-hash` feature and no longer needs a C
  toolchain. X11 hashes inputs of any length, where `rs-x11-hash` always read
  80 bytes. AES runs in hardware when the build enables the target features
  `dash-pow` needs, and in software otherwise (#1214) @kwvg
  - Cargo ignores a dependency's profile overrides, so set `opt-level = 3`
    under `[profile.dev.package.dash-pow]` to keep debug builds fast enough
    for header sync
- **Breaking:** `QualifiedMasternodeListEntry::entry_hash` and
  `MessageVerificationError::ThresholdSignatureNotValid` hold `Sha256dHash` (#1108) @kwvg
- **Breaking:** `dashcore::base58` is `base58ck` 0.5.0, taken through `bitcoin-crypto`, so
  `Base58CkString` replaces the `encode_*` functions, `decode` without a checksum is gone and the
  `Base58` error variants carry `base58::DecodeCheckError` (#1108, #1224) @kwvg @PastaPastaPasta
- **Breaking:** `Work` and `Target` display as 64-digit hex instead of decimal,
  and their hex formatting ignores width and fill (#1142) @kwvg
- **Breaking:** `Target::difficulty` returns 0 for a zero target instead of
  panicking, and `Work` addition and subtraction wrap instead of panicking on
  overflow in debug builds (#1142) @kwvg
- **Breaking:** `ExtendedPrivKey::new_master` rejects seeds outside 16 to 64
  bytes with `bip32::Error::InvalidSeedLength`, which
  `RootExtendedPrivKey::new_master` returns instead of `InvalidParameter` (#1144) @kwvg
- **Breaking:** `EcdsaRecSignature` rejects headers above 34 when read (#1151) @kwvg
- **Breaking:** set consensus params to Dash Core's values (#1160) @ZocoLini
- Relicense `dash-network`, `dash-network-seeds`, `dash-spv`, `dash-spv-bench`, `git-state` and
  `masternode-seeds-fetcher` to CC0-1.0 (#1108) @kwvg
- All workspace crates declare a MSRV of 1.89 (#1108) @kwvg
- `ManagedWalletInfo::sweep_conflicts` and `abandon_transaction_with_spends` in `key-wallet` release
  a restored spent-output claim that names a transaction they remove. `released_outpoints` of a
  sweep, as `WalletEvent::TransactionsSwept` carries it, lists an outpoint only once no claim and
  no account's own spent mark guards it. (#1112) @lklimek
- Human-readable serde of `PublicKey`, `ShortId` and `PlatformNodeId` also
  accepts raw bytes, and their deserialization errors read differently (#1151) @kwvg
- `RootExtendedPubKey` now supports hybrid SEC1 public keys in human-readable
  serde, and writes them back compressed (#1151) @kwvg
- `dash-spv` wraps its user agent in `/` delimiters and caps it at 256 bytes, devnet user agents
  name `dash-spv`, and `DevnetConfig::validate` rejects a devnet name whose user agent would be
  longer (#1311) @xdustinface
- Reconcile late inputs and publish accounting corrections in `key-wallet` (#1082) @lklimek
- Drop the committed-range sweep and the collected-scripts rescan from `dash-spv` (#1016) @ZocoLini
- Store each segment type with its own segment size, stream segments to disk, keep two segments resident, persist a dirty segment when it is evicted and delete dropped segment files right away (#1092, #1088, #1086, #1087, #1090) @ZocoLini
- Index header hashes by groups of their first bytes (#1095) @ZocoLini
- Box the large `NetworkMessage` payloads (#1098) @ZocoLini
- Validate a non-rotating quorum once (#1067) @ZocoLini
- Stop requesting work-block lists for retired quorum types (#1080) @ZocoLini
- Update `jsonrpc` to 0.21, `base64` to 0.23 and `pprof` to 0.15 (#1316, #1317, #1313)
- Refresh masternode seed files (#1107, #1285)

### Fixed

- **Breaking:** verify every `MnListDiff` against its block's coinbase before applying it, so a peer can no longer inject quorum keys. `MasternodeList::verify_coinbase_roots` replaces `has_valid_mn_list_root` and `has_valid_llmq_list_root` (#1200) @ZocoLini
- **Breaking:** validate header difficulty against Dark Gravity Wave, so past the last checkpoint a peer can no longer serve a chain of minimal difficulty. `BlockHeaderValidator::new` takes the network and the headers the batch extends (#1161) @ZocoLini
- Only verify ChainLocks with a verified quorum (#1168) @PastaPastaPasta
- Check received blocks against their header merkle root (#1169) @PastaPastaPasta
- Reject CFHeaders batches that don't connect to the stored filter headers (#1166) @PastaPastaPasta
- **Breaking:** a refused or interrupted QRInfo leaves the masternode list engine as it was, and a header storage failure is no longer taken for a refusal (#1211) @shumkov
- **Breaking:** keep masternode sync live on bad or missing diffs. Only a diff that contradicts itself or its block header bans the peer (#1258) @xdustinface
- Keep retrying QRInfo on an empty masternode list engine instead of stopping for the life of the process (#1254) @xdustinface
- Take the member-selection ChainLock of a non-rotating quorum from the work block's coinbase, as Dash Core does (#1284) @PastaPastaPasta
- Read a coinbase payload of a newer version, so masternode sync keeps working when a network activates a new CbTx layout (#1306) @shumkov
- **Breaking:** bound partial merkle trees by Dash's block size, 33,333 transactions instead of Bitcoin's 16,666. `blockdata::constants::MAX_BLOCK_SIZE` replaces `MAX_BLOCK_WEIGHT` and `MIN_TRANSACTION_WEIGHT` (#1307) @shumkov
- **Breaking:** keep the type byte of quorum types this crate does not know, so their commitments hash as in Dash Core. `LLMQType::LlmqtypeUnknown` becomes `LlmqtypeUnknown(u8)` (#1308) @shumkov
- Fetch the work-block lists a tip update's quorums need (#1150) @PastaPastaPasta
- Replay a first QRInfo before the diffs built on its lists (#1091) @ZocoLini
- Defer a ChainLock until the masternode lists reach it, and keep it pending until its header is stored (#1063, #1159) @ZocoLini
- Follow the network onto a branch that replaces stored blocks (#1102) @ZocoLini
- Let a stopped client start again, stop a client that is still starting, run the storage worker only between start and stop, and make `stop` wait for the tasks the sync loop detaches (#1097, #1101, #1183, #1178) @ZocoLini
- Keep peer events consistent across `stop`, so event handlers no longer see departed peers as connected (#1325) @xdustinface
- Off Unix (Windows), `dash-spv` no longer deletes its data-directory lock file when the lock is
  dropped: when Windows deletes with POSIX semantics, an opener holding the deleted file and a
  later opener of a new file at the path could both hold the lock, and otherwise a later opener
  failed to open the path until every handle to the deleted file closed (#1263) @PastaPastaPasta
- The `dash-spv` data-directory lock is exclusive: a refused open no longer truncates the holder's
  lock file (its PID), and on Unix an opener that locks a lock file its holder has just unlinked
  opens it again instead of holding a lock no later opener sees (#1257) @PastaPastaPasta
- `dash-spv` drops the masternode lists, and the rotated quorum cycles, built
  above a fork it follows, so they no longer answer for blocks that left the
  chain (#1201) @shumkov
- `dash-spv` no longer follows a fork that branches off below the newest
  checkpoint its stored chain reaches (#1201) @shumkov
- In `key-wallet`, `Seed`'s `Display` no longer prints the seed's first and last 4 bytes (it now
  matches its `Debug`, `Seed(***)`), `RootExtendedPubKey`'s `Debug` no longer prints the chain code,
  and the `Debug` of `ChainCode` and `Fingerprint` no longer ends with a stray `)` (#1267) @PastaPastaPasta
- `Debug` output of `ExtendedPrivKey`, `ExtendedBLSPrivKey` and `ExtendedEd25519PrivKey` in
  `key-wallet` no longer prints the chain code, and `Mnemonic` and `RootExtendedPrivKey` have a
  `Debug` that prints no words, chain code or key (#1265) @PastaPastaPasta
- `key-wallet` wipes the copies of a mnemonic phrase it makes while normalizing, parsing and
  bincode-decoding it (#1271, #1274, #1279) @PastaPastaPasta
- Signing a hash and parsing a WIF key no longer leave copies of the secret key in memory (#1225) @lklimek
- `key-wallet` attributes a provider transaction to the wallet when it pays one of the wallet's
  scripts through a version 3 (DIP-0026) payout, a shared collateral's refund or reward script, or a
  ProUpShareTx reward script; only the legacy `script_payout` was checked (#1256) @PastaPastaPasta
- Correct retained spender amounts and direction when late funding reveals owned inputs,
  including newly discovered owned outputs and InstantSend locks received through live SPV
  after account import. Preserve spender context and suppress duplicate lock notifications. (#1106) @lklimek
- Load an unparsable address of a sent output as `None` instead of failing to load the whole transaction record (#1280) @xdustinface
- **Breaking:** `Inventory::CompactBlock` is inventory type 20, Dash Core's `MSG_CMPCT_BLOCK`;
  it was encoded and decoded as Bitcoin's 4, which Dash Core doesn't define (#1255) @PastaPastaPasta
- Build compact block short IDs from the instance hash, as Dash Core does (#1319) @PastaPastaPasta
- Sign-extend a negative transaction version over the type, as Dash Core does, so such transactions get Core's txid and sighash (#1281) @xdustinface
- Leave `OP_CODESEPARATOR` out of the legacy sighash script code, as Dash Core does (#1269) @PastaPastaPasta
- Write a transaction's special payload only from version 3, as Dash Core does (#1273) @PastaPastaPasta
- Keep the stored serde index of every transaction payload variant (#1175) @lklimek
- Treat `SIGHASH_SINGLE` flags with `ANYONECANPAY` set, such as `0x83`, as
  single when checking for the legacy `SIGHASH_SINGLE` bug (#1108) @kwvg
- **Breaking:** a header whose nBits is negative or overflows now has zero
  work. Previously it decoded to `Target::ZERO`, whose `to_work()` returned the
  maximum work, so it outweighed any valid chain in chainwork comparisons (#1142) @kwvg
- **Breaking:** `Target::from_compact` returns `Target::ZERO` for overflowing
  nBits instead of a wrapped value (#1142) @kwvg
- Reject WIF keys whose compression flag is not `0x01`, with
  `key::Error::InvalidWifCompressionFlag` (#1144) @kwvg
- Accept an IL of zero in `key-wallet` private child derivation (#1144) @kwvg
- Reject 256-bit child numbers in `key-wallet` with an odd number of hex digits (#1110) @kwvg
- Refuse DIP-14 256-bit children in BLS and SLIP-10 derivation (#1051) @PastaPastaPasta
- Construct `root_private_key` with `from_secret_bytes` (#1048) @kwvg
- **Breaking:** decode `operatorPayoutAddress` and keep `PoSeRevivedHeight` in masternode list diffs in `rpc-json` (#1179) @shumkov
- Reject `https` URLs in `dashcore-rpc`, whose transport is plaintext HTTP (#1141) @ZocoLini

### Removed

- **Breaking:** remove the `key-wallet-ffi` crate and the `ffi` feature of `dash-network` (#776) @xdustinface
- **Breaking:** remove BIP141 (SegWit) and BIP341 (Taproot) support: the `taproot` module, SegWit
  addresses and scripts, `Wtxid`, `NetworkMessage::WtxidRelay` and version 2 compact blocks. `Witness`
  and BIP144 decoding stay for legacy asset locks (#400) @xdustinface
- **Breaking:** remove the `bitcoinconsensus` feature, `Script::verify`, `Transaction::verify` and
  their `_with_flags` variants (#1318) @xdustinface
- **Breaking:** remove the unused vendored PSBT implementation from `key-wallet` (#1041) @ZocoLini
- **Breaking:** remove the Bitcoin-only `Inventory::WTx`, `Inventory::WitnessTransaction` and
  `Inventory::WitnessBlock` (types 4, 5, `0x40000001` and `0x40000002` now decode as
  `Inventory::Unknown`) and `ServiceFlags::GETUTXO` and `ServiceFlags::WITNESS`, none of which
  Dash Core defines (#1255) @PastaPastaPasta
- **Breaking:** remove BIP38 from `key-wallet` (the `bip38` feature, `Bip38EncryptedKey`,
  `Bip38Mode`, `encrypt_private_key`, `generate_intermediate_code` and the `Wallet` BIP38
  export/import methods) (#1111) @kwvg
- **Breaking:** remove the `hex` re-export from `dashcore_hashes`. Depend on
  `hex-conservative` 1.x directly, where `decode_to_array` and `decode_to_vec`
  replace `FromHex` (#1110) @kwvg
- **Breaking:** remove `forward_hex` and `backward_hex` from the hash types,
  and the `schemars` feature from `dashcore_hashes` (#1110) @kwvg
- **Breaking:** remove `from_bytes_ref` and `from_bytes_mut` from
  `hash_x11::Hash` (#1110) @kwvg
- **Breaking:** remove the `hex` module from `dashcore-private`, and the
  `btreemap_byte_values`, `btreemap_as_seq`, `btreemap_as_seq_byte_values` and
  `hex_bytes` serde helpers from `dashcore::serde_utils` (#1110) @kwvg
- **Breaking:** remove ordering from `PublicKey`, `ExtendedPubKey` and
  `PubKeyOrAddress`, and `PublicKey::to_sort_key` and `SortKey` with it (#1144) @kwvg
- **Breaking:** remove `PublicKey::read_from` and
  `Witness::push_bitcoin_signature` (#1144) @kwvg
- **Breaking:** remove `key::Error::NotSupported`,
  `bip32::Error::NotSupported` and `dashcore_rpc::Error::Secp256k1` (#1144) @kwvg
- **Breaking:** remove `signer::CompactSignature`. Use `EcdsaRecSignature`
  instead (#1151) @kwvg
- **Breaking:** remove `bip32::PublicKey`, `bip32::PrivateKey`,
  `key_wallet::Error::Secp256k1` and `Index<RangeFull>` for `PrivateKey` (#1151) @kwvg
- **Breaking:** remove the `secp256k1` re-exports from `dashcore` and
  `dashcore-crypto`, `key::Secp256k1` and `key::Verification` (#1151) @kwvg
- **Breaking:** remove the `secp-recovery` and `secp-lowmemory` features.
  Message signature recovery is always available (#1151) @kwvg
- **Breaking:** remove `MessageSignature`. Signed messages are
  `EcdsaRecSignature`s, which carry the key compression, and the
  `sign_message` functions `from_slice`, `from_base64`, `to_base64`,
  `recover_pubkey` and `is_signed_by_address` replace its methods (#1151) @kwvg
- **Breaking:** remove `consensus::Params`, superseded by
  `Network::chain_params` and the `pow` functions (#1223) @kwvg
- **Breaking:** remove `LLMQParams`, `DKGParams`, the `LLMQ_*` and `DKG_*`
  constants and `dkg_rotation_params`, superseded by `LLMQType::params` (#1223) @kwvg
- **Breaking:** remove the `PUBKEY_ADDRESS_PREFIX_*` and
  `SCRIPT_ADDRESS_PREFIX_*` constants, superseded by `Network::addr_params` (#1223) @kwvg
- **Breaking:** remove the unused `LLMQType::get_dkg_windows_in_range`,
  `NetworkLLMQExt::get_all_dkg_windows`, `NetworkLLMQExt::is_llmq_type`,
  `DKGWindow::llmq_type` and `From<&LLMQType> for u64` (#1223) @kwvg
- **Breaking:** remove the unused `TARGET_BLOCK_SPACING`,
  `DIFFCHANGE_INTERVAL`, `DIFFCHANGE_TIMESPAN`, `SUBSIDY_HALVING_INTERVAL` and
  `MAX_SCRIPTNUM_VALUE` constants (#1223) @kwvg

## 0.45.0 - 2026-10-21

### Highlights

- **Dash Core v24 support:** v24 masternode lists in `rpc-json` (nested platform addresses, shared and multi-payout masternodes, non-IP services), CbTx v4, ProRegTx, ProUpServTx and ProUpRegTx version 3, raw payloads for unknown special transactions, `getblockchaininfo` and `getdeploymentinfo`, and asset locks decoded without their payload length prefix (#1093, #1136, #1137, #1138, #1152, #1154, #1155, #1165, #1167).
- **GroveDB bincode:** binary serialization moved to `grovedb-bincode` 2.1.0, sharing its traits with Platform (#1005).
- **Wallet funding and reservations:** UTXO and receive-address reservations, owner-tagged reservations, funding from several account types, a CoinJoin funding account and drain mode for asset locks, and OP_RETURN outputs (#812, #818, #916, #925, #915, #944, #922).
- **SPV sync reliability:** sync anchored at the wallet birth height, filter sync no longer stalls after a restart or a full sync, peer selection and stall handling reworked, in-flight downloads requeued on peer disconnect, and committed ranges rescanned for newly derived scripts (#848, #835, #816, #943, #941, #866, #989).
- **Security hardening:** forged ChainLocks are rejected, oversized headers messages are refused, and the RPC client no longer logs request arguments and results, which can carry credentials (#1059, #1140, #1147).

### Added

- `Signer::extended_public_key` (#817) @shumkov
- Address pool gap limits can be changed at runtime (#822) @ZocoLini
- Track internal address pools for CoinJoin accounts (#821) @ZocoLini
- More account types and a strategy to consume every available UTXO (#823) @ZocoLini
- `Zeroize` for `ExtendedPrivKey` (#833) @lklimek
- Seed the sync checkpoint from `birth_height` (#693) @xdustinface
- Anchor sync at the wallet birth height checkpoint in `dash-spv` (#848) @xdustinface
- One-shot transaction decode to (address, amount) structs in `key-wallet-ffi` (#870) @QuantumExplorer
- Typed special transaction payload on `FFITransactionRecord` (#876) @QuantumExplorer
- Floor mainnet sync at the HD/BIP39 activation height (#877) @xdustinface
- Provider key derivation API for operator and platform node keys at an index (#881) @QuantumExplorer
- Dedicated `PlatformNodeId` newtype for `platform_node_id` fields (#885) @QuantumExplorer
- Missing DIP-15 derivation constants in `dip9` (#886) @shumkov
- Stamp retained transaction records with their in-block position (#891) @QuantumExplorer
- Track network acceptance of broadcast transactions in `dash-spv` (#913) @QuantumExplorer
- `dash-spv-bench` multi-scenario sync benchmark harness (#908, #965, #967) @ZocoLini
- Reserve receive addresses on hand-out (#818) @xdustinface
- CoinJoin funding account and drain mode for asset lock builds (#915) @QuantumExplorer
- Owner-tagged reservations to close the broadcast-release race (#916) @bfoss765
- Lossless persistence event channel in `key-wallet-manager` (#927) @QuantumExplorer
- OP_RETURN outputs, output order control and change to VIN0 (#922) @romchornyi
- Fund transactions from several account types (#925) @ZocoLini
- DashPay contact account funding (#929) @ZocoLini
- Fund an asset lock from a caller-chosen list of accounts (#944) @QuantumExplorer
- Canonical `is_contact_owned` predicate on account types (#952) @QuantumExplorer
- Prune spent single-use CoinJoin addresses from the filter scan query (#949) @QuantumExplorer
- Accelerate compressed header sync (#950) @PastaPastaPasta
- Let a drain carry zero-value OP_RETURN data outputs (#928) @HashEngineering
- Carry the sweep winner's mined height on `TransactionsSwept` (#975) @romchornyi
- Payload finalization seam for input-committing special transactions (#991) @QuantumExplorer
- Let a build fund from only the inputs it was given (#994) @romchornyi
- **Breaking:** decode and encode CbTx v4 `merkleRootAssetUnlocks` (#1137) @ZocoLini
- **Breaking:** decode and encode ProUpServTx and ProUpRegTx version 3 (#1138) @ZocoLini
- **Breaking:** decode and encode ProRegTx version 3 (#1152) @ZocoLini
- Decode Core v24 `getblockchaininfo` and add `getdeploymentinfo` (#1165) @shumkov
- Decode asset locks ignoring their payload length prefix (#1167) @shumkov

### Changed

- **Breaking:** the `bincode` feature and binary serialization dependencies now use
  `grovedb-bincode` 2.1.0 and its derive macros from crates.io, sharing the same
  serialization traits as Platform. Existing bincode encodings and C interfaces
  are unchanged, but Rust consumers must use the fork for compatible `Encode`/`Decode` traits.
  The dependency switch does not automatically opt types into `DecodeUntrusted`.
  (#1005) @QuantumExplorer
- **Breaking:** parse Core v24 masternode lists in `rpc-json`, including nested platform addresses, shared and multi-payout masternodes, non-IP services and partial address diffs (#1093) @shumkov
- **Breaking:** decode unknown special transaction types as raw payloads (#1136) @ZocoLini
- **Breaking:** keep special payloads raw when their layout is unknown (#1154) @ZocoLini
- **Breaking:** temporarily expose the coinbase payload of the newest masternode list diff as `MasternodeListEngine::latest_coinbase()` and `DashSpvClient::latest_coinbase()`. It is not verified, so a single peer can serve any payload, and it is replaced by a verified version in a later release (#1204) @shumkov
- **Breaking:** name the outpoints a sweep releases (#962) @romchornyi
- **Breaking:** unify mnemonic parsing on one auto-detecting path (#981) @PastaPastaPasta
- Move `extended_public_key` out of `Signer` into the `ExtendedPubKeySigner` subtrait (#839) @QuantumExplorer
- Refactor `ManagedAccountType::from_account_type` (#828) @ZocoLini
- Compute fewer block hashes (#834) @ZocoLini
- SIMD-batched SipHash-2-4 for BIP158 filter matching (#845) @ZocoLini
- Peer reputation module cleanup (#328) @ZocoLini
- Widen `DEFAULT_COINJOIN_GAP_LIMIT` from 30 to 100 for dashj parity (#868) @bfoss765
- Replace `TARGET_PEERS` with the existing `max_peers` config field (#827) @ZocoLini
- Reduce debug log verbosity in `dash-spv` (#917) @ZocoLini
- Add recent mainnet and testnet checkpoints (#857) @xdustinface
- Refresh masternode seed files and the mainnet seed list (#805, #874, #906, #963, #983, #970)

### Fixed

- Honor the account index in the DashPay derivation path (#813) @shumkov
- Prevent a filter sync crash on a new block after a full sync (#816) @xdustinface
- Resolve a just-retired quorum by walking earlier masternode lists (#801) @xdustinface
- Reprocess blocks on rescan against newly derived scripts (#820) @xdustinface
- Compute the SML entry hash with `SER_GETHASH` semantics (#798) @xdustinface
- Remove a release build warning (#825) @ZocoLini
- Reserve selected UTXOs to prevent double spends (#812) @xdustinface
- Degrade gracefully when advisory file locking is unsupported (#841) @QuantumExplorer
- Avoid filter sync getting stuck on the first new block after a restart (#835) @xdustinface
- Don't build asset locks on unconfirmed funds (#836) @xdustinface
- Preserve UTXO flags across reprocessing (#837) @xdustinface
- Actionable error when `add_account(_, None)` hits a keyless wallet (#847) @lklimek
- Derive the storage lockfile path from the full directory name (#862) @QuantumExplorer
- Zeroize `ExtendedBLSPrivKey` and `ExtendedEd25519PrivKey` on drop (#859) @QuantumExplorer
- Match masternode owner and voting key hashes in compact filters (#863) @xdustinface
- Match masternode collateral outpoints in compact filters (#864) @xdustinface
- Return the fee the transaction actually pays from `build` and `build_signed` (#872) @QuantumExplorer
- Cover CoinJoin and DashPay accounts for AssetLock routing (#867) @bfoss765
- Derive BLS operator and Ed25519 platform node keys per DashSync and dashbls (#879) @QuantumExplorer
- Extend the gap limit for operator keys like owner and voting keys (#882) @QuantumExplorer
- Platform node id is the Tenderdash node ID, not hash160 (#884) @QuantumExplorer
- Normalize `PlatformNodeId` to canonical byte order at the consensus boundary (#889) @QuantumExplorer
- Don't preload filters below the stored range on filter download start (#893) @QuantumExplorer
- Fix issue 911 in `key-wallet` (#914) @ZocoLini
- Rewrite branch-and-bound coin selection (#919) @ZocoLini
- Recover InstantSend locks received before quorum sync completes (#895) @bfoss765
- Record an out-of-order UTXO spend so it no longer shows a phantom unspent balance (#909) @bfoss765
- Fix the dashd process port assignment in tests (#923) @ZocoLini
- Stop counting a contact's watch-only coins as the wallet's (#926) @romchornyi
- Never offer an outpoint the builder already holds (#931) @QuantumExplorer
- Stop the filter rescan loop when the chain anchors above the wallet (#933) @xdustinface
- Use `WalletAccountCreationOptions::default()` in the benchmark framework (#938) @ZocoLini
- Requeue in-flight downloads when a single peer disconnects (#941) @xdustinface
- Reliable peer selection and stall handling during sync (#943) @xdustinface
- Reissue requeued masternode requests from `tick` (#953) @xdustinface
- Key rotation ChainLock signatures per quorum work block (#934) @xdustinface
- Resume on the invariant `start_download` asserts (#955) @romchornyi
- Release clean storage segments below the committed height during long scans (#946) @bfoss765
- Enable `key-wallet/getrandom` for mnemonic generation (#945) @QuantumExplorer
- Stop a never-broadcast transaction from crediting money that does not exist (#961) @romchornyi
- Promote finished header segments from the tick, not only on a message (#960) @romchornyi
- Rescan committed filter ranges for newly derived scripts (#866) @HashEngineering
- Collect a sweep's surviving inputs once instead of per candidate (#966) @romchornyi
- Extend the CFHeaders queue from the tick, not only on a header event (#964) @romchornyi
- Walk a sweep's descendant closure once instead of per generation (#969) @romchornyi
- Recover masternode sync from a rejected QRInfo (#947) @bfoss765
- Accept non-English BIP-39 mnemonics on all parse paths (#980) @llbartekll
- Count acceptance signals that arrived before the broadcast (#982) @romchornyi
- Coalesce committed-range filter rescans across batch commits (#974) @romchornyi
- Build `dash-spv-bench` on a Linux host and survive having no terminal (#987) @ZocoLini
- Report the transactions each account knows in `dash-spv-bench` (#984) @ZocoLini
- Stop pruning spent CoinJoin addresses from the filter scan (#985) @ZocoLini
- Coinbase maturity clock (#996) @ZocoLini
- Promote confirmed spend-only transactions (#998) @shumkov
- Ask every account whether a transaction is new, not just the matched ones (#1000) @ZocoLini
- Keep a spend-first coin recognisable so its spend stays in history (#1001) @ZocoLini
- Discover DashPay asset unlock receipts (#1004) @PastaPastaPasta
- Stop losing derived scripts, and close the loop on wallet state (#989) @ZocoLini
- Prune observed spends during the initial sync, so a wallet persisted mid-sync loads again (#1014) @ZocoLini
- Only decode a special payload from transaction version 3 (#1155) @ZocoLini
- Keep the pre-v4 serde shape of `CoinbasePayload` (#1149) @ZocoLini
- Send the ChainLock block hash in display order to `submitchainlock` (#1148) @ZocoLini
- Consult every fund-bearing account for provider transactions (#1009) @ZocoLini
- Extend DIP-15 contact pools as their payments arrive (#1035) @ZocoLini
- Keep a mined transaction promotable when its IS lock arrives late (#1037) @ZocoLini
- Re-apply a spend whose coin was funded after it (#1015) @ZocoLini
- Reject a ChainLock that the masternode list below its signing height refuses (#1059) @ZocoLini
- Reject headers messages above Core's batch limit (#1140) @ZocoLini
- Keep RPC request arguments and results out of the logs (#1147) @ZocoLini
- Sweep a conflict loser's keys-only records too (#1143) @lklimek
- Set LLMQ params to Dash Core's values (#1187) @ZocoLini

## 0.44.0 - 2026-07-01

### Added

- Storage truncation primitives for reorg support in `dash-spv` (#790) @xdustinface
- Decode SML ProTx v3 entries (#797) @xdustinface
- `normalize_phrase` and `is_word_in_language` helpers in `key-wallet` (#806) @llbartekll

### Changed

- **Breaking:** remove `Address::network()` and replace `Network` with `AddressPrefix` for address prefix handling (#802) @ZocoLini

### Fixed

- Write the compact-size count in `QuorumSnapshot` encode (#796) @xdustinface
- Correct CoinJoin discovery in `key-wallet` (#804) @xdustinface

## 0.43.0 - 2026-06-01

### Added

- Devnet support for `dash-spv` (#784) @xdustinface
- Consolidate devnet config into a `DevnetConfig` struct (#788) @xdustinface
- `downgrade_to_external_signable` method on wallets (#782) @ZocoLini

### Changed

- **Breaking:** network-scoped wallet-id derivation, the same seed now yields different wallet IDs per network (#793) @QuantumExplorer
- Derive `Zeroize` on `WalletType` and wipe key material on `drop` (#780) @ZocoLini
- Avoid rebuilding `script_pubkey`s for BIP158 filter matching (#781) @xdustinface
- Migrate from `vX.Y-dev` branching model to a single `dev` branch (#778) @xdustinface
- Bump workspace version to `0.43.0` (#779) @xdustinface

### Fixed

- Handle buffered sync events during `WaitingForConnections` in `dash-spv` (#768) @xdustinface

## 0.42.0 - 2026-05-15

### Highlights

This is a large release that reworks the SPV client, wallet, and FFI surface. The most impactful changes:

- **Sync architecture rewrite:** the block, filter, and masternode sync pipelines were rewritten end-to-end, with explicit state machines, hardened reconnect and resume paths, deadlock fixes, and a long tail of correctness fixes around filter batching, in-flight state on disconnect, and post-sync header handling (#411, #440, #451, #452, #738).
- **`dashd` integration tests:** end-to-end SPV sync tests against a real regtest `dashd` covering sync, restarts, disconnections, transactions, masternodes, and multi-wallet, gating the `spv` and `ffi` CI groups (#464, #697, #740).
- **Mempool support:** a real mempool path through the SPV client with a `--mempool-strategy` CLI argument, plus a `CoinSelector` that can spend mempool UTXOs, driving a new transaction confirmation lifecycle (#558, #540, #552, #748).
- **Hardcoded masternode seeds:** vendored masternode seed files with weekly CI auto-refresh so cold-start bootstrapping no longer waits for a full `QRInfo` sync (#678).
- **Wallet manager extraction and atomic events:** core transaction building and signing moved into a dedicated wallet manager, wallet events are now atomic, and per-account balance diffs are carried on events (#594, #727, #696, #706).
- **FFI surface expansion:** full `TransactionRecord` exposed through FFI and wallet events, asset-lock builder, `MasternodeListEngine` accessor, transaction broadcast, error callback registration, and an async `Signer` trait for iOS workflows (#614, #600, #608, #458, #661).
- **Platform and Asset Lock:** a new `PlatformPayment` managed account to track Platform balances, plus Asset Lock derivation subfeatures 4 and 5 and a corrected `AssetLockTx` structure (#365, #368, #454, #659).
- **`no-std` support dropped:** incomplete `no-std` support was removed across `dashcore`, `hashes`, `internals`, and `key-wallet` to simplify the codebase (#518, #519, #520, #521).

### Added

- Bump `rs-x11-hash` to `0.1.9` for windows support (#319) @xdustinface
- Track `synced_height` per `ManagedWalletInfo` (#305) @xdustinface
- Capture new addresses from `maintain_gap_limit` (#287) @xdustinface
- Store block hashes along with the headers in segments (#351) @ZocoLini
- Add `wallet_manager_network` FFI function (#360) @QuantumExplorer
- Add PlatformPayment account specifications and creation logic (#365) @QuantumExplorer
- Introduce `BlockHeaderStorage.get_tip` helper (#359) @xdustinface
- Introduce `MessageDispatcher` in network manager (#383) @xdustinface
- Implement parallel filter matching (#303) @xdustinface
- Include module names in the log output (#391) @xdustinface
- Add synced height to the wallet interface (#396) @xdustinface
- Introduce `PersistentBlockStorage` (#397) @xdustinface
- New managed platform account to track platform balances (#368) @QuantumExplorer
- Add `--mnemonic-file`, `--data-dir` and logfiles to ffi-cli (#408) @xdustinface
- Add logging for InstantLock quorum lookup (#412) @xdustinface
- Hardcoded checkpoints every 50k blocks (#410) @xdustinface
- Rewrite, fix and improve the sync architecture (#411) @xdustinface
- Add more InstantSend debug logs (#413) @xdustinface
- Collect addresses from connected peers (#421) @xdustinface
- Persist best `ChainLock` to disk via `MetadataStorage` (#419) @xdustinface
- Validate received headers were actually requested (#438) @xdustinface
- React to network events in maintenance loop (#433) @xdustinface
- Add Asset Lock derivation path subfeatures 4 and 5 (#454) @QuantumExplorer
- Transaction broadcast ffi function (#458) @ZocoLini
- Add `cycle` to `SyncEvent::SyncComplete` (#459) @xdustinface
- Report/propagate client start/run failures (#432) @xdustinface
- Persist and restore target height via `MetadataStorage` (#476) @xdustinface
- Dispatch progress callback on registration (#473) @xdustinface
- Add `thread-local` logging support for parallel test isolation (#485) @xdustinface
- Add `dashd` integration tests for SPV sync (#464) @xdustinface
- Add `--mempool-strategy` CLI argument (#526) @xdustinface
- Log wallet events in the client's run loop (#525) @xdustinface
- Format wallet event amounts as DASH (#530) @xdustinface
- Wallet transaction confirmation lifecycle (#540) @xdustinface
- Add `TransactionStatusChanged` event and emit wallet events (#552) @xdustinface
- Add mempool support (#558) @xdustinface
- Expose asset lock transaction builder (#600) @QuantumExplorer
- Expose MasternodeListEngine accessor on FFIDashSpvClient (#608) @QuantumExplorer
- Track input/output details and direction in `TransactionRecord` (#605) @xdustinface
- Expose full `TransactionRecord` through FFI and wallet events (#614) @xdustinface
- Validate transaction label size (#617) @xdustinface
- Include `InstantLock` in `TransactionContext::InstantSend` variant (#615) @xdustinface
- Add address and value fields to FFIOutputDetail (#640) @llbartekll
- Enabled and updated key-wallet-ffi unit tests defined out of scope (#644) @ZocoLini
- Rebroadcast unconfirmed self-sent transactions (#627) @xdustinface
- Add async Signer trait and build_asset_lock_with_signer (#661) @QuantumExplorer
- Enforce required peer capabilities (#671) @xdustinface
- New more ergonomic FFIError implementation (#670) @ZocoLini
- Implement From and Drop traits for FFITransactionRecord and its members if needed (#676) @ZocoLini
- Hardcoded masternode seed files + weekly auto-refresh (#678) @QuantumExplorer
- Support multiple spv event handlers (#682) @xdustinface
- Make wallet events atomic (#696) @xdustinface
- Add mutable-pair accessors + insert_wallet (#685) @QuantumExplorer
- Expose bls and eddsa features (#700) @QuantumExplorer
- Per-wallet filter scan and runtime wallet catch-up (#694) @xdustinface
- Carry per-account balance diff on WalletEvent (#706) @QuantumExplorer
- Expose `instant_send_locks` accessor on `ManagedWalletInfo` (#712) @QuantumExplorer
- Carry addresses_derived on TransactionDetected / BlockProcessed (#725) @QuantumExplorer
- Add keep-finalized-transactions Cargo feature (#733) @QuantumExplorer
- Drive masternode sync via `PipelineMode` state machine (#738) @xdustinface
- Add `build_and_sign_transaction_with_signer` (#735) @ZocoLini
- Add `managed_core_account_set_transaction_label` FFI function (#618) @xdustinface
- Add chainlock handling to the wallet (#756) @xdustinface
- Add serde derives for AssetLockFundingType and DerivedAddress (#761) @lklimek
- Always emit `ChainLockProcessed` on chainlock advance (#769) @shumkov
- Log version with git commit for dev builds (#770) @xdustinface

### Changed

- Add explicit UTF-8 encoding for FFI doc generation (#322) @xdustinface
- Add `.gitattributes` to enforce LF line endings (#321) @xdustinface
- Exclude `dash-fuzz` from clippy on Windows (#320) @xdustinface
- Update `pre-commit` hooks to latest versions (#315) @xdustinface
- Rework storage to periodically persist (#278) @ZocoLini
- Instant lock validation cleanup/simplify (#329) @ZocoLini
- Move `Send + Sync + 'static` bounds into trait definitions (#331) @xdustinface
- Use separate target dirs for pre-commit (#330) @xdustinface
- Overhaul CI (#253) @xdustinface
- Cleanup `WalletBalance` (#335) @xdustinface
- Consolidate balance calculations (#338) @xdustinface
- Consolidate UTXO helpers in `test_utils` module (#334) @xdustinface
- Ignore bincode unmaintained advisory `RUSTSEC-2025-0141` (#343) @xdustinface
- Simplify immature transactions handling (#307) @xdustinface
- Storage manager trait splitted into multiple subtraits (#311) @ZocoLini
- Cleanup unused config parameters (#346) @xdustinface
- Cleanup message handler re-enable skipped tests (#352) @ZocoLini
- Add `test_utils` modules (#347) @ZocoLini
- Move `Headers2` processing into network layer (#369) @xdustinface
- Move storage tests into unit tests and drop duplicated tests (#371) @ZocoLini
- Unify validation with a `Validator` trait (#355) @ZocoLini
- Move sync system into `sync/legacy` (#379) @xdustinface
- Streamline peer related data storage (#327) @ZocoLini
- Replace some test helpers with test-utils dummy helpers (#389) @ZocoLini
- Unify all `MockNetworkManager` into one (#388) @ZocoLini
- Build `DiskStorageManager` from config path (#366) @ZocoLini
- Move `get_peer_best_height` into `PeerPool` (#392) @xdustinface
- Rename `storage::blocks` to `storage::block_headers` (#393) @xdustinface
- One storage type per file (#395) @xdustinface
- Cleanup `WalletTransactionChecker::check_core_transaction` (#402) @xdustinface
- Cleanup storage usage in `DashSpvClient` constructor (#418) @xdustinface
- Simplify DNS discovery fallback (#423) @xdustinface
- Move manager clone into `start_maintenance_loop` task (#426) @xdustinface
- Introduce `ProgressPercentage` trait (#431) @xdustinface
- Split network maintenance loop into smaller functions (#430) @xdustinface
- Fix formatting in `start_maintenance_loop` (#445) @xdustinface
- Split `FiltersProgress.current_height` into committed/stored (#446) @xdustinface
- Simplify `FiltersManager.start_download` (#450) @xdustinface
- Make `DashSpvClient` cloneable (#453) @xdustinface
- Replace FFI OS threads with tokio tasks (#456) @xdustinface
- Extract methods for fee calculation (#461) @ZocoLini
- Cleanup `DashSpvClient` to have single `run()` entry point (#457) @xdustinface
- Add `ensure_not_started()` guard (#466) @xdustinface
- Change wallet_build_and_sign_transaction signature to be used in iOS (#463) @ZocoLini
- Add `RUST_BACKTRACE=1` to CI test runs (#478) @xdustinface
- Fix ffi api docs (#479) @xdustinface
- Improve ASAN stack trace and symbolization (#475) @xdustinface
- Move manager initialization from trait method to constructors (#467) @xdustinface
- Add `clear_in_flight_state()` to `SyncManager` trait (#484) @xdustinface
- Extract shared `send_message_to_peer` helper (#488) @xdustinface
- Add codecov coverage tracking (#493) @xdustinface
- Fix codecov uploads (#494) @xdustinface
- Add `__pycache__/` to `.gitignore` (#495) @xdustinface
- Move `Network` struct into  `dashcore` crate (#497) @ZocoLini
- Make `codecov/patch` informational (#506) @xdustinface
- Use target 0% for `codecov/patch` (#510) @xdustinface
- Make `codecov/project` wait for all uploads (#508) @xdustinface
- Fix `PeerPool.get_best_height()` logs (#505) @xdustinface
- Move `fuzz` profile settings to workspace root (#501) @xdustinface
- Update docs of `Network` entries (#499) @xdustinface
- Replace `ServiceFlags::from(1)` with `NETWORK` (#507) @xdustinface
- Address CodeRabbit feedback from #493 (#516) @PastaPastaPasta
- Rename `Dash` network entries to `Mainnet` (#500) @xdustinface
- Update key-wallet documentation to match current codebase (#524) @shumkov
- Disable `carryforward` flags to flush stale data (#543) @xdustinface
- Enable CodeRabbit `request_changes_workflow` (#531) @xdustinface
- Re-enable `carryforward` flags (#543) (#544) @xdustinface
- Re-disable `carryforward` flags (#545) @xdustinface
- Consolidate fuzz CI to nightly schedule (#549) @xdustinface
- Add `ready-for-review` label automation on CodeRabbit approval (#550) @xdustinface
- Add polling wait for wallet callbacks in FFI test (#546) @xdustinface
- Move counter increments after payload writes in FFI callbacks (#547) @xdustinface
- Extract `snapshot_balances`/`emit_balance_changes` helpers (#542) @xdustinface
- Add 200 block regtest blockchain support (#537) @xdustinface
- Default to `relay=false` in P2P handshake (#536) @xdustinface
- Extract wallet setup into `TestWalletContext` (#539) @xdustinface
- Consolidate test transaction creation (#538) @xdustinface
- Extract capability lookup into `PeerPool` helpers (#509) @xdustinface
- Gate `ready-for-review` label on CodeRabbit approval + CI passing (#561) @xdustinface
- Add PR title prefix enforcement (#532) @xdustinface
- Use `runner.temp` for dashd log path instead of hardcoded `/tmp` (#563) @xdustinface
- Wrap test execution in `try`/`finally` (#564) @xdustinface
- Decouple `verify-groups` from test matrix (#562) @xdustinface
- Fix `gh api` review-state query in `ready-for-review` workflow (#566) @xdustinface
- Merge `key-wallet-manager` crate into `key-wallet` (#503) @ZocoLini
- Guard `ready-for-review` label against draft PRs and handle undraft (#570) @xdustinface
- Move event callback dispatch into `DashSpvClient` (#572) @xdustinface
- Extract `BlockInfo` from `TransactionContext` (#578) @xdustinface
- Gate manager module behind feature flag (#584) @QuantumExplorer
- Extract `key-wallet-manager` crate from `key-wallet` (#594) @xdustinface
- Move header files generation to the target directory (#579) @ZocoLini
- Extract WalletManager accessors and error types (#599) @QuantumExplorer
- Adjust `CLAUDE.md` that `dashd` integration tests should be run (#601) @xdustinface
- Add generated FFI header directories to `.gitignore` (#603) @xdustinface
- Store `TransactionContext` in `TransactionRecord` (#582) @xdustinface
- Rename FFI context structs to match `key-wallet` naming (#612) @xdustinface
- Update stale `wallet_check_transaction` docs (#613) @xdustinface
- Add FFI header validation step (#609) @ZocoLini
- Move `broadcast`/`disconnect_peer` to `NetworkManager` trait (#623) @xdustinface
- Use clap derive in CLI (#620) @xdustinface
- Use `String` for `TransactionRecord::label` (#624) @xdustinface
- Cleanup unused dependencies (#633) @xdustinface
- Unify logging on tracing (#635) @xdustinface
- Ignore `RUSTSEC-2026-0097` until `blsful` updates `rand` (#639) @xdustinface
- Inline `MempoolState` into `MempoolManager` (#628) @xdustinface
- Move spendable_utxos from wallet to account (#643) @QuantumExplorer
- Consolidate `FFINetwork` in dashcore new `ffi` feature (#642) @ZocoLini
- Make WatchOnly / ExternalSignable unit variants (#654) @QuantumExplorer
- Bump pinned Rust toolchain to `1.94.1` (#648) @xdustinface
- Bump pinned Rust toolchain to 1.95.0 (#662) @QuantumExplorer
- Loosen wallet recovery perf threshold to 70ms (#663) @QuantumExplorer
- Fix `setup-dashd.py` script env var export (#677) @ZocoLini
- Extract Network into standalone dash-network crate (#679) @QuantumExplorer
- Rename wallet heights to reflect their meaning better (#683) @xdustinface
- Replace match patterns where we can use `error.rs` macros (#691) @ZocoLini
- Track wallet heights per wallet (#689) @xdustinface
- Cleanup useless statements in `cbindgen.toml` (#629) @ZocoLini
- Rename `ManagedCoreAccount.account_type` (#704) @xdustinface
- Format wallet amounts as DASH in logs (#703) @xdustinface
- Split `ManagedCoreAccount` into funds + keys variants (#711) @QuantumExplorer
- Fix ffi docs (#737) @xdustinface
- Move core tx building and signing into the key-wallet-manager crate (#727) @ZocoLini
- Add multi-wallet integration tests (#697) @xdustinface
- Forbid `std::sync::Mutex` / `RwLock` via clippy (#739) @ZocoLini
- Wire ManagedCoreKeysAccount into the collection (#742) @QuantumExplorer
- Bump `actions/cache` to v5 and `codecov/codecov-action` to v6 (#741) @xdustinface
- Refactor TransactionBuilder to centralize as much logic as possible (#744) @ZocoLini
- Add masternode integration tests (#740) @xdustinface
- Fix `create_test_wallet` import in `tests_transaction` (#751) @xdustinface
- Make logging a built-in event handler (#745) @xdustinface
- Inline event logging into monitor tasks (#757) @xdustinface
- Change `DerivedAddress::public_key` to `PublicKey` (#765) @xdustinface
- Stop caching `~/.cargo/bin` (#767) @xdustinface
- Return chainlock height from `wait_for_wallet_tx_chainlocked` (#766) @xdustinface
- Replace `run` token and `running` flag with `watch` (#772) @xdustinface

### Fixed

- Avoid X11 hash with wrong input size in tests (#324) @xdustinface
- Single file handle in `atomic_write` (#317) @xdustinface
- Use `from_byte_array` for dummy block hash in tests (#310) @xdustinface
- Qualify `Hash` trait in macros for `--no-default-features` (#313) @xdustinface
- Add missing license fields for cargo-deny audit (#314) @xdustinface
- Add test-only `LockFile::read_pid` for cross-platform testing (#316) @xdustinface
- Prevent memory leaks in FFI tests (#323) @xdustinface
- Use RFC 5737 TEST-NET-1 IP for timeout testing (#308) @xdustinface
- Address Windows filename issues (#312) @xdustinface
- Reject empty hostname in peer address in FFI (#318) @xdustinface
- Update wallet heights when processing blocks (#309) @xdustinface
- Fail sync on timeout (#342) @xdustinface
- Correct confirmations for UTXOs in wallet FFI (#306) @xdustinface
- Store checkpoints at checkpoint height not 0 (#345) @xdustinface
- Unify immature balance tracking with remaining balances (#341) @xdustinface
- Distinguish between new and existing transactions in wallet (#378) @xdustinface
- Add missing `Devnet` and `Regtest` for `PlatformPayment` (#390) @xdustinface
- Store checkpoint filter header at the correct height (#399) @xdustinface
- Add missing transaction types in serialization (#401) @xdustinface
- Look up quorum by actual `quorum_index` not by array position (#406) @xdustinface
- Use `borrow_and_update` to avoid duplicate progress dispatches in ffi (#415) @ZocoLini
- Require chainlock signatures only after V20 activation (#405) @xdustinface
- Use `masternode_lists_around_height` for quorum lookups (#407) @PastaPastaPasta
- Store all peers in storage (#420) @xdustinface
- Make use of stored peers (#422) @xdustinface
- Clear up failed connection attempts (#425) @xdustinface
- Avoid panic for sentinel blocks in debug builds (#427) @xdustinface
- Avoid re-inserting previous filter header on sync resume (#428) @xdustinface
- Prevent invalid header response routing (#439) @xdustinface
- Maintenance loop stops connecting at 1 peer (#437) @xdustinface
- Ensure `PeerDisconnected` is emitted on write-path disconnects (#435) @xdustinface
- Handle missing fields in `ProUpServTx` v2 encode (#417) @xdustinface
- Use `Interval` for maintenance tick and delay the first dns tick (#434) @xdustinface
- Emit `FiltersSyncComplete` for incremental updates (#443) @xdustinface
- Separate filter scan height from synced height (#442) @xdustinface
- Reset `FilterManager` in flight state when all peers disconnect (#441) @xdustinface
- Correct state and `PeerDisconnected` events in removal paths (#436) @xdustinface
- Fix shutdown deadlock and ordering (#440) @lklimek
- Create filter batches at queue time to fix overlaps/gaps (#452) @xdustinface
- Correct wrong transaction data pointer creation (#462) @ZocoLini
- Correct state transitions in filter sync manager (#451) @xdustinface
- Disconnect peers after pong timeout (#424) @xdustinface
- Correct initial percentage to only average active managers (#471) @xdustinface
- Consolidate duplicate `FFISyncProgress` destroy functions (#474) @xdustinface
- Avoid extra `GetHeaders` after post-sync header processing (#486) @xdustinface
- Align bloom filter size/hash calculation with Dash Core (#529) @xdustinface
- Make `DMNState.service` and `MasternodeStatus.service` optional for Core v24 (#523) @PastaPastaPasta
- Route `getdata` requests to the peer that sent the `inv` (#527) @xdustinface
- Dashify the units (#250) @kxcd
- Cap `Vec::with_capacity` in `Headers2Message` deserialization (#63) (#581) @xdustinface
- Clean up `key-wallet` feature flags after `no-std` removal (#588) @xdustinface
- Disable key-wallet default features (#596) @shumkov
- Initialize everything correctly in `FiltersManager::new` (#598) @xdustinface
- Replace `abort()` with cooperative wait in `wait_for_run_task` (#576) @xdustinface
- Handle and propagate errors in event channel monitors (#573) @xdustinface
- Detect coinbase by input pattern in `classify_transaction` (#606) @xdustinface
- Extract asset lock builder into key-wallet (#604) @QuantumExplorer
- Register error callback in FFI CLI binary (#575) @xdustinface
- Make `broadcast` not return an error on success (#625) @xdustinface
- Gate `FilterHeadersSyncComplete` on block header sync completion (#631) @xdustinface
- Process broadcast transactions via `dispatch_local` (#626) @xdustinface
- Subscribe to SPV event monitors before startup (#636) @xdustinface
- Announce tip to new peers when synced (#490) @xdustinface
- Drop `max_retries` from `DownloadCoordinator` to prevent sync stall (#632) @xdustinface
- Index rotated quorums by `quorum_index` and rebuild per cycle (#637) @xdustinface
- Correct AssetLockTx structure per DIP-00X (#659) @QuantumExplorer
- Address<NetworkChecked> serde deserialize no longer hardcodes Mainnet (#657) @QuantumExplorer
- Remove overly-strict is_synced gate from broadcast (#656) @QuantumExplorer
- Feed `last_commitment_per_index` heights to engine (#665) @xdustinface
- Use platform LLMQ type for regtest in `platform_type()` (#667) @xdustinface
- Align `LLMQ_TEST_DIP0024` params with Dash Core (#666) @xdustinface
- Use single historical anchor for `QRInfo` base hashes (#668) @xdustinface
- Replace `hickory-resolver` with `tokio::net::lookup_host` (#690) @ZocoLini
- Gate serde-only imports in BLS derivation (#701) @QuantumExplorer
- Seed sync checkpoints from `birth_height` in `ManagedWalletInfo` ctors (#692) @xdustinface
- Track self-send change in confirmed balance (#707) @QuantumExplorer
- Ignore special transactions on block version 0 (pre DIP-0002) (#675) @owl352
- Preserve buffered block headers across disconnect (#702) @xdustinface
- Preserve raw nTxType bytes on pre-DIP-0002 (version 0) transactions (#726) @QuantumExplorer
- Classify missing infrastructure errors as `Skipped` (#721) @xdustinface
- Make SerdeHash tolerant of ContentDeserializer's HR-quirk (#729) @shumkov
- Make OutPoint serde tolerant of ContentDeserializer's HR-quirk (#708) @shumkov
- Make `feed_qr_info` resilient to missing rotation CL sigs (#736) @xdustinface
- Fire catch-up QRInfo past `Incremental` mining window (#743) @xdustinface
- Let `CoinSelector` spend mempool UTXOs (#748) @ZocoLini
- Preserve in-progress sync state on peer disconnect (#746) @xdustinface
- Prevent filter sync stalls from stale progress guards (#754) @xdustinface

### Removed

- Drop unused `utxo.rs` in `key-wallet` crate (#304) @xdustinface
- Remove `headers` from `ChainState` (#292) @ZocoLini
- Drop pointless `utxo_tests.rs` (#333) @xdustinface
- Remove more unused `ClientConfig` fields (#348) @ZocoLini
- Remove an empty file (#354) @ZocoLini
- Drop redundant block processing (#349) @xdustinface
- Remove pointless `skip_mock_implementation_incomplete` feature (#340) @ZocoLini
- Remove unused `bloom` module (#280) @ZocoLini
- Drop unused integration tests (#362) @xdustinface
- Drop headers2 stats (#367) @xdustinface
- Drop useless `DashSpvClient.sync_to_tip` (#363) @xdustinface
- Remove mempool tracking config mutation method (#373) @ZocoLini
- Drop redundant network message logs (#380) @xdustinface
- Drop incomplete dsq preference updates (#382) @xdustinface
- Remove not needed `PeerInfo` struct (#386) @ZocoLini
- Drop unused "peer sent headers2" tracking (#387) @xdustinface
- Drop `SpvStats` statistics (#394) @xdustinface
- Unused ffi functions removed from dash-spv-ffi crate (#377) @ZocoLini
- Remove legacy sync code (#414) @xdustinface
- Drop unused ffi functions (#449) @ZocoLini
- Remove duplicate `get_peer_count` method (#455) @xdustinface
- Drop unused transaction ffi functions (#460) @ZocoLini
- Remove broken ffi integration tests (#468) @ZocoLini
- Remove `SyncState::Initializing` variant (#465) @xdustinface
- Remove unified sdk references (#302) @xdustinface
- Drop unused `completed_count` in `BlocksPipeline` (#477) @xdustinface
- Drop unused `_TestCallbackData` (#472) @xdustinface
- Drop `FeeEstimator` (#480) @ZocoLini
- Remove some unused files (#296) @xdustinface
- Drop `FeeLevel` (#481) @ZocoLini
- Drop unsigned transactions creation in `WalletManager` and in `ManagedWalletInfo` (#483) @ZocoLini
- Drop `dashcore::FeeRate` (#482) @ZocoLini
- Drop unused `UtxoSet` struct (#491) @ZocoLini
- Drop unused `NetworkManager` functions (#504) @xdustinface
- Removed `hkdf` dependency (#512) @ZocoLini
- Remove unnecessary code in `internals::macros` (#513) @ZocoLini
- Drop `no-std` CI jobs (#522) @ZocoLini
- Drop unused modules in `dashcore` crate (#534) @ZocoLini
- Drop out-of-scope crates inside `hashes` crate (#535) @ZocoLini
- Drop `tools` CI test group (#548) @xdustinface
- Remove `current_sync_peer` from network manager (#511) @xdustinface
- Drop unused `update_wallet_balance` from `WalletManager` (#560) @xdustinface
- Drop `no-std` support in internals (#519) @ZocoLini
- Drop `no-std` support for `hashes` (#520) @ZocoLini
- Drop `no-std` support in `dashcore` (#521) @ZocoLini
- Remove orphaned `key-wallet-manager` directory (#568) @xdustinface
- Remove FFI header generation from `pre-commit` FFI step (#565) @xdustinface
- Remove `ready-for-review` label when `merge-conflict` is added (#571) @xdustinface
- Remove flaky `handshake_test.rs` integration tests (#574) @xdustinface
- Drop out of date c tests (#583) @ZocoLini
- Revert "fix(rpc-json): make `DMNState.service` and `MasternodeStatus.service`…" (#586) @QuantumExplorer
- Drop incomplete `no-std` support for `key-wallet` (#518) @ZocoLini
- Remove `default_peers_for_network` from `ClientConfig` (#592) @xdustinface
- Remove dead `transaction_effect` from `WalletInterface` (#621) @xdustinface
- Remove legacy mempool leftovers (#619) @xdustinface
- Remove and replaced FFIExtendedPrivateKey with FFIExtendedPrivKey (#645) @ZocoLini
- Remove and replace `FFIExtendedPublicKey` with `FFIExtendedPubKey` (#646) @ZocoLini
- Drop random tests (#653) @ZocoLini
- Remove unused dev-dependencies (#652) @ZocoLini
- Remove redundant `HDWallet` + `AccountDerivation` struct (#674) @QuantumExplorer
- Drop unused `Option<FH>` callback from `feed_qr_info` (#669) @xdustinface
- Remove unused `consecutive_resyncs` counter on `Peer` (#705) @xdustinface
- Drop unused `AccountMetadata` struct (#717) @QuantumExplorer
- Drop unused `first_loaded_at` and `total_transactions` from `WalletMetadata` (#719) @QuantumExplorer
- Remove `wallet_create_managed_wallet` (#710) @xdustinface
- Drop unused `is_watch_only` from `ManagedCoreAccount` (#718) @QuantumExplorer
- Remove unused error variants (#364) @ZocoLini
- Revert "feat(ffi): add dash_spv_ffi_config_clear_peers (#591)" (#593) @xdustinface
- Remove `MnemonicWithPassphrase` wallet type (#747) @QuantumExplorer
- Drop `description()`, use `Display` for events (#758) @xdustinface
- Drop unreachable `WouldBlock`/`TimedOut` (#753) @xdustinface
- Remove dead `dash/embedded` crate and unused `fuzz/Cargo.lock` (#773) @xdustinface

## 0.41.1 - 2026-01-23

### Changed

- Bump `bincode` to `2.0.1` (#356) @lklimek

## 0.41.0 - 2025-12-30

### Added

- Use feature for console UI (#158) @QuantumExplorer
- Code analysis documentation (#159) @QuantumExplorer
- InstantLock BLS signature verification and peer reputation (#163) @PastaPastaPasta
- Buffered stateful framing for TCP connections (#167) @PastaPastaPasta
- Enhanced storage clear and balance display (#174) @PastaPastaPasta
- Comprehensive wallet FFI transaction builder (#175) @PastaPastaPasta
- DashPay support (#177) @QuantumExplorer
- Async check transaction (#178) @QuantumExplorer
- Broadcast transaction support (#180) @pauldelucia
- Update FFI headers (#183) @xdustinface
- Flush header index on shutdown and after header sync (#197) @pauldelucia
- Add `pre-commit` infrastructure (#201) @xdustinface
- Introduce `DashSpvClientInterface` (#214) @xdustinface
- DIP-17 Platform Payment account support in key-wallet (#229) @pauldelucia
- Add data directory lockfile protection (#241) @xdustinface
- Validate headers during sync (#242) @xdustinface
- Parallelize header validation with `rayon` (#243) @xdustinface
- Add `atomic_write` for atomic file writing (#245) @xdustinface
- Add logging module with file rotation support (#252) @xdustinface
- Add workflow to label PRs with merge conflicts (#265) @xdustinface
- Filter storage using segmentscache (#267) @ZocoLini
- Height based storage (#272) @ZocoLini
- Add benchmarks with criterion (#277) @ZocoLini
- Add `--mnemonic-file` CLI argument (#285) @xdustinface
- Add `network` to `FFIWalletManager` struct (#325) @xdustinface

### Changed

- Split big files in dash-spv (#160) @QuantumExplorer
- Update GitHub Actions to use ubuntu-22.04-arm (#169) @PastaPastaPasta
- Drop unused code in `dash-spv::network` (#179) @xdustinface
- Rename `MultiPeerNetworkManager` to `PeerNetworkManager` (#184) @xdustinface
- Improve SPV shutdown handling with `CancellationToken` (#187) @xdustinface
- Rename `TcpConnection` to `Peer` and `ConnectionPool` to `PeerPool` (#190) @xdustinface
- Drop unused code in `dash-spv::network` (#192) @xdustinface
- Clippy auto fixes (#198) @pauldelucia
- Make flow control syncing default (#211) @xdustinface
- Rename `HeaderSyncManagerWithReorg` to `HeaderSyncManager` (#221) @xdustinface
- Don't add a dummy in `mark_filter_received` (#222) @xdustinface
- Cleanup and simplify `MemoryStorageManager` (#224) @xdustinface
- Make `synced_from_checkpoint` based on `sync_base_height` (#226) @xdustinface
- More address matching in typo checker (#230) @xdustinface
- Use `genesis_block` for all nets in `initialize_genesis_block` (#231) @xdustinface
- Rename `SequentialSyncManager` to `SyncManager` (#235) @xdustinface 
- Some restructuring in `dash-spv::sync` (#236) @xdustinface
- Cleanup SPV validation (#237) @xdustinface
- Move header validation into `sync::headers::validation` (#238) @xdustinface
- Replace SyncPhase matches wildcard usage with exhaustive match (#239) @ZocoLini
- Storage segments cleanup (#244) @ZocoLini
- Pin rust version in `rust-toolchain.toml` (#266) @xdustinface
- Less cloning in SPV message handling (#268) @xdustinface
- Make filter loading range based (#269) @xdustinface
- Single network `Wallet` and `ManagedWalletInfo` (#271) @xdustinface
- Remove all use of `dyn` (#274) @ZocoLini
- Some `ChainState` cleanups (#289) @ZocoLini
- Drop `FFINetworks` and use `FFINetwork` only (#294) @xdustinface
- Single network `WalletManager` (#299) @xdustinface
- Make wallet birth height non-optional (#300) @xdustinface

### Removed

- Drop unused sync code (#208) @xdustinface
- Drop `ChainHash` and related tests from `dash` (#228) @xdustinface
- Drop unused code in `dash-spv::sync` (#232) @xdustinface
- Drop unused code in `dash-spv::checkpoint` (#233) @xdustinface
- Remove unused struct `StorageConfig` (#273) @ZocoLini
- Remove `MemoryStorageManager` (#275) @ZocoLini
- Drop persistent sync state (#279) @ZocoLini
- Remove unused `ChainLockStats` (#281) @ZocoLini
- Remove unused orphan pool module (#282) @ZocoLini
- Remove `StorageStats` (#283) @ZocoLini
- Remove duplicate quorum validation logic (#284) @ZocoLini
- Drop unused `lookahead` (#288) @xdustinface
- Remove unused filters field from `ChainState` (#293) @xdustinface
- Move logo and protx test data files to contrib (#295) @xdustinface
- Remove unused `swift-dash-core-sdk` (#301) @xdustinface

### Fixed

- CFHeaders overlap verification and underflow prevention (#163) @PastaPastaPasta
- FFI event flooding and memory leak in progress callbacks (#173) @PastaPastaPasta
- `PeerNetworkManager` cast in `broadcast_transaction` (#185) @xdustinface
- Use non-blocking `TcpStream` in TCP connection (#188) @xdustinface
- Locking issue after #190 (#191) @xdustinface
- Follow-up fixes to #190 (#193) @xdustinface
- Let the examples start the network monitoring (#194) @xdustinface
- Wait for MnListDiff responses before transitioning to next phase (#199) @pauldelucia
- SPV Regtest/Devnet support (#227) @xdustinface
- Drop duplicated received filter update (#248) @xdustinface
- Compressed headers protocol compatibility with Dash Core (#256) @PastaPastaPasta
- Stop loading headers twice into `ChainState::headers` (#258) @xdustinface
- FILTER_REQUEST_BATCH_SIZE should be 1000, not 100 (#260) @PastaPastaPasta
- Return the correct block hash in `prepare_sync` (#262) @xdustinface
- FFI CLI percentage display (#263) @ZocoLini
- `maintain_gap_limit` target calculation off by one (#286) @xdustinface
- Docs build issues (#297) @xdustinface

# 0.28 - 2022-04-20 "The Taproot Release"

At nearly nine months, this is our longest release cycle ever, and thanks
to a huge increase in the number of active contributors this year and last,
it is also **by far** our largest release ever, at 148 PRs merged from 23
different contributors. Our primary goal in this release was to introduce
support for Taproot and its associated data structures: addresses, taptrees,
sighashes, PSBT fields, and more. As it turned out, these changes required
(or at least, incentivized) changing a lot of our APIs, causing a significant
increase in scope.

We have more big changes coming down the pike. 2022 is going to be a big
year for `rust-bitcoin`, which we know is exciting for us but disruptive to
downstream users who ultimately want the library to just work. Our hope is
that by 2023 we will have eliminated large amounts of technical debt,
modernized our APIs to meet current Rust conventions, and clarified the scope
of the individual crates in this ecosystem while still providing the essential
functionality needed by our downstream users, especially wallet projects.

We will also develop a plan to make our releases more predictable and manageable,
likely by having scheduled releases with limited scope. We would like to reach
a point where we no longer have frequent breaking releases, but right now we
are nowhere close.

Upcoming changes will include
- A quick new release which updates our MRSV from 1.29 to 1.41 and does little else
- Updating our codebase to take advantage of the new MSRV, especially regarding
nostd and wasm support
- A comprehensive rethinking and flattening of our public-facing APIs
- Richer support for PSBT, Script, and BIP-0340/Schnorr signatures

With so many changes since 0.27, we cannot list every PR. Here are the highlights:

- Remove dangerous `fuzztarget` cargo feature [#634](https://github.com/rust-bitcoin/rust-bitcoin/pull/634)
- Improve serde serialization for `Script` [#596](https://github.com/rust-bitcoin/rust-bitcoin/pull/596)
- Documentation improvements [#623](https://github.com/rust-bitcoin/rust-bitcoin/pull/623) [#633](https://github.com/rust-bitcoin/rust-bitcoin/pull/633) [#663](https://github.com/rust-bitcoin/rust-bitcoin/pull/663) [#689](https://github.com/rust-bitcoin/rust-bitcoin/pull/689) [#704](https://github.com/rust-bitcoin/rust-bitcoin/pull/704) [#744](https://github.com/rust-bitcoin/rust-bitcoin/pull/744) [#852](https://github.com/rust-bitcoin/rust-bitcoin/pull/852) [#869](https://github.com/rust-bitcoin/rust-bitcoin/pull/869) [#865](https://github.com/rust-bitcoin/rust-bitcoin/pull/865) [#864](https://github.com/rust-bitcoin/rust-bitcoin/pull/864) [#858](https://github.com/rust-bitcoin/rust-bitcoin/pull/858) [#806](https://github.com/rust-bitcoin/rust-bitcoin/pull/806) [#877](https://github.com/rust-bitcoin/rust-bitcoin/pull/877) [#912](https://github.com/rust-bitcoin/rust-bitcoin/pull/912) [#923](https://github.com/rust-bitcoin/rust-bitcoin/pull/923)
- Introduce `WitnessVersion` type [#617](https://github.com/rust-bitcoin/rust-bitcoin/pull/617)
- Improve error types and API [#625](https://github.com/rust-bitcoin/rust-bitcoin/pull/625)
- Implement `Block.get_strippedsize()` and `Transaction.get_vsize()` [#626](https://github.com/rust-bitcoin/rust-bitcoin/pull/626)
- Add Bloom filter network messages [#580](https://github.com/rust-bitcoin/rust-bitcoin/pull/580)
- **Taproot:** add signature hash support [#628](https://github.com/rust-bitcoin/rust-bitcoin/pull/628) [#702](https://github.com/rust-bitcoin/rust-bitcoin/pull/702) [#722](https://github.com/rust-bitcoin/rust-bitcoin/pull/722) [#835](https://github.com/rust-bitcoin/rust-bitcoin/pull/835) [#903](https://github.com/rust-bitcoin/rust-bitcoin/pull/903) [#796](https://github.com/rust-bitcoin/rust-bitcoin/pull/796)
- **Taproot:** add new Script opcodes [#644](https://github.com/rust-bitcoin/rust-bitcoin/pull/644) [#721](https://github.com/rust-bitcoin/rust-bitcoin/pull/721) [#868](https://github.com/rust-bitcoin/rust-bitcoin/pull/868) [#920](https://github.com/rust-bitcoin/rust-bitcoin/pull/920)
- **Taproot:** add bech32m support, addresses and new key types [#563](https://github.com/rust-bitcoin/rust-bitcoin/pull/563) [#691](https://github.com/rust-bitcoin/rust-bitcoin/pull/691) [#697](https://github.com/rust-bitcoin/rust-bitcoin/pull/697) [#728](https://github.com/rust-bitcoin/rust-bitcoin/pull/728) [#696](https://github.com/rust-bitcoin/rust-bitcoin/pull/696) [#757](https://github.com/rust-bitcoin/rust-bitcoin/pull/757)
- **Taproot:** add taptree data structures [#677](https://github.com/rust-bitcoin/rust-bitcoin/pull/677) [#703](https://github.com/rust-bitcoin/rust-bitcoin/pull/703) [#701](https://github.com/rust-bitcoin/rust-bitcoin/pull/701) [#718](https://github.com/rust-bitcoin/rust-bitcoin/pull/718) [#845](https://github.com/rust-bitcoin/rust-bitcoin/pull/845) [#901](https://github.com/rust-bitcoin/rust-bitcoin/pull/901) [#910](https://github.com/rust-bitcoin/rust-bitcoin/pull/910) [#909](https://github.com/rust-bitcoin/rust-bitcoin/pull/909) [#914](https://github.com/rust-bitcoin/rust-bitcoin/pull/914)
- no-std improvements [#637](https://github.com/rust-bitcoin/rust-bitcoin/pull/637)
- PSBT improvements, including Taproot [#654](https://github.com/rust-bitcoin/rust-bitcoin/pull/654) [#681](https://github.com/rust-bitcoin/rust-bitcoin/pull/681) [#669](https://github.com/rust-bitcoin/rust-bitcoin/pull/669) [#774](https://github.com/rust-bitcoin/rust-bitcoin/pull/774) [#779](https://github.com/rust-bitcoin/rust-bitcoin/pull/779) [#752](https://github.com/rust-bitcoin/rust-bitcoin/pull/752) [#776](https://github.com/rust-bitcoin/rust-bitcoin/pull/776) [#790](https://github.com/rust-bitcoin/rust-bitcoin/pull/790) [#836](https://github.com/rust-bitcoin/rust-bitcoin/pull/836) [#847](https://github.com/rust-bitcoin/rust-bitcoin/pull/847) [#842](https://github.com/rust-bitcoin/rust-bitcoin/pull/842)
- serde improvements [#672](https://github.com/rust-bitcoin/rust-bitcoin/pull/672)
- Update rust-secp256k1 dependency [#694](https://github.com/rust-bitcoin/rust-bitcoin/pull/694) [#755](https://github.com/rust-bitcoin/rust-bitcoin/pull/755) [#875](https://github.com/rust-bitcoin/rust-bitcoin/pull/875)
- Change BIP32 to use rust-secp256k1 keys rather than rust-bitcoin ones (no compressedness flag) [#590](https://github.com/rust-bitcoin/rust-bitcoin/pull/590) [#591](https://github.com/rust-bitcoin/rust-bitcoin/pull/591)
- Rename inner key field in `PrivateKey` and `PublicKey` [#762](https://github.com/rust-bitcoin/rust-bitcoin/pull/762)
- Address and denomination related changes [#768](https://github.com/rust-bitcoin/rust-bitcoin/pull/768) [#784](https://github.com/rust-bitcoin/rust-bitcoin/pull/784)
- Don't allow hybrid EC keys [#829](https://github.com/rust-bitcoin/rust-bitcoin/pull/829)
- Change erroneous behavior for `SIGHASH_SINGLE` bug [#860](https://github.com/rust-bitcoin/rust-bitcoin/pull/860) [#897](https://github.com/rust-bitcoin/rust-bitcoin/pull/897)
- Delete the deprecated `contracthash` module [#871](https://github.com/rust-bitcoin/rust-bitcoin/pull/871); this functionality will migrate to ElementsProject/rust-elements
- Remove compilation-breaking feature-gating of enum variants" [#881](https://github.com/rust-bitcoin/rust-bitcoin/pull/881)

Additionally we made several minor API changes (renaming methods, etc.) to improve
compliance with modern Rust conventions. Where possible we left the existing methods
in place, marked as deprecated.

# 0.27 - 2021-07-21

- [Bigendian fixes and CI test](https://github.com/rust-bitcoin/rust-bitcoin/pull/627)
- [no_std support, keeping MSRV](https://github.com/rust-bitcoin/rust-bitcoin/pull/603)
- [Bech32m adoption](https://github.com/rust-bitcoin/rust-bitcoin/pull/601)
- [Use Amount type for dust value calculation](https://github.com/rust-bitcoin/rust-bitcoin/pull/616)
- [Errors enum improvements](https://github.com/rust-bitcoin/rust-bitcoin/pull/521)
- [std -> core](https://github.com/rust-bitcoin/rust-bitcoin/pull/614)

# 0.26.2 - 2021-06-08

- [Fix `Display` impl of `ChildNumber`](https://github.com/rust-bitcoin/rust-bitcoin/pull/611)

The previous release changed the behavior of `Display` for `ChildNumber`, assuming that any correct usage would not be
affected. [Issue 608](https://github.com/rust-bitcoin/rust-bitcoin/issues/608) goes into the details of why this isn't
the case and how we broke both `rust-miniscript` and BDK.

# 0.26.1 - 2021-06-06 (yanked, see explanation above)

- [Change Amount Debug impl to BTC with 8 decimals](https://github.com/rust-bitcoin/rust-bitcoin/pull/414)
- [Make uint types (un)serializable](https://github.com/rust-bitcoin/rust-bitcoin/pull/511)
- Add [more derives for key::Error](https://github.com/rust-bitcoin/rust-bitcoin/pull/551)
- [Fix optional amount serialization](https://github.com/rust-bitcoin/rust-bitcoin/pull/552)
- Add [PSBT base64 (de)serialization with Display & FromStr](https://github.com/rust-bitcoin/rust-bitcoin/pull/557)
- Add [non-API breaking derives for error & transaction types](https://github.com/rust-bitcoin/rust-bitcoin/pull/558)
- [Fix error derives](https://github.com/rust-bitcoin/rust-bitcoin/pull/559)
- [Add function to check RBF-ness of transactions](https://github.com/rust-bitcoin/rust-bitcoin/pull/565)
- [Add Script:dust_value() to get minimum output value for a spk](https://github.com/rust-bitcoin/rust-bitcoin/pull/566)
- [Improving bip32 ChildNumber display implementation](https://github.com/rust-bitcoin/rust-bitcoin/pull/567)
- [Make Script::fmt_asm a static method and add Script::str_asm ](https://github.com/rust-bitcoin/rust-bitcoin/pull/569)
- [Return BlockHash from BlockHeader::validate_pow](https://github.com/rust-bitcoin/rust-bitcoin/pull/572)
- [Add a method to error on non-standard hashtypes](https://github.com/rust-bitcoin/rust-bitcoin/pull/573)
- [Include proprietary key in deserialized PSBT](https://github.com/rust-bitcoin/rust-bitcoin/pull/577)
- [Fix Script::dust_value()'s calculation for non-P2*PKH script_pubkeys](https://github.com/rust-bitcoin/rust-bitcoin/pull/579)
- Add [Address to optimized QR string](https://github.com/rust-bitcoin/rust-bitcoin/pull/581) conversion
- [Correct Transaction struct encode_signing_data_to doc comment](https://github.com/rust-bitcoin/rust-bitcoin/pull/582)
- Fixing [CI if base image's apt db is outdated](https://github.com/rust-bitcoin/rust-bitcoin/pull/583)
- [Introduce some policy constants from Bitcoin Core](https://github.com/rust-bitcoin/rust-bitcoin/pull/584)
- [Fix warnings for sighashtype](https://github.com/rust-bitcoin/rust-bitcoin/pull/586)
- [Introduction of Schnorr keys](https://github.com/rust-bitcoin/rust-bitcoin/pull/589)
- Adding [constructors for compressed and uncompressed ECDSA keys](https://github.com/rust-bitcoin/rust-bitcoin/pull/592)
- [Count bytes read in encoding](https://github.com/rust-bitcoin/rust-bitcoin/pull/594)
- [Add verify_with_flags to Script and Transaction](https://github.com/rust-bitcoin/rust-bitcoin/pull/598)
- [Fixes documentation intra-links and enforce it](https://github.com/rust-bitcoin/rust-bitcoin/pull/600)
- [Fixing hashes core dependency and fuzz feature](https://github.com/rust-bitcoin/rust-bitcoin/pull/602)

# 0.26.0 - 2020-12-21

- Add [signet support](https://github.com/rust-bitcoin/rust-bitcoin/pull/291)
- Add [wtxidrelay message and `WTx` inv type](https://github.com/rust-bitcoin/rust-bitcoin/pull/446) for BIP 339
- Add [addrv2 support](https://github.com/rust-bitcoin/rust-bitcoin/pull/449)
- Distinguish [`FilterHeader` and `FilterHash`](https://github.com/rust-bitcoin/rust-bitcoin/pull/454)
- Add [hash preimage fields](https://github.com/rust-bitcoin/rust-bitcoin/pull/478) to PSBT
- Detect [write errors for `PublicKey::write_into`](https://github.com/rust-bitcoin/rust-bitcoin/pull/507)
- impl `Ord` and `PartialOrd` [for `Inventory`](https://github.com/rust-bitcoin/rust-bitcoin/pull/517)
- Add [binary encoding for BIP32 xkeys](https://github.com/rust-bitcoin/rust-bitcoin/pull/470)
- Add [Taproot Tagged Hashes](https://github.com/rust-bitcoin/rust-bitcoin/pull/259)
- Add [`message::MAX_INV_SIZE` constant](https://github.com/rust-bitcoin/rust-bitcoin/pull/516)
- impl [`ToSocketAddrs` for network addresses](https://github.com/rust-bitcoin/rust-bitcoin/pull/514)
- Add [new global fields to PSBT](https://github.com/rust-bitcoin/rust-bitcoin/pull/499)
- [Serde serialization of PSBT data](https://github.com/rust-bitcoin/rust-bitcoin/pull/497)
- [Make `Inventory` and `NetworkMessage` enums exhaustive](https://github.com/rust-bitcoin/rust-bitcoin/pull/496)
- [Add PSBT proprietary keys](https://github.com/rust-bitcoin/rust-bitcoin/pull/471)
- [Add `PublicKey::read_from` method symmetric with `write_to`](https://github.com/rust-bitcoin/rust-bitcoin/pull/542)
- [Bump rust-secp to 0.20, turn off `recovery` feature by default](https://github.com/rust-bitcoin/rust-bitcoin/pull/545)
- [Change return value of `consensus_encode` to `io::Error`](https://github.com/rust-bitcoin/rust-bitcoin/pull/494)

# 0.25.1 - 2020-10-26

- Remove an incorrect `debug_assert` that can cause a panic when running using
  the dev profile.

# 0.25.1 - 2020-10-07

- [Expose methods on `Script`](https://github.com/rust-bitcoin/rust-bitcoin/pull/387) to generate various scriptpubkeys
- [Expose all cargo features of secp256k1](https://github.com/rust-bitcoin/rust-bitcoin/pull/486)
- Allow directly creating [various hash newtypes](https://github.com/rust-bitcoin/rust-bitcoin/pull/388)
- Add methods to `Block` [to get the coinbase tx and BIP34 height commitment](https://github.com/rust-bitcoin/rust-bitcoin/pull/444)
- [Add `extend` method](https://github.com/rust-bitcoin/rust-bitcoin/pull/459) to bip32::DerivationPath
- [Alias `(Fingerprint, DerivationPath)` as `KeySource`](https://github.com/rust-bitcoin/rust-bitcoin/pull/480)
- [Add serde implementation for PSBT data structs](https://github.com/rust-bitcoin/rust-bitcoin/pull/497)
- [Add FromStr/Display implementation for SigHashType](https://github.com/rust-bitcoin/rust-bitcoin/pull/497/commits/a4a7035a947998c8d0d69dab206e97253fd8e048)
- Expose [the raw sighash message](https://github.com/rust-bitcoin/rust-bitcoin/pull/485) from sighash computations
- Add [support for signmessage/verifymessage style message signatures](https://github.com/rust-bitcoin/rust-bitcoin/pull/413)

# 0.25.0 - 2020-09-10

- **Bump MSRV to 1.29.0**

# 0.24.0 - 2020-09-10

- [Remove](https://github.com/rust-bitcoin/rust-bitcoin/pull/385) the `BitcoinHash` trait
- [Introduce `SigHashCache` structure](https://github.com/rust-bitcoin/rust-bitcoin/pull/390) to replace `SighashComponents` and support all sighash modes
- [Add](https://github.com/rust-bitcoin/rust-bitcoin/pull/416) `Transaction::get_size` method
- [Export](https://github.com/rust-bitcoin/rust-bitcoin/pull/412) `amount::Denomination`
- [Add](https://github.com/rust-bitcoin/rust-bitcoin/pull/417) `Block::get_size` and `Block::get_weight` methods
- [Add](https://github.com/rust-bitcoin/rust-bitcoin/pull/415) `MerkleBlock::from_header_txids`
- [Add](https://github.com/rust-bitcoin/rust-bitcoin/pull/429) `BlockHeader::u256_from_compact_target`
- [Add](https://github.com/rust-bitcoin/rust-bitcoin/pull/448) `feefilter` network message
- [Cleanup/replace](https://github.com/rust-bitcoin/rust-bitcoin/pull/397) `Script::Instructions` iterator API
- [Disallow uncompressed pubkeys in witness address generation](https://github.com/rust-bitcoin/rust-bitcoin/pull/428)
- [Deprecate](https://github.com/rust-bitcoin/rust-bitcoin/pull/451) `contracthash` module
- [Add](https://github.com/rust-bitcoin/rust-bitcoin/pull/435) modulo division operation for `Uint128` and `Uint256`
- [Add](https://github.com/rust-bitcoin/rust-bitcoin/pull/436) `slice_to_u64_be` endian conversion method

# 0.23.0 - 2020-01-07

- Update `secp256k1` dependency to `0.17.1`.
- Update `bitcoinconsensus` dependency to `0.19.0-1`.
- Update `bech32` dependency to `0.7.2`.

# 0.22.0 - 2020-01-07

- Add `ServiceFlags` type.
- Add `NetworkMessage::command`.
- Add `key::Error`.
- Add newtypes for specific hashes:
    - `Txid`
    - `Wtxid`
    - `BlockHash`
    - `SigHash`
    - `PubkeyHash`
    - `ScriptHash`
    - `WPubkeyHash`
    - `WScriptHash`
    - `TxMerkleNode`
    - `WitnessMerkleNode`
    - `WitnessCommitment`
    - `XpubIdentifier`
    - `FilterHash`
- Refactor `CommandString`.
- Refactor `Reject` message.
- Rename `RejectReason` enum variants.
- Refactor `encode::Error`.
- Implement `Default` for `TxIn`.
- Implement `std::hash::Hash` for `Inventory`.
- Implement `Copy` for `InvType` enum.
- Use `psbt::Error` in `PartiallySignedTransaction::from_unsigned_tx`.
- Drop message decode max length to 4_000_000.
- Drop `hex` and `byteorder` dependencies.

# 0.21.0 - 2019-10-02

* Add [serde to `BlockHeader` and `Block`](https://github.com/rust-bitcoin/rust-bitcoin/pull/321)
* [Clean up `StreamReader` API](https://github.com/rust-bitcoin/rust-bitcoin/pull/318) (breaking change)
* Add [reject message](https://github.com/rust-bitcoin/rust-bitcoin/pull/323) to p2p messages

# 0.20.0 - 2019-08-23

* Update `secp256k1` 0.15 and `bitcoinconsensus` 0.17

# 0.19.0 - 2019-08-16

* Add `Amount` and `SignedAmount` types.
* Add BIP-158 support with `BlockFilter` and related types.
* Add `misc::signed_msg_hash()` for signing messages.
* Add `MerkleBlock` and `PartialMerkleTree` types.
* bip32: Support serde serializaton for types and add some utility methods:
    * `ChildNumber::increment`
    * `DerivationPath::children_from`
    * `DerivationPath::normal_children`
    * `DerivationPath::hardened_children`
* Add `blockdata::script::Builder::push_verify` to verify-ify an opcode.
* Add `sendheaders` network message.
* Add `OutPoint::new()` method and JSON-serialize as `<txid>:<vout>`.
* Refactor `Address` type:
    * Now supports segwit addresses with version >0.
    * Add `Address::from_script` constructor.
    * Add `Address::address_type` inspector.
    * Parsing now returns an `address::Error` instead of `encode::Error`.
    * Removed `bitcoin_bech32` dependency for bech32 payloads.
* bip143: Rename `witness_script` to `script_code`
* Rename `BlockHeader::spv_validate` to `validate_pow`
* Rename `OP_NOP2` and `OP_NOP3` to `OP_CLTV` and `OP_CSV`
* psbt: Use `BTreeMap` instead of `HashMap` to ensure serialization roundtrips.
* Drop `Decimal` type.
* Drop `LoneHeaders` type.
* Replace `strason` dependency with (optional) `serde_json`.
* Export the `dashcore_hashes` and `secp256k1` dependent crates.
* Updated `dashcore_hashes` dependency to v0.7.
* Removed `rand` and `serde_test` dependencies.
* Internal improvements to consensus encoding logic.

# 0.18.0 - 2019-03-21

* Update `bitcoin-bech32` version to 0.9
* add `to_bytes` method for `key` types
* add serde impls for `key` types
* contracthash: minor cleanups, use `key` types instead of `secp256k1` types

# 0.17.1 - 2019-03-04

* Add some trait impls to `PublicKey` for miniscript interoperability

# 0.17.0 - 2019-02-28 - ``The PSBT Release''

* **Update minimum rustc version to 1.22**.
* [Replace `rust-crypto` with `dashcore_hashes`; refactor hash types](https://github.com/rust-bitcoin/rust-bitcoin/pull/215)
* [Remove `Address::p2pk`](https://github.com/rust-bitcoin/rust-bitcoin/pull/222/)
* Remove misleading blanket `MerkleRoot` implementation; [it is now only defined for `Block`](https://github.com/rust-bitcoin/rust-bitcoin/pull/218)
* [Add BIP157](https://github.com/rust-bitcoin/rust-bitcoin/pull/215) (client-side block filtering messages)
* Allow network messages [to be deserialized even across multiple packets](https://github.com/rust-bitcoin/rust-bitcoin/pull/231)
* [Replace all key types](https://github.com/rust-bitcoin/rust-bitcoin/pull/183) to better match abstractions needed for PSBT
* [Clean up BIP32](https://github.com/rust-bitcoin/rust-bitcoin/pull/233) in preparation for PSBT; [use new native key types rather than `secp256k1` ones](https://github.com/rust-bitcoin/rust-bitcoin/pull/238/)
* Remove [apparently-used `Option` serialization](https://github.com/rust-bitcoin/rust-bitcoin/pull/236#event-2158116421) code
* Finally merge [PSBT](https://github.com/rust-bitcoin/rust-bitcoin/pull/103) after nearly nine months

# 0.16.0 - 2019-01-15

* Reorganize opcode types to eliminate unsafe code
* Un-expose some macros that were unintentionally exported
* Update rust-secp256k1 dependency to 0.12
* Remove `iter::Pair` type which does not belong in this library
* Minor bugfixes and optimizations

# 0.15.1 - 2018-11-08

* [Detect p2pk addresses with compressed keys](https://github.com/rust-bitcoin/rust-bitcoin/pull/189)

# 0.15.0 - 2018-11-03

* [Significant API overhaul](https://github.com/rust-bitcoin/rust-bitcoin/pull/156):
    * Remove `nu_select` macro and low-level networking support
    * Move `network::consensus_params` to `consensus::params`
    * Move many other things into `consensus::params`
    * Move `BitcoinHash` from `network::serialize` to `hash`; remove impl for `Vec<u8>`
    * Rename/restructure error types
    * Rename `Consensus{De,En}coder` to `consensus::{De,En}coder`
    * Replace `Raw{De,En}coder` with blanket impls of `consensus::{De,En}coder` on `io::Read` and `io::Write`
    * make `serialize` and `serialize_hex` infallible
* Make 0-input transaction de/serialization [always use segwit](https://github.com/rust-bitcoin/rust-bitcoin/pull/153)
* Implement `FromStr` and `Display` for many more types

# 0.14.2 - 2018-09-11

* Add serde support for `Address`

# 0.14.1 - 2018-08-28

* Reject non-compact `VarInt`s on various types
* Expose many types at the top level of the crate
* Add `Ord`, `PartialOrd` impls for `Script`

# 0.14.0 - 2018-08-22

* Add [regtest network](https://github.com/rust-bitcoin/rust-bitcoin/pull/84) to `Network` enum
* Add [`Script::is_op_return()`](https://github.com/rust-bitcoin/rust-bitcoin/pull/101/) which is more specific than
  `Script::is_provably_unspendable()`
* Update to bech32 0.8.0; [add Regtest bech32 address support](https://github.com/rust-bitcoin/rust-bitcoin/pull/110)
* [Replace rustc-serialize dependency with hex](https://github.com/rust-bitcoin/rust-bitcoin/pull/107) as a stopgap
  toward eliminating any extra dependencies for this; clean up the many independent hex encoders and decoders
  throughout the codebase.
* [Add conversions between `ChildNumber` and `u32`](https://github.com/rust-bitcoin/rust-bitcoin/pull/126); make
  representation non-public; fix documentation
* [Add several derivation convenience](https://github.com/rust-bitcoin/rust-bitcoin/pull/129) to `bip32` extended keys
* Make `deserialize::deserialize()` [enforce no trailing bytes](https://github.com/rust-bitcoin/rust-bitcoin/pull/129)
* Replace `TxOutRef` with `OutPoint`; use it in `TxIn` struct.
* Use modern `as_` `to_` `into_` conventions for array-wrapping types; impl `Display` rather than `ToString` for most types
* Change `script::Instructions` iterator [to allow rejecting non-minimal pushes](https://github.com/rust-bitcoin/rust-bitcoin/pull/136);
  fix bug where errors would iterate forever.
* Overhaul `Error`; introduce `serialize::Error` [and use it for `SimpleDecoder` and `SimpleDecoder` rather
  than parameterizing these over their error type](https://github.com/rust-bitcoin/rust-bitcoin/pull/137).
* Overhaul `UDecimal` and `Decimal` serialization and parsing [and fix many lingering parsing bugs](https://github.com/rust-bitcoin/rust-bitcoin/pull/142)
* [Update to serde 1.0 and strason 0.4](https://github.com/rust-bitcoin/rust-bitcoin/pull/125)
* Update to secp256k1 0.11.0
* Many, many documentation and test improvements.

# 0.13.1

* Add `Display` trait to uints, `FromStr` trait to `Network` enum
* Add witness inv types to inv enum, constants for Bitcoin regtest network, `is_coin_base` accessor for tx inputs
* Expose `merkleroot(Vec<Sha256dHash>)`

# 0.13

* Move witnesses inside the `TxIn` structure
* Add `Transaction::get_weight()`
* Update bip143 `sighash_all` API to be more ergonomic

# 0.12

* The in-memory blockchain was moved into a dedicated project rust-bitcoin-chain.
* Removed old script interpreter
* A new optional feature "bitcoinconsensus" lets this library use Bitcoin Core's native
script verifier, wrappend into Rust by the rust-bitcoinconsenus project.
See `Transaction::verify` and `Script::verify` methods.
* Replaced Base58 traits with `encode_slice`, `check_encode_slice`, from and `from_check` functions in the base58 module.
* Un-reversed the Debug output for Sha256dHash
* Add bech32 support
* Support segwit address types

### 0.11

* Remove `num` dependency at Matt's request; agree this is obnoxious to require all
downstream users to also have a `num` dependency just so they can use `Uint256::from_u64`.

### Dashcore RPC

# 0.15.0

- bump bitcoin crate version to 0.28.0
- add `get_block_stats`
- add `add_node`
- add `remove_node`
- add `onetry_node`
- add `disconnect_node`
- add `disconnect_node_by_id`
- add `get_added_node_info`
- add `get_node_addresses`
- add `list_banned`
- add `clear_banned`
- add `add_ban`
- add `remove_ban`
- make `Auth::get_user_pass` public
- add `ScriptPubkeyType::witness_v1_taproot`

# 0.14.0

- add `wallet_conflicts` field in `WalletTxInfo`
- add `get_chain_tips`
- add `get_block_template`
- implement `From<u64>` and `From<Option<u64>>` for `ImportMultiRescanSince`
- bump rust-bitcoin dependency to 0.27
- bump json-rpc dependency to 0.12.0
- remove dependency on `hex`

# 0.13.0

- add `wallet_process_psbt`
- add `unlock_unspent_all`
- compatibility with Bitcoin Core v0.21
- bump rust-bitcoin dependency to 0.26
- implement Deserialize for ImportMultiRescanSince
- some fixes for some negative confirmation values

# 0.12.0

- bump `bitcoin` dependency to version `0.25`, increasing our MSRV to `1.29.0`
- test against `bitcoind` `0.20.0` and `0.20.1`
- add `get_balances`
- add `get_mempool_entry`
- add `list_since_block`
- add `get_mempool_entry`
- add `list_since_block`
- add `uptime`
- add `get_network_hash_ps`
- add `get_tx_out_set_info`
- add `get_net_totals`
- partially implement `scantxoutset`
- extend `create_wallet` and related APIs
- extend `GetWalletInfoResult`
- extend `WalletTxInfo`
- extend testsuite
- fix `GetPeerInfoResult`
- fix `GetNetworkInfoResult`
- fix `GetTransactionResultDetailCategory`
- fix `GetMempoolEntryResult` for bitcoind prior to `0.19.0`
- fix `GetBlockResult` and `GetBlockHeaderResult`

# 0.11.0

- fix `minimum_sum_amount` field name in `ListUnspentQueryOptions`
- add missing "orphan" variant for `GetTransactionResultDetailCategory`
- add `ImportMultiRescanSince` to support "now" for `importmulti`'s
  `timestamp` parameter
- rename logging target to `bitcoincore_rpc` instead of `bitcoincore_rpc::client`
- other logging improvements

# 0.10.0

- rename `dump_priv_key` -> `dump_private_key` + change return type
- rename `get_block_header_xxx` methods to conform with `get_block_xxx` methods
- rename `get_raw_transaction_xxx` methods to conform with `get_block_xxx` methods
- rename `GetBlockHeaderResult` fields
- rename `GetMiningInfoResult` fields
- represent difficulty values as `f64` instead of `BigUint`
- fix `get_peer_info`
- fix `get_transaction`
- fix `get_balance`
- fix `get_blockchain_info` and make compatible with both 0.18 and 0.19
- fix `get_address_info`
- fix `send_to_address`
- fix `estimate_smart_fee`
- fix `import_private_key`
- fix `list_received_by_address`
- fix `import_address`
- fix `finalize_psbt`
- fix `fund_raw_transaction`
- fix `test_mempool_accept`
- fix `stop`
- fix `rescan_blockchain`
- add `import_address_script`
- add `get_network_info`
- add `version`
- add `Error::UnexpectedStructure`
- add `GetTransactionResultDetailCategory::Immature`
- make `list_unspent` more ergonomic
- made all exported enum types implement `Copy`
- export `jsonrpc` dependency.
- remove `num_bigint` dependency

# v0.9.1

- Add `wallet_create_funded_psbt`
- Add `get_descriptor_info`
- Add `combine_psbt`
- Add `derive_addresses`
- Add `finalize_psbt`
- Add `rescan_blockchain`

# v0.7.0

- use `bitcoin::PublicKey` instead of `secp256k1::PublicKey`
- fix get_mining_info result issue
- fix test_mempool_accept issue
- fix get_transaction result issues
- fix bug in fund_raw_transaction
- add list_transactions
- add get_raw_mempool
- add reconsider_block
- add import_multi
- add import_public_key
- add set_label
- add lock_unspent
- add unlock_unspent
- add create_wallet
- add load_wallet
- add unload_wallet
- increased log level for requests to debug

# v0.6.0

- polish Auth to use owned Strings
- fix using Amount type and Address types where needed
- use references of sha256d::Hashes instead of owned/copied

# v0.5.1

- add get_tx_out_proof
- add import_address
- add list_received_by_address

# v0.5.0

- add support for cookie authentication
- add fund_raw_transaction command
- deprecate sign_raw_transaction
- use PrivateKey type for calls instead of string
- fix for sign_raw_transaction
- use 32-bit integers for confirmations, signed when needed

# v0.4.0

- add RawTx trait for commands that take raw transactions
- update jsonrpc dependency to v0.11.0
- fix for create_raw_transaction
- fix for send_to_address
- fix for get_new_address
- fix for get_tx_out
- fix for get_raw_transaction_verbose
- use `secp256k1::SecretKey` type in API

# v0.3.0

- removed the GetTransaction and GetScript traits
    (those methods are now directly implemented on types)
- introduce RpcApi trait
- use bitcoin_hashes library
- add signrawtransactionwithkey command
- add testmempoolaccept command
- add generate command
- improve hexadecimal byte value representation
- bugfix getrawtransaction (support coinbase txs)
- update rust-bitcoin dependency v0.16.0 -> v0.18.0
- add RetryClient example

# v0.2.0

- add send_to_address command
- add create_raw_transaction command
- Client methods take self without mut
