# Provenance of the oracle-written mncache vector (BL-451)

`populated.mncache.dat` was written by Dash Core's own `CMasternodeMetaMan` and `CFlatDB`
(`masternode/meta.cpp`, `flat-database.h`, unchanged from v24.0.0-rc.4 375c64d2317), linked
in-process through the ABI 30 shim: Core commit c3e388c24ce (`node/sp1-oracle-mnsync-v24.0`), the
pinned plain archive `libdash_oracle_v24_0.a` sha256 `106dac88586c3e3fddf1d695f0500184defdfbe55cc6d9f8cece3c36627a2f4c`
(`dash-oracle-sys/pins.txt`; `oracle.h` "masternode sync"). The pin's move to 6959e3b906f
(`node/bl477-govnode-v24.0`, plain archive sha256
`e1299760619b4faf06a056276ca6bd664092a74f7cec6d186c216ae14a3e3539`; BL-477's governance-node
fix, one commit on c3e388c24ce; like every oracle branch it lives only in the local Dash Core
repository, unpushed) writes the same bytes: `core_written_vector_is_current` passes on
it unchanged. So does the move to 35e3bcf11a (`node/sp1-oracle-loadcache-v24.0`, ABI 31, plain
archive sha256 `eb9efe1604b495ac22ac2ab3784c64c5099abc1be92d7b4ca44fe25ae85f7eb2`; BL-497's
`LoadCache` flag for `oracle_flatdb_load` and the file right after it, two commits on
6959e3b906f, local only). So does the move to 1cdab7d9033 (`node/oracle-v24.0-rc5`, ABI 32, plain
archive sha256 `dc03c62701126d74a18fd613d4d4e3f4af7211388c01ebdaae9b61b0c0154710`; the bundle
replayed onto v24.0.0-rc.5 8163290aa03, local only), although rc.5 changes `masternode/meta.cpp`
and `flat-database.h` (behaviour change in `CMasternodeMetaMan`, MN5-07, see manager). So does the
move to b05de396e0d (`node/oracle-v24.0-rc5`, ABI 33, plain archive sha256
`f13881f8a4f4683cda4e3e82b68368ca1e3fe7fb099db9cc21207d04bb010d34`; L3 slot 1's five test-only
shim commits on 1cdab7d9033, which leave `masternode/meta.cpp` and `flat-database.h` unchanged,
local only). So does the move to 08700f95eac (`node/oracle-v24.0-rc5`, ABI 34, plain archive
sha256 `20f706f2933ef04710a5c933cc6a6e27e14b0c2e6c3c9ccc144717c34cabb43e`; P3 slot 2's ten
test-only shim commits on b05de396e0d, which leave `masternode/meta.cpp` and `flat-database.h`
unchanged, local only). So does the move to 23ff9c1451f (`node/oracle-v24.0-rc5`, ABI 35, plain
archive sha256 `653400086d7e5c4241eb4b1392d9c7d5da58c3ee4581a90b499c183ad29977ea`; S7 slot 3's
two test-only shim commits on 08700f95eac, which leave `masternode/meta.cpp` and
`flat-database.h` unchanged, local only). So does the move to 586c0ebb45d (`node/oracle-v24.0`,
ABI 36, plain archive sha256 `f0c2ade352eb13eef0d4852ece6519b05f9546a2fb8ce149de7b59fcaca3c9f2`;
v24.0.0 938fba50282 merged into 23ff9c1451f plus one test-only shim commit; v24.0.0 leaves
`masternode/meta.cpp` and `flat-database.h` as at rc.5, local only). So does the move to
3888059d633 (`node/oracle-v24.0.2`, ABI 36, plain archive sha256
`16fe5bc1bd05fd6433999b6af1cc6b9b8238e53e99b4fe108a297f55efa116dd`; v24.0.2 e6dc05c1fe2 merged
into 586c0ebb45d plus one test-only shim commit; v24.0.2 leaves `masternode/meta.cpp` and
`flat-database.h` as at v24.0.0, local only). So does the move to ad80080cf83
(`node/oracle-v24.0.3`, ABI 36, plain archive sha256
`d8a1d9ffe3a4432676baafc048a08e38e25f1a1076c37844c0d437102af3a2a8`; v24.0.3 5e7a58f8620 merged
into 3888059d633 plus three test-only shim commits; v24.0.3 leaves `masternode/meta.cpp` and
`flat-database.h` as at v24.0.2, local only). So does the move to 0bfdccd15b4
(`node/oracle-shim-v2405-v24.0`, ABI 37, plain archive sha256
`d02acb1ecceaabf078824e6051a6f2f1d3985687d06bc4c079c1399540c39020`; v24.0.5 937dff60432 merged
into the ABI 37 shim ae1b54fd18 plus one test-only shim commit; v24.0.5 leaves `masternode/meta.cpp` and `flat-database.h` as
at v24.0.3, local only). So does the move to 533c5fd216c
(`node/oracle-shim-v2406-v24.0`, ABI 38, plain archive sha256
`62b0a6951668b877de029832e94288fb5a2a1384289ebe5746cfa485837be887`; v24.0.6 9d6000ea41 merged
into 0bfdccd15b4 plus five shim commits; v24.0.6 leaves `masternode/meta.cpp` and `flat-database.h` as
at v24.0.5, local only). So does the move to the v24.0.7 pin
(`node/oracle-shim-v2407-v24.0`, ABI 38, plain archive sha256
`bdd97255aaec6409bd086574b2dcd524a362c15a7ca3f850a645d618de25f309`; v24.0.7 merged into the
v24.0.6 shim plus one test-only shim commit; v24.0.7 leaves `masternode/meta.cpp` and
`flat-database.h` as at v24.0.6, local only). No dashd
capture holds a live platform ban, a nonzero `nMixingTxCount` or a used-masternodes queue (a ban
needs a platform quorum's signed `platformban`, the other two a mixing CoinJoin client; SP1 D17),
so this file gives SP1's codec those fields in Core's bytes.

`node-l1/tests/l1_mnsync.rs` `core_written_mncache()` makes it on regtest:

1. `oracle_mncache_step` runs a script on a fresh `CMasternodeMetaMan`: `AllowMixing(A)`,
   `AllowMixing(B)`, `DisallowMixing(A)` twice, `AddGovernanceVote(A, 11…)` twice,
   `AddGovernanceVote(B, 22…)`, `SetLastOutboundAttempt(C, 1700000000)`,
   `SetLastOutboundSuccess(C, 1700000005)`, `SetLastOutboundAttempt(C, 1700000010)`,
   `SetPlatformBan` for B at height 120 and for C at 130 (null signatures), `ResetPlatformBan(C,
   140)`, `AddUsedMasternode` A, B, C, A, then `RemoveUsedMasternodes(1)`. A, B and C are the
   protx hashes `a1…`, `b2…` and `c3…`.
2. Its store body (Core's `SER_DISK` serialization), in `CFlatDB`'s envelope (`magicMasternodeCache`,
   regtest's message start, SHA256d), is loaded by `oracle_flatdb_load` in a private datadir:
   `CoreRead` returns `Ok` and `LoadCache(true)` succeeds.
3. The manager's destructor `Store()`s it; the file it leaves is this one, byte for byte.

The result: A has `nLastDsq` 1, `nMixingTxCount` 2 and one object voted on twice; B has `nLastDsq`
2, one vote and a live ban updated at 120; C has one outbound attempt (1700000010), a success
(1700000005) and a reset ban (not banned, updated at 140); `nDsqCount` 2; the used queue is B, C.

sha256 `5152f945074a294fbef09d958a7d425de67804d0f2c3116ae3dd888e2ad958f1`. The test
`core_written_vector_is_current` fails if the pinned Core writes anything else;
`BL451_WRITE_VECTORS=1` rewrites the file.
