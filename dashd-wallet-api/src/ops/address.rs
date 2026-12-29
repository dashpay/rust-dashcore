use crate::error::WalletError;
use crate::keys::KeyOrigin;
use crate::{Amount, Script};

pub trait AddressOps {
    /// `GetNewDestination`: takes an external key and writes its label; the purpose is `Receive`
    /// when `None`.
    // Core: wallet/wallet.cpp:2729
    fn new_destination(
        &mut self,
        label: &str,
        purpose: Option<AddressPurpose>,
    ) -> Result<Script, WalletError>;

    /// `GetNewChangeDestination`.
    // Core: wallet/wallet.cpp:2745
    fn new_change_destination(&mut self) -> Result<Script, WalletError>;

    /// `GetReservedDestination`: a key no one else gets until it is returned.
    // Core: wallet/wallet.h:184
    fn reserve_destination(&mut self, pool: Pool) -> Result<Reserved, WalletError>;

    /// `KeepDestination`: the key is used up.
    // Core: wallet/scriptpubkeyman.cpp:1562
    fn keep_destination(&mut self, reserved: Reserved) -> Result<(), WalletError>;

    /// `ReturnDestination`.
    // Core: wallet/scriptpubkeyman.cpp:1578, :2337
    fn return_destination(&mut self, reserved: Reserved);

    /// `TopUpKeyPool`; `-keypool` keys when `size` is `None`.
    // Core: wallet/wallet.cpp:2719
    fn top_up(&mut self, size: Option<u32>) -> Result<(), WalletError>;

    /// `NewKeyPool`, on a legacy wallet. The old pool is gone also when no new keys can be made, as
    /// in a locked wallet; that is no error.
    // Core: wallet/scriptpubkeyman.cpp:1425
    fn new_keypool(&mut self) -> Result<(), WalletError>;

    /// `IsMine`.
    // Core: wallet/wallet.cpp:1692
    fn is_mine(&self, script: &[u8]) -> IsMine;

    fn address_info(&self, script: &[u8]) -> AddressInfo;

    /// `SetAddressBook`; the purpose stays as it is when `None`.
    // Core: wallet/wallet.cpp:2662
    fn set_address_book(
        &mut self,
        script: &[u8],
        label: &str,
        purpose: Option<AddressPurpose>,
    ) -> Result<(), WalletError>;

    /// `DelAddressBook`: false for the wallet's own address, whose entry stays.
    // Core: wallet/wallet.cpp:2668
    fn del_address_book(&mut self, script: &[u8]) -> Result<bool, WalletError>;

    /// `ForEachAddrBookEntry`, in Core's `CTxDestination` order: key hashes before script hashes,
    /// each by bytes.
    // Core: wallet/wallet.cpp:2784
    fn address_book(&self, f: &mut dyn FnMut(&AddressBookEntry));

    /// `FindAddressBookEntry`, change included.
    // Core: wallet/wallet.cpp:3720
    fn address_book_entry(&self, script: &[u8]) -> Option<AddressBookEntry>;

    /// `CanGetAddresses`.
    // Core: wallet/wallet.cpp:1763
    fn can_get_addresses(&self, internal: bool) -> bool;

    /// `GetWalletDescriptors`, as public strings.
    // Core: wallet/wallet.cpp:4363
    fn parent_descriptors(&self, script: &[u8]) -> Vec<String>;

    /// `GetKeyPoolSize`: external and internal keys.
    // Core: wallet/wallet.cpp:2708
    fn key_pool_size(&self) -> u32;

    /// `GetAddressGroupings`: groups and addresses in [`address_book`](Self::address_book)'s
    /// order.
    // Core: wallet/receive.cpp:387
    fn address_groupings(&self) -> Vec<Vec<Script>>;

    /// `GetAddressBalances`, in [`address_book`](Self::address_book)'s order.
    // Core: wallet/receive.cpp:349
    fn address_balances(&self) -> Vec<(Script, Amount)>;

    /// Core's `destdata` record `key` of an address (`used`, `rr<id>`). A saved payment request is
    /// raw bytes.
    // Core: wallet/wallet.cpp:3156-3213
    fn dest_data(&self, script: &[u8], key: &str) -> Option<Vec<u8>>;

    /// Writes a `destdata` record, or removes it when `value` is `None`.
    fn set_dest_data(
        &mut self,
        script: &[u8],
        key: &str,
        value: Option<&[u8]>,
    ) -> Result<(), WalletError>;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Pool {
    External,
    Internal,
    CoinJoin,
}

/// Core's `ReserveDestination`: give it back to `keep_destination` or `return_destination`.
// Core: wallet/wallet.h:184
#[derive(Debug)]
#[must_use = "a reserved key is kept or returned"]
pub struct Reserved {
    pub script: Script,
    pub pubkey: Vec<u8>,
    token: u64,
}

impl Reserved {
    /// `token` is how the wallet that reserved the key finds it again.
    pub fn new(script: Script, pubkey: Vec<u8>, token: u64) -> Reserved {
        Reserved {
            script,
            pubkey,
            token,
        }
    }

    pub fn token(&self) -> u64 {
        self.token
    }
}

bitflags::bitflags! {
    /// Core's `isminetype`; empty is `ISMINE_NO`.
    // Core: wallet/types.h:40
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct IsMine: u8 {
        const WATCH_ONLY = 1;
        const SPENDABLE = 2;
        const USED = 4;
    }
}

/// Core's `AddressPurpose`.
// Core: wallet/types.h:60
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AddressPurpose {
    Receive,
    Send,
    /// Only in old wallets.
    Refund,
}

/// What `getaddressinfo` reports of the wallet; the redeem script and public keys are
/// [`solving_data`](crate::KeyOps::solving_data)'s.
// Core: wallet/rpc/addresses.cpp:419
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AddressInfo {
    pub is_mine: IsMine,
    pub solvable: bool,
    /// `parent_desc`; descriptor wallets only.
    pub parent_descriptor: Option<String>,
    /// `ScriptIsChange`.
    pub is_change: bool,
    /// The key's creation time.
    pub timestamp: Option<i64>,
    /// `hdchainid`, in memory order.
    pub hd_chain_id: Option<[u8; 32]>,
    /// `hdkeypath` and `hdmasterfingerprint`.
    pub origin: Option<KeyOrigin>,
    /// The address book's label; `None` without an entry or for change.
    pub label: Option<String>,
}

/// Core's `CAddressBookData`; its `destdata` is [`AddressOps::dest_data`].
// Core: wallet/wallet.h:225
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AddressBookEntry {
    pub script: Script,
    /// `None` for change.
    pub label: Option<String>,
    pub purpose: Option<AddressPurpose>,
}

impl AddressBookEntry {
    /// `IsChange`.
    pub fn is_change(&self) -> bool {
        self.label.is_none()
    }
}
