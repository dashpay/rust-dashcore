# Key Wallet

A comprehensive Rust library for Dash cryptocurrency wallet functionality, providing hierarchical deterministic (HD) wallets, multiple key derivation schemes, and advanced wallet management features.

## Overview

The key-wallet crate is a core component of the rust-dashcore ecosystem, offering:

- Complete HD wallet implementation with BIP32/BIP39 support
- Dash-specific features including CoinJoin and Platform identity management
- Multiple cryptographic schemes (ECDSA, BLS, EdDSA)
- Advanced account and address management with gap limit tracking
- Transaction checking and UTXO management
- FFI bindings for cross-platform integration
- No-std support for embedded systems

## Architecture

The library is organized into several key modules:

- **Core Wallet Management**: Complete wallet lifecycle including creation, backup, and recovery
- **Multi-wallet management**: Manages multiple wallets, each containing multiple accounts
- **Account System**: Multi-account support with different account types for various use cases
- **Address Pools**: Efficient address generation and management with gap limit tracking
- **Transaction Processing**: Transaction checking, UTXO tracking, and balance calculation
- **Cryptographic Primitives**: Support for ECDSA (secp256k1), BLS, and EdDSA (Ed25519)

## Key Features

### HD Wallet Support

- **BIP32**: Hierarchical deterministic key derivation
- **BIP39**: Mnemonic phrase generation and validation (multiple languages)
- **SLIP-10**: Ed25519 key derivation for Platform identities

### Transactions
- **Transaction Building**: Construct, sign, and broadcast Dash transactions
- **Coin Selection**: Multiple strategies (smallest first, largest first, optimal)
- **UTXO Tracking**: Comprehensive unspent output management
- **Fee Management**: Dynamic fee calculation and levels

### Wallet Manager
- **Wallet Management**: Create, configure, and manage HD wallets
- **Watch-Only Support**: Monitor addresses without private keys
- **Multi-Account**: BIP44 account management
- **Optimized**: Efficient algorithms for large transaction sets

### Dash-Specific Features (DIP9)

- **Standard Accounts**: BIP44-compliant accounts for regular transactions
- **CoinJoin Accounts**: Privacy-enhanced mixing accounts
- **Identity Keys**: Platform identity authentication and encryption keys
- **Masternode Keys**: Owner, voting, operator (BLS) and Platform node (Ed25519) keys by index, with
  the exports the mobile wallets show (`Wallet::masternode_owner_key` and its siblings)
- **Blockchain User Keys**: Keys for Platform blockchain users

### Account Types

- **Standard ECDSA Accounts**: Traditional HD wallet accounts
- **BLS Accounts**: For masternode operations and Platform voting
- **EdDSA Accounts**: For Platform identity operations
- **Watch-Only Accounts**: Monitor addresses without private keys
- **External Signable**: Integration with hardware wallets

### Advanced Features

- **Gap Limit Management**: Automatic address discovery with configurable gap limits
- **Address Pool Management**: Pre-generated address pools for performance
- **Transaction Checking**: Efficient transaction ownership detection
- **UTXO Management**: Track unspent outputs and calculate balances
- **Multi-Network**: Support for mainnet, testnet, and other networks

## Usage Examples

### Creating a New Wallet

```rust
use key_wallet::{Wallet, Mnemonic, Network};
use key_wallet::mnemonic::Language;
use hex_conservative::DisplayHex;

// Generate a new mnemonic
let mnemonic = Mnemonic::generate(24, Language::English)?;
println!("Mnemonic: {}", mnemonic.phrase().as_str());

// Create wallet from mnemonic
let wallet = Wallet::from_mnemonic(mnemonic.clone(), None, Network::Mainnet)?;

// Get wallet ID (unique identifier)
println!("Wallet ID: {}", wallet.wallet_id.to_lower_hex_string());
```

### Managing Accounts

```rust
use key_wallet::account::{Account, AccountType, StandardAccountType};
use key_wallet::managed_account::ManagedCoreFundsAccount;

// Create a standard BIP44 account
let account = wallet.create_account(
    Network::Mainnet,
    AccountType::Standard {
        index: 0,
        standard_account_type: StandardAccountType::BIP44Account,
    }
)?;

// Convert to managed account for mutable operations
let mut managed_account = ManagedCoreFundsAccount::from_account(&account);

// Generate receive addresses
let addresses = managed_account.generate_receive_addresses(10)?;
for (index, address) in addresses.iter().enumerate() {
    println!("Address {}: {}", index, address);
}
```

### CoinJoin Account

```rust
// Create CoinJoin account for privacy
let coinjoin_account = wallet.create_account(
    Network::Mainnet,
    AccountType::Standard {
        index: 0,
        standard_account_type: StandardAccountType::CoinJoinAccount,
    }
)?;

// CoinJoin uses multiple address pools
let pool_0_address = coinjoin_account.derive_address_at_pool(0, 0)?;
let pool_1_address = coinjoin_account.derive_address_at_pool(1, 0)?;
```

### Platform Identity Keys

```rust
#[cfg(feature = "eddsa")]
{
    use hex_conservative::DisplayHex;
    use key_wallet::account::EdDSAAccount;
    
    // Create identity registration funding account
    let identity_account = wallet.create_account(
        Network::Mainnet,
        AccountType::IdentityRegistration,
    )?;
    
    // Get Ed25519 public key for Platform
    let pubkey = identity_account.get_public_key_bytes();
    println!("Identity public key: {}", pubkey.to_lower_hex_string());
}
```

### Transaction Checking

```rust
use key_wallet::transaction_checking::{WalletTransactionChecker, TransactionContext};
use dashcore::Transaction;

// Check if transaction belongs to wallet
let mut wallet_info = wallet.to_managed_wallet_info();
let tx: Transaction = get_transaction_from_network();

let result = wallet_info.check_transaction(
    &tx,
    Network::Mainnet,
    TransactionContext::Mempool,
    Some(&wallet), // Update state if transaction is ours
);

if result.is_relevant {
    println!("Transaction affects {} accounts", result.affected_accounts.len());
    println!("Total amount: {} duffs", result.total_amount);
}
```

## Feature Flags

- `getrandom` (default): new mnemonics, wallets and wallet IDs from the system's random numbers
- `serde`: serde support
- `bincode`: wallet files, backups and binary serialization; turns on `serde`
- `encryption`: wallets encrypted under a passphrase, with Argon2id and XChaCha20-Poly1305; turns
  on `bincode` and `getrandom`
- `eddsa`: Ed25519 accounts for Platform node keys
- `bls`: BLS accounts for masternode operator keys
- `keep-finalized-transactions`: keep the full record of transactions in chainlocked blocks
- `test-utils`: helpers for the tests of other crates
- `insecure-test-kdf`: lets the tests of other crates write encrypted wallets quickly, with key
  derivation that protects nothing. Never turn it on in a program

## API Overview

### Core Types

- `Wallet`: Main wallet structure managing accounts and keys
- `Account`: Individual account within a wallet
- `ManagedCoreFundsAccount`: Mutable account with address pools and metadata
- `Mnemonic`: BIP39 mnemonic phrase handling
- `ExtendedPrivKey`/`ExtendedPubKey`: BIP32 extended keys
- `DerivationPath`: HD wallet derivation paths
- `Address`: Dash address representation

### Key Modules

- `wallet`: Complete wallet management
- `account`: Account types and operations
- `managed_account`: Mutable account state and pools
- `bip32`: Hierarchical deterministic key derivation
- `mnemonic`: BIP39 mnemonic generation and validation
- `dip9`: Dash-specific derivation paths
- `transaction_checking`: Transaction ownership detection
- `utxo`: UTXO set management
- `gap_limit`: Address discovery gap limit tracking

## Migration Notes

### From v0.39 to v0.40

- Account structure split into immutable `Account` and mutable `ManagedCoreFundsAccount`
- New transaction checking system with optimized routing
- Enhanced address pool management with pre-generation support
- Improved gap limit tracking with staged discovery
- Better separation of concerns between wallet and account management

## Performance Considerations

- Address pools are pre-generated for better performance
- Transaction checking uses optimized routing based on transaction type
- Gap limit discovery uses staged approach to minimize blockchain queries
- Supports batch operations for efficiency

## Security Considerations

- Private keys are never exposed in logs or debug output
- Supports watch-only wallets for cold storage scenarios
- Compatible with hardware wallet integration
- Memory-safe Rust implementation

### Handling secrets

What the library does:

- A wallet, and the types for phrases, passphrases, secret keys and the master key, wipe their
  memory when dropped. No `Debug` output shows a secret.
- An encrypted wallet keeps its phrase, seed and imported keys sealed. While it is locked, it holds
  no secret in clear. While it is unlocked, it holds the master key and its phrase or seed; an
  imported key is opened for each signature and wiped after it.
- `Wallet::to_bytes`, and `Wallet::backup` with it, of an encrypted wallet has no secret in clear.
  That of any other wallet has all of them in clear.

What it cannot do: copies in registers, in moved stack frames and inside dependencies are not
wiped, among them the hash states of PBKDF2. Dash Core phrases are looked up in constant time;
`Mnemonic` leaves that to the `bip39` crate and makes no such claim.

What is left to the caller:

- Save a wallet's core part and its imported entries in one transaction. When an imported secret
  key came or went between two saves, halves of both do not unlock. `Wallet::recover_secrets` still
  gets the seed out, the keys that are there and your own sealed records, and names what it could
  not open.
- Call `Wallet::wrong_keys` after loading an unencrypted wallet, and after the first full unlock
  of an encrypted one. A file with a damaged account loads, and unlocking does not open the
  imported keys; this names both. An account of another wallet that you put in one of the wallet's
  own places is named too.
- State the use of a secret truthfully: a wallet unlocked for mixing only trusts the caller's
  `SecretUse`.
- Wipe a `Seed` of your own, which is `Copy`, and what an accessor hands out as a `String` or a
  `Vec`. `Zeroizing` values wipe themselves.

A program that keeps wallets for its users can let clippy refuse the calls that hand out secrets
in clear or write them to disk, and allow them one by one where they are meant:

```toml
# clippy.toml
disallowed-methods = [
    { path = "key_wallet::wallet::Wallet::backup", reason = "secrets in clear unless the wallet is encrypted" },
    { path = "key_wallet::wallet::Wallet::derive_private_key_as_wif", reason = "the String is not wiped" },
    { path = "key_wallet::wallet::Wallet::recover_secrets", reason = "gives an unencrypted wallet" },
    { path = "key_wallet::wallet::Wallet::wallet_seed_bytes", reason = "the seed in clear" },
    { path = "key_wallet::wallet::Wallet::try_wallet_seed_bytes", reason = "the seed in clear" },
]
```

## Dependencies

Core dependencies:

- `dashcore`: Core Dash protocol implementation
- `secp256k1`: ECDSA cryptography
- `bip39`: Mnemonic phrase support
- Additional optional dependencies for specialized features

## Contributing

Contributions are welcome! Please ensure:

- All tests pass with `cargo test --all-features`
- Code follows project style guidelines
- New features include appropriate tests
- Documentation is updated for API changes

## License

This project is licensed under the CC0 1.0 Universal license.
