# Wallet Import FFI Binding

## Overview

The `wallet_manager_import_wallet_from_bytes` FFI function allows importing a previously serialized wallet, also one that an older version wrote, into a wallet manager instance.

## Function Signature

```c
bool wallet_manager_import_wallet_from_bytes(
    FFIWalletManager *manager,
    const uint8_t *wallet_bytes,
    size_t wallet_bytes_len,
    uint32_t birth_height,
    uint8_t *wallet_id_out,
    FFIError *error
);
```

## Parameters

- `manager`: Pointer to an FFIWalletManager instance
- `wallet_bytes`: Pointer to serialized wallet bytes
- `wallet_bytes_len`: Length of the wallet bytes
- `birth_height`: Height to scan the chain from, 0 for the genesis block
- `wallet_id_out`: Pointer to a 32-byte buffer that will receive the wallet ID
- `error`: Pointer to an FFIError structure for error reporting (must not be NULL, and zeroed before its
  first use)

## Return Value

- `true`: Wallet imported successfully
- `false`: Import failed (check error for details)

## Error Codes

The function may set the following error codes:

- `InvalidInput` (1): Null pointer provided, or bytes that are not a wallet this build can read
- `InvalidState` (11): Wallet already exists in the manager

## Usage Example

```c
#include "key-wallet-ffi.h"

// Load wallet bytes from file or network
uint8_t *wallet_bytes = load_wallet_bytes();
size_t bytes_len = get_wallet_bytes_length();

// Prepare output buffer for wallet ID
uint8_t wallet_id[32];

// Import the wallet
FFIError error = {0};
bool success = wallet_manager_import_wallet_from_bytes(
    manager,
    wallet_bytes,
    bytes_len,
    0, // scan from the genesis block
    wallet_id,
    &error
);

if (success) {
    printf("Wallet imported with ID: ");
    for (int i = 0; i < 32; i++) {
        printf("%02x", wallet_id[i]);
    }
    printf("\n");
} else {
    printf("Import failed: %s\n", error.message);
    if (error.message) {
        error_message_free(error.message);
    }
}
```

## Building with Bincode Support

To use this function, the FFI library must be built with the `bincode` feature enabled:

```bash
cargo build --features bincode
```

## Serialization Format

The wallet bytes are those that `wallet_manager_add_wallet_from_mnemonic_return_serialized_bytes`
gives out (`Wallet::backup`). They have a version and are the same whatever features the library was
built with. They hold:
- The wallet's network and ID
- Its seed and key material, in clear unless the wallet is encrypted or watch-only
- Its accounts

Address pools and the transaction history are not in them.

The bytes of older versions of the library, which had no version, are read too. Bytes that are left
over are refused, so `wallet_bytes_len` has to be the length of the wallet and not that of a larger
buffer. A wallet with an account whose keys (`bls`, `eddsa`) the build lacks is refused too.

The older bytes do not say how long they are. If they were cut, they can read as a wallet without its
last accounts, so compare their length where it is known. In a wallet without any account of the last
kinds, a zero byte more or less can go unnoticed; the wallet read is the same.

## Safety Considerations

1. The `wallet_bytes` pointer must remain valid for the duration of the function call
2. The `wallet_id_out` buffer must be at least 32 bytes
3. Do not use the wallet_id_out buffer if the function returns false
4. Always free error messages using `error_message_free()` when done
5. The imported wallet must not already exist in the manager (will fail with InvalidState)

## Thread Safety

The wallet manager uses internal locking, so this function is thread-safe with respect to other wallet manager operations on the same instance.
