use crate::{null_check, set_last_error, FFIErrorCode, FFIMempoolStrategy};
use dash_spv::{ChainOption, ClientConfig, ValidationMode};

use dash_network::ffi::FFINetwork;
use std::ffi::CStr;
use std::net::{IpAddr, SocketAddr, ToSocketAddrs};
use std::os::raw::c_char;

#[repr(C)]
pub enum FFIValidationMode {
    None = 0,
    Basic = 1,
    Full = 2,
}

impl From<FFIValidationMode> for ValidationMode {
    fn from(mode: FFIValidationMode) -> Self {
        match mode {
            FFIValidationMode::None => ValidationMode::None,
            FFIValidationMode::Basic => ValidationMode::Basic,
            FFIValidationMode::Full => ValidationMode::Full,
        }
    }
}

#[repr(C)]
pub struct FFIClientConfig {
    // Opaque pointer to avoid exposing internal ClientConfig in generated C headers
    inner: *mut std::ffi::c_void,
    /// The Tokio runtime's async worker threads. 0 selects MOBILE_WORKER_THREADS (2), SB0 §7's
    /// mobile budget: not Tokio's default of one per core.
    pub worker_threads: u32,
}

#[no_mangle]
pub extern "C" fn dash_spv_ffi_config_new(network: FFINetwork) -> *mut FFIClientConfig {
    let config = ClientConfig::new(network.into());
    let inner = Box::into_raw(Box::new(config)) as *mut std::ffi::c_void;
    Box::into_raw(Box::new(FFIClientConfig {
        inner,
        worker_threads: 0,
    }))
}

#[no_mangle]
pub extern "C" fn dash_spv_ffi_config_mainnet() -> *mut FFIClientConfig {
    let config = ClientConfig::mainnet();
    let inner = Box::into_raw(Box::new(config)) as *mut std::ffi::c_void;
    Box::into_raw(Box::new(FFIClientConfig {
        inner,
        worker_threads: 0,
    }))
}

#[no_mangle]
pub extern "C" fn dash_spv_ffi_config_testnet() -> *mut FFIClientConfig {
    let config = ClientConfig::testnet();
    let inner = Box::into_raw(Box::new(config)) as *mut std::ffi::c_void;
    Box::into_raw(Box::new(FFIClientConfig {
        inner,
        worker_threads: 0,
    }))
}

/// Sets the data directory for storing blockchain data
///
/// # Safety
/// - `config` must be a valid pointer to an FFIClientConfig created by dash_spv_ffi_config_new/mainnet/testnet
/// - `path` must be a valid null-terminated C string
/// - The caller must ensure the config pointer remains valid for the duration of this call
#[no_mangle]
pub unsafe extern "C" fn dash_spv_ffi_config_set_data_dir(
    config: *mut FFIClientConfig,
    path: *const c_char,
) -> i32 {
    null_check!(config);
    null_check!(path);

    let config = unsafe { &mut *((*config).inner as *mut ClientConfig) };
    match CStr::from_ptr(path).to_str() {
        Ok(path_str) => {
            config.storage_path = path_str.into();
            FFIErrorCode::Success as i32
        }
        Err(e) => {
            set_last_error(&format!("Invalid UTF-8 in path: {}", e));
            FFIErrorCode::InvalidArgument as i32
        }
    }
}

// Note: dash-spv doesn't have min_peers, only max_peers

/// Adds a peer address to the configuration
///
/// Accepts socket addresses with or without port. When no port is specified,
/// the default P2P port for the configured network is used.
///
/// Supported formats:
/// - IP with port: `192.168.1.1:9999`, `[::1]:19999`
/// - IP without port: `127.0.0.1`, `2001:db8::1`
/// - Hostname with port: `node.example.com:9999`
/// - Hostname without port: `node.example.com`
///
/// # Safety
/// - `config` must be a valid pointer to an FFIClientConfig created by dash_spv_ffi_config_new/mainnet/testnet
/// - `addr` must be a valid null-terminated C string containing a socket address or IP-only string
/// - The caller must ensure both pointers remain valid for the duration of this call
#[no_mangle]
pub unsafe extern "C" fn dash_spv_ffi_config_add_peer(
    config: *mut FFIClientConfig,
    addr: *const c_char,
) -> i32 {
    null_check!(config);
    null_check!(addr);

    let cfg = unsafe { &mut *((*config).inner as *mut ClientConfig) };
    let default_port = cfg.network.default_p2p_port();

    let addr_str = match CStr::from_ptr(addr).to_str() {
        Ok(s) => s.trim(),
        Err(e) => {
            set_last_error(&format!("Invalid UTF-8 in address: {}", e));
            return FFIErrorCode::InvalidArgument as i32;
        }
    };

    // Try parsing as bare IP address and apply default port
    if let Ok(ip) = addr_str.parse::<IpAddr>() {
        let sock = SocketAddr::new(ip, default_port);
        cfg.peers.push(sock);
        return FFIErrorCode::Success as i32;
    }

    // If not, must be a hostname - reject empty or missing hostname
    if addr_str.is_empty() || addr_str.starts_with(':') {
        set_last_error("Empty or missing hostname");
        return FFIErrorCode::InvalidArgument as i32;
    }

    let addr_with_port = if addr_str.contains(':') {
        addr_str.to_string()
    } else {
        format!("{}:{}", addr_str, default_port)
    };

    match addr_with_port.to_socket_addrs() {
        Ok(mut iter) => match iter.next() {
            Some(sock) => {
                cfg.peers.push(sock);
                FFIErrorCode::Success as i32
            }
            None => {
                set_last_error(&format!("Failed to resolve address: {}", addr_str));
                FFIErrorCode::InvalidArgument as i32
            }
        },
        Err(e) => {
            set_last_error(&format!("Invalid address {} ({})", addr_str, e));
            FFIErrorCode::InvalidArgument as i32
        }
    }
}

/// Sets the user agent string to advertise in the P2P handshake
///
/// # Safety
/// - `config` must be a valid pointer to an FFIClientConfig created by dash_spv_ffi_config_new/mainnet/testnet
/// - `user_agent` must be a valid null-terminated C string
/// - The caller must ensure both pointers remain valid for the duration of this call
#[no_mangle]
pub unsafe extern "C" fn dash_spv_ffi_config_set_user_agent(
    config: *mut FFIClientConfig,
    user_agent: *const c_char,
) -> i32 {
    null_check!(config);
    null_check!(user_agent);

    // Validate the user_agent string
    match CStr::from_ptr(user_agent).to_str() {
        Ok(agent_str) => {
            // Store as-is; normalization/length capping is applied at handshake build time
            let cfg = unsafe { &mut *((*config).inner as *mut ClientConfig) };
            cfg.user_agent = agent_str.to_string();
            FFIErrorCode::Success as i32
        }
        Err(e) => {
            set_last_error(&format!("Invalid UTF-8 in user agent: {}", e));
            FFIErrorCode::InvalidArgument as i32
        }
    }
}

/// Restrict connections strictly to configured peers (disable DNS discovery and peer store)
///
/// # Safety
/// - `config` must be a valid pointer to an FFIClientConfig created by dash_spv_ffi_config_new/mainnet/testnet
#[no_mangle]
pub unsafe extern "C" fn dash_spv_ffi_config_set_restrict_to_configured_peers(
    config: *mut FFIClientConfig,
    restrict_peers: bool,
) -> i32 {
    null_check!(config);

    let config = unsafe { &mut *((*config).inner as *mut ClientConfig) };
    config.restrict_to_configured_peers = restrict_peers;
    FFIErrorCode::Success as i32
}

/// Enables or disables masternode synchronization
///
/// # Safety
/// - `config` must be a valid pointer to an FFIClientConfig created by dash_spv_ffi_config_new/mainnet/testnet
/// - The caller must ensure the config pointer remains valid for the duration of this call
#[no_mangle]
pub unsafe extern "C" fn dash_spv_ffi_config_set_masternode_sync_enabled(
    config: *mut FFIClientConfig,
    enable: bool,
) -> i32 {
    null_check!(config);

    let config = unsafe { &mut *((*config).inner as *mut ClientConfig) };
    config.enable_masternodes = enable;
    FFIErrorCode::Success as i32
}

/// Sets ChainLock acceptance. Pass -1 for the network default: testnet and devnet on,
/// regtest off, and mainnet always on. Pass 0 to disable or 1 to enable.
///
/// # Safety
/// `config` must be a valid configuration pointer created by this crate.
#[no_mangle]
pub unsafe extern "C" fn dash_spv_ffi_config_set_chainlocks_enabled(
    config: *mut FFIClientConfig,
    value: i8,
) -> i32 {
    null_check!(config);
    let enabled = match value {
        -1 => None,
        0 => Some(false),
        1 => Some(true),
        _ => {
            set_last_error("chainlocks_enabled must be -1, 0, or 1");
            return FFIErrorCode::InvalidArgument as i32;
        }
    };
    let config = unsafe { &mut *((*config).inner as *mut ClientConfig) };
    config.chainlocks_enabled = enabled;
    FFIErrorCode::Success as i32
}

/// Adds one chain parameter option to the configuration, written as dashd takes it on its
/// command line. A client created from this configuration builds its chain parameters with
/// these options, so they match a regtest or devnet network whose nodes were started with them.
/// - `-name=value` sets the value.
/// - A bare `-name` is the empty value, as Core reads it: a flag such as `-fastprune` turns on.
/// - `-no<name>` is the negation, as Core reads it: `-nofastprune` turns the flag off.
///
/// Each call is one occurrence, as on dashd's command line: a single-valued option reads its
/// last one, and a repeatable option such as `-testactivationheight` adds one value per call,
/// a negation erasing the values before it.
///
/// The option's name is checked here: refused, with the configuration unchanged, for a name that
/// is not a chain parameter option (any other `-no…`, and a `-no<name>=value` form, included),
/// for `-devnet`, and on mainnet and testnet. Its value, and whether Core allows its negation,
/// are checked when the client is created, which fails on a value Core would refuse. The
/// options are fixed once a client is created: `dash_spv_ffi_client_update_config` refuses a
/// change to them.
///
/// # Safety
/// - `config` must be a valid pointer to an FFIClientConfig created by dash_spv_ffi_config_new/mainnet/testnet
/// - `arg` must be a valid null-terminated C string
#[no_mangle]
pub unsafe extern "C" fn dash_spv_ffi_config_add_chain_arg(
    config: *mut FFIClientConfig,
    arg: *const c_char,
) -> i32 {
    null_check!(config);
    null_check!(arg);

    let config = unsafe { &mut *((*config).inner as *mut ClientConfig) };
    let Ok(arg) = CStr::from_ptr(arg).to_str() else {
        set_last_error("Invalid UTF-8 in chain arg");
        return FFIErrorCode::InvalidArgument as i32;
    };
    let (name, option, value) = match arg.split_once('=') {
        Some((name, value)) => (name, ChainOption::from_name(name), Some(value.to_string())),
        None => match ChainOption::from_name(arg) {
            Some(option) => (arg, Some(option), Some(String::new())),
            None => {
                let negated = arg
                    .strip_prefix("-no")
                    .and_then(|name| ChainOption::from_name(&format!("-{name}")));
                (arg, negated, None)
            }
        },
    };
    let Some(option) = option else {
        let negated = name.strip_prefix("-no").filter(|_| value.is_some()).and_then(|base| {
            let option = ChainOption::from_name(&format!("-{base}"))?;
            (option != ChainOption::Devnet).then_some((base, option))
        });
        set_last_error(&match negated {
            Some((base, option)) if option.negatable() => {
                format!("{name}=<value> takes no value: write -{base}=<value> or {name}")
            }
            Some((base, _)) => format!("{name}=<value> takes no value: write -{base}=<value>"),
            None => format!("{name} is not a chain parameter option"),
        });
        return FFIErrorCode::InvalidArgument as i32;
    };
    config.chain_args.push((option, value));
    if let Err(e) = config.validate_chain_args() {
        config.chain_args.pop();
        set_last_error(&e);
        return FFIErrorCode::InvalidArgument as i32;
    }
    FFIErrorCode::Success as i32
}

/// Gets the network type from the configuration
///
/// # Safety
/// - `config` must be a valid pointer to an FFIClientConfig or null
/// - If null, returns FFINetwork::Mainnet as default
#[no_mangle]
pub unsafe extern "C" fn dash_spv_ffi_config_get_network(
    config: *const FFIClientConfig,
) -> FFINetwork {
    if config.is_null() {
        return FFINetwork::Mainnet;
    }

    let config = unsafe { &*((*config).inner as *const ClientConfig) };
    config.network.into()
}

/// Destroys an FFIClientConfig and frees its memory
///
/// # Safety
/// - `config` must be a valid pointer to an FFIClientConfig created by dash_spv_ffi_config_new/mainnet/testnet, or null
/// - After calling this function, the config pointer becomes invalid and must not be used
/// - This function should only be called once per config instance
#[no_mangle]
pub unsafe extern "C" fn dash_spv_ffi_config_destroy(config: *mut FFIClientConfig) {
    if !config.is_null() {
        // Reclaim outer struct
        let cfg = Box::from_raw(config);
        // Free inner ClientConfig if present
        if !cfg.inner.is_null() {
            let _ = Box::from_raw(cfg.inner as *mut ClientConfig);
        }
    }
}

impl FFIClientConfig {
    pub fn get_inner(&self) -> &ClientConfig {
        unsafe { &*(self.inner as *const ClientConfig) }
    }

    pub fn clone_inner(&self) -> ClientConfig {
        unsafe { (*(self.inner as *const ClientConfig)).clone() }
    }
}
// Mempool configuration functions

/// Enables or disables mempool tracking
///
/// # Safety
/// - `config` must be a valid pointer to an FFIClientConfig created by dash_spv_ffi_config_new/mainnet/testnet
/// - The caller must ensure the config pointer remains valid for the duration of this call
#[no_mangle]
pub unsafe extern "C" fn dash_spv_ffi_config_set_mempool_tracking(
    config: *mut FFIClientConfig,
    enable: bool,
) -> i32 {
    null_check!(config);

    let config = unsafe { &mut *((*config).inner as *mut ClientConfig) };
    config.enable_mempool_tracking = enable;
    FFIErrorCode::Success as i32
}

/// Sets the mempool synchronization strategy
///
/// # Safety
/// - `config` must be a valid pointer to an FFIClientConfig created by dash_spv_ffi_config_new/mainnet/testnet
/// - The caller must ensure the config pointer remains valid for the duration of this call
#[no_mangle]
pub unsafe extern "C" fn dash_spv_ffi_config_set_mempool_strategy(
    config: *mut FFIClientConfig,
    strategy: FFIMempoolStrategy,
) -> i32 {
    null_check!(config);

    let config = unsafe { &mut *((*config).inner as *mut ClientConfig) };
    config.mempool_strategy = strategy.into();
    FFIErrorCode::Success as i32
}

/// Sets whether to fetch full mempool transaction data
///
/// # Safety
/// - `config` must be a valid pointer to an FFIClientConfig created by dash_spv_ffi_config_new/mainnet/testnet
/// - The caller must ensure the config pointer remains valid for the duration of this call
#[no_mangle]
pub unsafe extern "C" fn dash_spv_ffi_config_set_fetch_mempool_transactions(
    config: *mut FFIClientConfig,
    fetch: bool,
) -> i32 {
    null_check!(config);

    let config = unsafe { &mut *((*config).inner as *mut ClientConfig) };
    config.fetch_mempool_transactions = fetch;
    FFIErrorCode::Success as i32
}

/// Withholds broadcast transactions from half of the connected peers
/// (the default policy). The withheld peers are the source of the `inv`
/// echo that proves a broadcast propagated through the network.
///
/// # Safety
/// - `config` must be a valid pointer to an FFIClientConfig created by dash_spv_ffi_config_new/mainnet/testnet
/// - The caller must ensure the config pointer remains valid for the duration of this call
#[no_mangle]
pub unsafe extern "C" fn dash_spv_ffi_config_set_broadcast_holdout_half(
    config: *mut FFIClientConfig,
) -> i32 {
    null_check!(config);

    let config = unsafe { &mut *((*config).inner as *mut ClientConfig) };
    config.broadcast_holdout = dash_spv::BroadcastHoldout::Half;
    FFIErrorCode::Success as i32
}

/// Withholds broadcast transactions from a fixed number of peers (clamped so
/// that at least one peer always receives the transaction).
///
/// # Safety
/// - `config` must be a valid pointer to an FFIClientConfig created by dash_spv_ffi_config_new/mainnet/testnet
/// - The caller must ensure the config pointer remains valid for the duration of this call
#[no_mangle]
pub unsafe extern "C" fn dash_spv_ffi_config_set_broadcast_holdout_count(
    config: *mut FFIClientConfig,
    count: u32,
) -> i32 {
    null_check!(config);

    let config = unsafe { &mut *((*config).inner as *mut ClientConfig) };
    config.broadcast_holdout = dash_spv::BroadcastHoldout::Count(count as usize);
    FFIErrorCode::Success as i32
}

/// Sets how many distinct non-recipient peers must announce a broadcast txid
/// back before it is reported as accepted. Must be > 0.
///
/// # Safety
/// - `config` must be a valid pointer to an FFIClientConfig created by dash_spv_ffi_config_new/mainnet/testnet
/// - The caller must ensure the config pointer remains valid for the duration of this call
#[no_mangle]
pub unsafe extern "C" fn dash_spv_ffi_config_set_broadcast_acceptance_threshold(
    config: *mut FFIClientConfig,
    threshold: u32,
) -> i32 {
    null_check!(config);
    if threshold == 0 {
        set_last_error("broadcast acceptance threshold must be > 0");
        return FFIErrorCode::InvalidArgument as i32;
    }

    let config = unsafe { &mut *((*config).inner as *mut ClientConfig) };
    config.broadcast_acceptance_threshold = threshold as usize;
    FFIErrorCode::Success as i32
}

/// Sets the timeout (in seconds) after which a pending broadcast with no
/// acceptance signal is reported as uncertain. Must be > 0.
///
/// # Safety
/// - `config` must be a valid pointer to an FFIClientConfig created by dash_spv_ffi_config_new/mainnet/testnet
/// - The caller must ensure the config pointer remains valid for the duration of this call
#[no_mangle]
pub unsafe extern "C" fn dash_spv_ffi_config_set_broadcast_acceptance_timeout_secs(
    config: *mut FFIClientConfig,
    seconds: u32,
) -> i32 {
    null_check!(config);
    if seconds == 0 {
        set_last_error("broadcast acceptance timeout must be > 0");
        return FFIErrorCode::InvalidArgument as i32;
    }

    let config = unsafe { &mut *((*config).inner as *mut ClientConfig) };
    config.broadcast_acceptance_timeout = std::time::Duration::from_secs(seconds as u64);
    FFIErrorCode::Success as i32
}

// Checkpoint sync configuration functions

/// Sets the starting block height for synchronization
///
/// # Safety
/// - `config` must be a valid pointer to an FFIClientConfig created by dash_spv_ffi_config_new/mainnet/testnet
/// - The caller must ensure the config pointer remains valid for the duration of this call
#[no_mangle]
pub unsafe extern "C" fn dash_spv_ffi_config_set_start_from_height(
    config: *mut FFIClientConfig,
    height: u32,
) -> i32 {
    null_check!(config);

    let config = unsafe { &mut *((*config).inner as *mut ClientConfig) };
    config.start_from_height = Some(height);
    FFIErrorCode::Success as i32
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::CString;

    fn add(config: *mut FFIClientConfig, arg: &str) -> i32 {
        let arg = CString::new(arg).unwrap();
        unsafe { dash_spv_ffi_config_add_chain_arg(config, arg.as_ptr()) }
    }

    fn chain_args(config: *mut FFIClientConfig) -> Vec<(ChainOption, Option<String>)> {
        unsafe { (*config).clone_inner().chain_args }
    }

    /// A chain arg is refused on mainnet and testnet, and the configuration keeps none.
    #[test]
    fn a_chain_arg_is_refused_on_mainnet_and_testnet() {
        for config in [dash_spv_ffi_config_mainnet(), dash_spv_ffi_config_testnet()] {
            assert_eq!(add(config, "-llmqtestparams=3:2"), FFIErrorCode::InvalidArgument as i32);
            assert_eq!(chain_args(config), vec![]);
            unsafe { dash_spv_ffi_config_destroy(config) };
        }
    }

    /// On regtest each arg is kept in order as Core reads it: `-name=value` its value, a bare
    /// `-name` the empty value, `-no<name>` the negation (`None`). A bare repeatable option after
    /// a valued one adds a value and erases nothing. An unknown option, any other `-no…` and
    /// `-devnet` are refused and leave the kept ones as they were.
    #[test]
    fn regtest_keeps_chain_args_as_core_reads_them() {
        let config = dash_spv_ffi_config_new(FFINetwork::Regtest);
        for kept in [
            "-llmqtestparams=3:2",
            "-fastprune",
            "-nofastprune",
            "-testactivationheight=dip0024@200",
            "-testactivationheight",
        ] {
            assert_eq!(add(config, kept), FFIErrorCode::Success as i32, "{kept}");
        }
        for refused in [
            "-notachainoption=1",
            "-nonotachainoption",
            "-nofastprune=0",
            "-devnet=x",
            "-devnet",
            "-nodevnet",
            "llmqtestparams=3:2",
        ] {
            assert_eq!(add(config, refused), FFIErrorCode::InvalidArgument as i32, "{refused}");
        }
        for (refused, message) in [
            (
                "-nofastprune=0",
                "-nofastprune=<value> takes no value: write -fastprune=<value> or -nofastprune",
            ),
            ("-nonotachainoption", "-nonotachainoption is not a chain parameter option"),
            ("-notachainoption=1", "-notachainoption is not a chain parameter option"),
            ("-nodevnet=1", "-nodevnet is not a chain parameter option"),
            (
                "-nopowtargetspacing=1",
                "-nopowtargetspacing=<value> takes no value: write -powtargetspacing=<value>",
            ),
        ] {
            assert_eq!(add(config, refused), FFIErrorCode::InvalidArgument as i32, "{refused}");
            let last = unsafe { CStr::from_ptr(crate::dash_spv_ffi_get_last_error()) };
            assert_eq!(last.to_str().unwrap(), message, "{refused}");
        }
        assert_eq!(
            chain_args(config),
            vec![
                (ChainOption::LlmqTestParams, Some("3:2".to_string())),
                (ChainOption::FastPrune, Some(String::new())),
                (ChainOption::FastPrune, None),
                (ChainOption::TestActivationHeight, Some("dip0024@200".to_string())),
                (ChainOption::TestActivationHeight, Some(String::new())),
            ]
        );
        unsafe { dash_spv_ffi_config_destroy(config) };
    }
}
