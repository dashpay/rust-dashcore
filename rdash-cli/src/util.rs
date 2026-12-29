//! `rdash-cli util`: Core's `dash-util` (src/bitcoin-util.cpp), whose one command, `grind`, finds
//! a nonce that meets a block header's own target.

use std::num::NonZero;
use std::sync::OnceLock;

use dash_args::ArgsManager;
use dash_args::args::help_requested;
use dash_args::options::Program;
use dash_args::strencodings::format_paragraph;
use dash_args::univalue::RuntimeError;
use dash_consensus::CoreSerialize as _;
use dash_consensus::primitives::{BlockHeader, Header, decode_header};
use dash_governance::strings::{hex_str, is_hex, parse_hex};
use dash_num::{Arith256, CompactTarget};
use dash_types::Numeric as _;

use crate::cli::{
    EXIT_FAILURE, EXIT_SUCCESS, license_info, report_exception, write_stderr, write_stdout,
};
use crate::{CLIENT_VERSION, PACKAGE_NAME};

/// Core: `AppInitUtil`: the exit code when there is nothing to do.
fn app_init(args: &ArgsManager, argv: &[String]) -> Result<(), i32> {
    let exception = |e: RuntimeError| report_exception("dash-util", "AppInitUtil()", &e);
    Program::DashUtil.setup_args(args);
    if let Err(error) = args.parse_parameters(argv) {
        write_stderr(&format!("Error parsing command line arguments: {error}\n"));
        return Err(EXIT_FAILURE);
    }
    let version = args.is_arg_set("-version");
    if help_requested(args) || version {
        let mut usage = format!("{PACKAGE_NAME} dash-util utility version {CLIENT_VERSION}\n");
        if version {
            usage.push_str(&format_paragraph(&license_info(), 79, 0));
        } else {
            usage.push_str("\nUsage:  dash-util [options] [commands]  Do stuff\n\n");
            usage.push_str(&args.get_help_message().map_err(exception)?);
        }
        write_stdout(&usage);
        return Err(EXIT_SUCCESS);
    }
    args.get_chain_name().and_then(|chain| args.select_base_params(&chain)).map_err(|e| {
        write_stderr(&format!("Error: {e}\n"));
        EXIT_FAILURE
    })
}

/// Core: `DecodeHexBlockHeader`. Bytes after the header are ignored.
fn decode_hex_block_header(hex: &str) -> Option<BlockHeader> {
    if !is_hex(hex.as_bytes()) {
        return None;
    }
    let bytes = parse_hex(hex.as_bytes());
    decode_header(&mut bytes.as_slice()).ok().map(|d| *d.into_value().raw())
}

/// Core: `grind_task`: every `step`th nonce from `offset`, until one meets `target` or another
/// task has found one.
fn grind_task(
    mut header: BlockHeader,
    target: Arith256,
    offset: u32,
    step: u32,
    found: &OnceLock<BlockHeader>,
) {
    let finish = u32::MAX - step;
    let finish = finish - finish % step + offset;
    for (i, nonce) in (offset..finish).step_by(step as usize).enumerate() {
        if i % 5000 == 0 && found.get().is_some() {
            return;
        }
        header.set_nonce(nonce);
        if Arith256::from_lendian(*Header::new(header).hash().as_bytes()) <= target {
            let _ = found.set(header);
            return;
        }
    }
}

/// Core: `Grind`: the header with its new nonce.
fn grind(args: &[String]) -> Result<String, &'static str> {
    let [hex] = args else {
        return Err("Must specify block header to grind");
    };
    let header = decode_hex_block_header(hex).ok_or("Could not decode block header")?;
    let found = OnceLock::new();
    let target = CompactTarget::new(header.bits()).expand();
    if !target.negative && !target.overflow && target.value != Arith256::ZERO {
        let tasks = std::thread::available_parallelism().map_or(1, NonZero::get) as u32;
        std::thread::scope(|scope| {
            for offset in 0..tasks {
                let found = &found;
                scope.spawn(move || grind_task(header, target.value, offset, tasks, found));
            }
        });
    }
    let header = found.into_inner().ok_or("Could not satisfy difficulty target")?;
    Ok(hex_str(&header.core_serialize()))
}

/// The program: `main` of src/bitcoin-util.cpp. `argv[0]` is the program name.
pub fn main_with(argv: &[String]) -> i32 {
    let args = ArgsManager::new();
    if let Err(code) = app_init(&args, argv) {
        return code;
    }
    // `grind` is the only command the parser lets through.
    let Some(command) = args.get_command() else {
        write_stderr("Error: must specify a command\n");
        return EXIT_FAILURE;
    };
    match grind(&command.args) {
        Ok(text) => {
            write_stdout(&format!("{text}\n"));
            EXIT_SUCCESS
        }
        Err(error) => {
            write_stderr(&format!("{error}\n"));
            EXIT_FAILURE
        }
    }
}
