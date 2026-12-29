//! The Windows console.

use std::fs::File;
use std::io::{self, IsTerminal as _, Read};
use std::os::windows::io::{AsHandle, AsRawHandle};
use std::sync::{Mutex, MutexGuard, PoisonError};

use windows_sys::Win32::System::Console::{
    CONSOLE_MODE, ENABLE_ECHO_INPUT, ENABLE_LINE_INPUT, ENABLE_PROCESSED_INPUT,
    ENABLE_VIRTUAL_TERMINAL_INPUT, FlushConsoleInputBuffer, GetConsoleMode,
    GetNumberOfConsoleInputEvents, INPUT_RECORD, KEY_EVENT, ReadConsoleInputW, ReadConsoleW,
    SetConsoleCtrlHandler, SetConsoleMode,
};
use zeroize::Zeroizing;

use super::Key;

/// Standard input without the buffer of [`std::io::stdin`], which is never cleared. What is typed
/// at a console comes as UTF-8, whatever its code page.
#[derive(Default)]
pub struct Stdin {
    /// The bytes of the last character that were not taken yet, the first one last.
    rest: Zeroizing<Vec<u8>>,
}

impl Read for Stdin {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        if mode().is_err() {
            return File::from(io::stdin().as_handle().try_clone_to_owned()?).read(buf);
        }
        if self.rest.is_empty() {
            let mut units = Zeroizing::new([0u16; 2]);
            units[0] = typed()?;
            // Ctrl-V is one of them, and pastes nothing here. Unseen, it would be the secret.
            if units[0] < 0x20 && !KEYS.contains(&units[0]) {
                return Err(io::Error::other(
                    "a control key was typed. To paste, click the right mouse button",
                ));
            }
            let mut len = 1;
            if (0xd800..0xdc00).contains(&units[0]) {
                units[1] = typed()?;
                len = 2;
            }
            // Never grows, so it leaves no copy behind.
            self.rest.reserve_exact(8);
            for c in char::decode_utf16(units[..len].iter().copied()) {
                let mut utf8 = Zeroizing::new([0u8; 4]);
                let c = c.unwrap_or(char::REPLACEMENT_CHARACTER).encode_utf8(&mut *utf8);
                self.rest.extend_from_slice(c.as_bytes());
            }
            self.rest.reverse();
        }
        buf[0] = self.rest.pop().expect("a character has a byte");
        Ok(1)
    }
}

/// The control characters that are taken: those of [`Hidden::key`], and a tab.
const KEYS: [u16; 7] = [0x03, 0x08, b'\t' as u16, b'\n' as u16, b'\r' as u16, 0x1a, 0x1b];

/// The next UTF-16 unit typed at the console.
fn typed() -> io::Result<u16> {
    let (mut unit, mut read) = (Zeroizing::new(0u16), 0);
    // SAFETY: `unit` has room for the one unit asked for, `read` is a valid out-pointer, and the
    // control may be null.
    let done = unsafe {
        ReadConsoleW(
            io::stdin().as_raw_handle(),
            (&raw mut *unit).cast(),
            1,
            &mut read,
            std::ptr::null(),
        )
    };
    if done == 0 {
        return Err(io::Error::last_os_error());
    }
    // Ctrl-Break. No second read, as it could be one that shows what is typed.
    if read == 0 {
        return Err(io::Error::other("interrupted"));
    }
    Ok(*unit)
}

fn mode() -> io::Result<CONSOLE_MODE> {
    let mut mode = 0;
    // SAFETY: `mode` is a valid out-pointer.
    if unsafe { GetConsoleMode(io::stdin().as_raw_handle(), &mut mode) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(mode)
}

fn done(done: i32) -> io::Result<()> {
    match done {
        0 => Err(io::Error::last_os_error()),
        _ => Ok(()),
    }
}

/// Drops what was typed and not read. Whether Ctrl-C was in it.
fn drop_typed() -> io::Result<bool> {
    let stdin = io::stdin().as_raw_handle();
    let mut stops = false;
    loop {
        let (mut count, mut read) = (0, 0);
        // SAFETY: `count` is a valid out-pointer.
        done(unsafe { GetNumberOfConsoleInputEvents(stdin, &mut count) })?;
        if count == 0 {
            return Ok(stops);
        }
        // SAFETY: an `INPUT_RECORD` of zeros is a valid one.
        let mut record: INPUT_RECORD = unsafe { std::mem::zeroed() };
        // SAFETY: `record` has room for the one event asked for, and `read` is a valid out-pointer.
        done(unsafe { ReadConsoleInputW(stdin, &mut record, 1, &mut read) })?;
        if u32::from(record.EventType) == KEY_EVENT {
            // SAFETY: an event of this type has a key, and each value of its character is valid.
            let (down, unit) = unsafe {
                let key = record.Event.KeyEvent;
                (key.bKeyDown != 0, key.uChar.UnicodeChar)
            };
            stops |= down && unit == 0x03;
        }
    }
}

/// Sets the console's mode and drops what was typed and not read.
fn set_mode(mode: CONSOLE_MODE) -> io::Result<()> {
    let stdin = io::stdin().as_raw_handle();
    // SAFETY: the call takes no pointer.
    let set = done(unsafe { SetConsoleMode(stdin, mode) });
    // SAFETY: as above.
    let flushed = done(unsafe { FlushConsoleInputBuffer(stdin) });
    set.and(flushed)
}

/// Also for the terminal of Git Bash, a pipe to a program that shows what is typed.
/// [`Hidden::start`] refuses that one.
pub(crate) fn is_terminal() -> bool {
    io::stdin().is_terminal()
}

/// What a [`Hidden`] switches off.
const SHOWS: CONSOLE_MODE = ENABLE_ECHO_INPUT | ENABLE_LINE_INPUT | ENABLE_VIRTUAL_TERMINAL_INPUT;

/// The mode to put back while a [`Hidden`] lives. Changes of the mode take its lock.
static BEFORE: Mutex<Option<CONSOLE_MODE>> = Mutex::new(None);

fn before() -> MutexGuard<'static, Option<CONSOLE_MODE>> {
    BEFORE.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Ctrl-Break, or the window's end, ends the program without a drop.
unsafe extern "system" fn put_back(_event: u32) -> i32 {
    let before = before();
    if let Some(mode) = *before {
        let _ = set_mode(mode);
    }
    // The program ends in the next handler, the system's own. Nothing hides the console before.
    std::mem::forget(before);
    0
}

/// Shows nothing of what is typed until it is dropped, and takes each key as it is typed. There is
/// one at a time.
pub(crate) struct Hidden(());

impl Hidden {
    pub(crate) fn start() -> io::Result<Self> {
        let mut before = before();
        if before.is_some() {
            return Err(io::Error::other("another secret is being typed"));
        }
        let mode = mode().map_err(|_| {
            io::Error::other("this terminal is not a console. Use cmd or PowerShell, or winpty")
        })?;
        // SAFETY: `put_back` is a handler that lives as long as the program.
        if unsafe { SetConsoleCtrlHandler(Some(put_back), 1) } == 0 {
            return Err(io::Error::last_os_error());
        }
        *before = Some(mode);
        drop(before);
        // Dropped, and the mode put back, when it fails.
        let hidden = Self(());
        hidden.resume()?;
        Ok(hidden)
    }

    /// For a prompt. Ctrl-C comes as a character, and what was typed before is dropped: at the first
    /// prompt it did show, and later it is no answer.
    pub(crate) fn resume(&self) -> io::Result<()> {
        match *before() {
            Some(mode) => set_mode(mode & !SHOWS & !ENABLE_PROCESSED_INPUT),
            None => Ok(()),
        }
    }

    /// For the time after a prompt: Ctrl-C ends the program at once. What was typed and not read is
    /// dropped. Whether Ctrl-C was in it.
    pub(crate) fn pause(&self) -> io::Result<bool> {
        let before = before();
        if let Some(mode) = *before {
            let mode = (mode & !SHOWS) | ENABLE_PROCESSED_INPUT;
            // SAFETY: the call takes no pointer.
            done(unsafe { SetConsoleMode(io::stdin().as_raw_handle(), mode) })?;
        }
        drop_typed()
    }

    pub(crate) fn is_utf8(&self) -> bool {
        true
    }

    /// The keys of a console's own line input.
    pub(crate) fn key(&self, byte: u8) -> Key {
        match byte {
            b'\n' | b'\r' => Key::Enter,
            // Ctrl-C.
            0x03 => Key::Stop,
            // Ctrl-Z.
            0x1a => Key::End,
            0x08 => Key::Erase,
            // Ctrl-Backspace.
            0x7f => Key::EraseWord,
            // Esc.
            0x1b => Key::EraseLine,
            _ => Key::Other,
        }
    }
}

impl Drop for Hidden {
    fn drop(&mut self) {
        // What is left of a secret does not go to the shell.
        if let Some(mode) = before().take() {
            let _ = set_mode(mode);
        }
        // SAFETY: as in `start`.
        unsafe { SetConsoleCtrlHandler(Some(put_back), 0) };
    }
}
