//! A Unix's terminal.

use std::io::Read;
use std::ptr::null_mut;
use std::sync::atomic::{AtomicPtr, Ordering};

use rustix::stdio::stdin;
use rustix::termios::{
    InputModes, LocalModes, OptionalActions, SpecialCodeIndex, Termios, tcgetattr, tcsetattr,
};
use zeroize::Zeroizing;

use super::Key;

/// Standard input without the buffer of [`std::io::stdin`], which is never cleared.
#[derive(Default)]
pub struct Stdin;

impl Read for Stdin {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        Ok(rustix::io::read(stdin(), buf)?)
    }
}

pub(crate) fn is_terminal() -> bool {
    rustix::termios::isatty(stdin())
}

/// The signals that end the program and that a terminal, a user or the program itself sends.
const SIGNALS: [libc::c_int; 5] =
    [libc::SIGHUP, libc::SIGINT, libc::SIGQUIT, libc::SIGTERM, libc::SIGABRT];

/// The modes to put back while a [`Hidden`] lives.
static BEFORE: AtomicPtr<Termios> = AtomicPtr::new(null_mut());

/// A signal of [`SIGNALS`] ends the program without a drop.
extern "C" fn put_back(signal: libc::c_int) {
    // SAFETY: what is stored there is never freed.
    if let Some(before) = unsafe { BEFORE.load(Ordering::Acquire).as_ref() } {
        // POSIX allows the call in a handler.
        let _ = tcsetattr(stdin(), OptionalActions::Flush, before);
    }
    // SAFETY: the signal has its default action again (`SA_RESETHAND`), which ends the program once
    // this function returns.
    unsafe { libc::raise(signal) };
}

/// Sets [`put_back`] for `signal`, and gives what it did before.
fn handle(signal: libc::c_int) -> std::io::Result<libc::sigaction> {
    // SAFETY: a `sigaction` of zeros is a valid one, and each pointer is to a live value. The handler
    // only calls what POSIX allows in one.
    unsafe {
        let mut before: libc::sigaction = std::mem::zeroed();
        if libc::sigaction(signal, std::ptr::null(), &mut before) != 0 {
            return Err(std::io::Error::last_os_error());
        }
        // As under `nohup`.
        if before.sa_sigaction == libc::SIG_IGN {
            return Ok(before);
        }
        let mut action: libc::sigaction = std::mem::zeroed();
        action.sa_sigaction = put_back as extern "C" fn(libc::c_int) as libc::sighandler_t;
        action.sa_flags = libc::SA_RESETHAND;
        libc::sigemptyset(&mut action.sa_mask);
        for other in SIGNALS {
            libc::sigaddset(&mut action.sa_mask, other);
        }
        // It would stop a program that is no longer in the foreground when it sets the modes.
        libc::sigaddset(&mut action.sa_mask, libc::SIGTTOU);
        match libc::sigaction(signal, &action, null_mut()) {
            0 => Ok(before),
            _ => Err(std::io::Error::last_os_error()),
        }
    }
}

/// Shows nothing of what is typed until it is dropped, and takes each key as it is typed. There is
/// one at a time.
pub(crate) struct Hidden {
    before: Termios,
    actions: Vec<(libc::c_int, libc::sigaction)>,
}

impl Hidden {
    pub(crate) fn start() -> std::io::Result<Self> {
        let before = tcgetattr(stdin())?;
        BEFORE.store(Box::into_raw(Box::new(before.clone())), Ordering::Release);
        let mut hidden = Self {
            before,
            actions: Vec::new(),
        };
        for signal in SIGNALS {
            hidden.actions.push((signal, handle(signal)?));
        }
        hidden.resume()?;
        Ok(hidden)
    }

    fn modes(&self) -> Termios {
        let mut modes = self.before.clone();
        modes.local_modes -=
            LocalModes::ECHO | LocalModes::ECHONL | LocalModes::ICANON | LocalModes::IEXTEN;
        modes.special_codes[SpecialCodeIndex::VMIN] = 1;
        modes.special_codes[SpecialCodeIndex::VTIME] = 0;
        modes
    }

    /// For a prompt. The keys that stop the program or suspend it come as bytes, and what was typed
    /// before is dropped: at the first prompt it did show, and later it is no answer.
    pub(crate) fn resume(&self) -> std::io::Result<()> {
        let mut modes = self.modes();
        modes.local_modes -= LocalModes::ISIG;
        // Else the terminal would keep Ctrl-S and Ctrl-Q for itself.
        modes.input_modes -= InputModes::IXON;
        Ok(tcsetattr(stdin(), OptionalActions::Flush, &modes)?)
    }

    /// For the time after a prompt: the keys that stop the program do so at once. What was typed and
    /// not read is dropped. Whether such a key was in it.
    pub(crate) fn pause(&self) -> std::io::Result<bool> {
        let mut modes = self.modes();
        // The shell would find the terminal as it is now.
        modes.special_codes[SpecialCodeIndex::VSUSP] = libc::_POSIX_VDISABLE;
        tcsetattr(stdin(), OptionalActions::Now, &modes)?;
        let mut stops = false;
        let mut byte = Zeroizing::new([0u8]);
        while rustix::io::ioctl_fionread(stdin())? > 0 && Stdin.read(&mut *byte)? > 0 {
            stops |= matches!(self.key(byte[0]), Key::Stop);
        }
        Ok(stops)
    }

    #[cfg(any(target_os = "linux", target_os = "android", target_vendor = "apple"))]
    pub(crate) fn is_utf8(&self) -> bool {
        self.before.input_modes.contains(InputModes::IUTF8)
    }

    #[cfg(not(any(target_os = "linux", target_os = "android", target_vendor = "apple")))]
    pub(crate) fn is_utf8(&self) -> bool {
        true
    }

    pub(crate) fn key(&self, byte: u8) -> Key {
        use rustix::termios::SpecialCodeIndex as Code;
        const KEYS: [(Code, Key); 7] = [
            (Code::VINTR, Key::Stop),
            (Code::VQUIT, Key::Stop),
            (Code::VSUSP, Key::Stop),
            (Code::VEOF, Key::End),
            (Code::VERASE, Key::Erase),
            (Code::VWERASE, Key::EraseWord),
            (Code::VKILL, Key::EraseLine),
        ];
        let known = KEYS
            .into_iter()
            // A key that is not set has this code.
            .filter(|_| byte != libc::_POSIX_VDISABLE)
            .find(|(code, _)| self.before.special_codes[*code] == byte);
        match (byte, known) {
            (b'\n' | b'\r', _) => Key::Enter,
            (_, Some((_, key))) => key,
            // Ctrl-V is one of them, and pastes nothing here. Unseen, it would be the secret.
            (b'\t', _) => Key::Other,
            _ if byte.is_ascii_control() => Key::Control,
            _ => Key::Other,
        }
    }
}

impl Drop for Hidden {
    fn drop(&mut self) {
        // What is left of a secret does not go to the shell.
        let _ = tcsetattr(stdin(), OptionalActions::Flush, &self.before);
        for (signal, before) in &self.actions {
            // SAFETY: `before` is what the same call gave for this signal.
            unsafe { libc::sigaction(*signal, before, null_mut()) };
        }
        BEFORE.store(null_mut(), Ordering::Release);
    }
}
