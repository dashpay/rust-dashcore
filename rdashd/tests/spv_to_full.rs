//! One data directory in both modes (SB18 S5): a full node never opens the SPV store, and `-spv`
//! never opens a file of the full node's databases.
#![cfg(target_os = "linux")]

mod common;

use std::ffi::{CString, OsString};
use std::fs::File;
use std::io::Read as _;
use std::os::fd::{AsRawFd as _, FromRawFd as _};
use std::os::unix::ffi::{OsStrExt as _, OsStringExt as _};
use std::path::{Path, PathBuf};

use common::spv::*;
use common::*;

const BLOCKS: u32 = 120;

/// An inotify watch: every use of a watched directory or of a file in it, except a `stat`.
struct Watch {
    queue: File,
    dirs: Vec<(i32, PathBuf)>,
}

impl Watch {
    fn new() -> Watch {
        // SAFETY: a plain system call; the descriptor is checked and owned by the `File`.
        let fd = unsafe { libc::inotify_init1(libc::IN_NONBLOCK | libc::IN_CLOEXEC) };
        assert!(fd >= 0, "{}", std::io::Error::last_os_error());
        Watch {
            // SAFETY: `fd` is open and nothing else owns it.
            queue: unsafe { File::from_raw_fd(fd) },
            dirs: Vec::new(),
        }
    }

    fn dir(&mut self, dir: &Path) {
        let path = CString::new(dir.as_os_str().as_bytes()).unwrap();
        let mask = libc::IN_ALL_EVENTS | libc::IN_ONLYDIR;
        // SAFETY: the queue is an inotify descriptor and `path` ends in a NUL.
        let wd = unsafe { libc::inotify_add_watch(self.queue.as_raw_fd(), path.as_ptr(), mask) };
        assert!(wd >= 0, "{}: {}", dir.display(), std::io::Error::last_os_error());
        self.dirs.push((wd, dir.to_owned()));
    }

    /// `dir` and every directory under it.
    fn all_under(&mut self, dir: &Path) {
        let below: Vec<PathBuf> =
            tree(dir).into_iter().filter(|(_, (len, _))| len.is_none()).map(|(p, _)| p).collect();
        for d in std::iter::once(dir.to_owned()).chain(below) {
            self.dir(&d);
        }
    }

    /// The paths used since the last call, each with its event mask.
    fn used(&mut self) -> Vec<(PathBuf, u32)> {
        const HEADER: usize = std::mem::size_of::<libc::inotify_event>();
        let mut used = Vec::new();
        let mut buf = vec![0; 1 << 16];
        loop {
            let n = match self.queue.read(&mut buf) {
                Ok(n) => n,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => return used,
                Err(e) => panic!("{e}"),
            };
            let mut at = 0;
            while at < n {
                let word = |i: usize| buf[at + i * 4..][..4].try_into().unwrap();
                let (wd, mask) = (i32::from_ne_bytes(word(0)), u32::from_ne_bytes(word(1)));
                assert_eq!(mask & libc::IN_Q_OVERFLOW, 0, "lost events");
                let len = u32::from_ne_bytes(word(3)) as usize;
                let name = buf[at + HEADER..][..len].split(|b| *b == 0).next().unwrap();
                let dir = &self.dirs.iter().find(|(d, _)| *d == wd).expect("a watched directory").1;
                used.push((dir.join(OsString::from_vec(name.to_vec())), mask));
                at += HEADER + len;
            }
        }
    }
}

/// How often `line` is in `log` from byte `from` on.
fn count(log: &Path, from: usize, line: &str) -> usize {
    read(log)[from..].matches(line).count()
}

/// `-spv`, a full node, `-spv` again: each says once that it leaves the other's data alone, does
/// so, and has the peer's chain in a store of its own.
#[test]
fn each_mode_leaves_the_other_s_store_alone() {
    let home = RetainedHome::new("spv-to-full-");
    let datadir = home.path().join("dd");
    private_dir(&datadir);
    let mut server = filter_server(&home, BLOCKS);
    let connect = connect(&server);
    let (net, log) = (net(&datadir), debug_log(&datadir));
    let (store, lock) = (net.join("spv"), net.join("spv.lock"));
    let height = i64::from(BLOCKS);
    let found_store = format!(
        "Found an SPV store at {}; full mode does not use it. Delete it to reclaim space.\n",
        store.display()
    );
    let found_chainstate = format!(
        "Found a full node's chainstate at {}; -spv does not use it.\n",
        net.join("chainstate").display()
    );

    let node = spawn_until_loaded(spv(home.path(), &datadir, &[&connect]), log.clone());
    wait_synced(&log, 0, height);
    node.stop_ok(libc::SIGTERM);
    assert!(!net.join("chainstate").exists());
    assert_eq!(count(&log, 0, "Found a"), 0);

    let (spv_files, from) = (tree(&store), end(&log));
    assert!(!spv_files.is_empty());
    let (mut inside, mut beside) = (Watch::new(), Watch::new());
    inside.all_under(&store);
    beside.dir(&net);
    let node = RpcNode::start(home.path(), &datadir, &[&connect]);
    let at_tip = format!(r#""blocks":{height},"headers":{height},"#);
    wait_until("the full node's sync", || {
        node.call("getblockchaininfo", "[]").result().contains(&at_tip)
    });
    let genesis_child = format!(r#"["{}"]"#, server.block_hash(1));
    assert!(node.call("getblockheader", &genesis_child).result().contains(r#""height":1,"#));
    node.stop();
    assert_eq!(count(&log, from, &found_store), 1);
    assert_eq!(inside.used(), []);
    let beside = beside.used();
    assert!(beside.iter().any(|(path, _)| *path == net.join("chainstate")), "{beside:?}");
    assert!(!beside.iter().any(|(path, _)| *path == store || *path == lock), "{beside:?}");
    assert_eq!(tree(&store), spv_files);
    // The watch sees a store that is read.
    let file = spv_files.iter().find(|(_, (len, _))| len.is_some()).expect("a file").0;
    File::open(file).unwrap();
    assert!(inside.used().iter().any(|(path, mask)| path == file && mask & libc::IN_OPEN != 0));

    let full: Vec<PathBuf> = std::fs::read_dir(&net)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|path| path.is_dir() && !path.ends_with("spv") && !path.ends_with("wallets"))
        .collect();
    for name in ["blocks", "chainstate"] {
        assert!(full.contains(&net.join(name)), "{full:?}");
    }
    let files: Vec<_> = full.iter().map(|dir| tree(dir)).collect();
    let mut inside = Watch::new();
    full.iter().for_each(|dir| inside.all_under(dir));
    let from = end(&log);
    server.generate(3);
    let node = spawn_until_loaded(spv(home.path(), &datadir, &[&connect]), log.clone());
    wait_synced(&log, from, height + 3);
    node.stop_ok(libc::SIGTERM);
    assert_eq!(count(&log, from, &found_chainstate), 1);
    // The check for a Dash Core data directory lists directories here, and opens no file.
    let listing = libc::IN_OPEN | libc::IN_ACCESS | libc::IN_CLOSE_NOWRITE;
    let listed = |mask: u32| mask & libc::IN_ISDIR != 0 && mask & !libc::IN_ISDIR & !listing == 0;
    let used: Vec<_> = inside.used().into_iter().filter(|(_, mask)| !listed(*mask)).collect();
    assert_eq!(used, []);
    assert_eq!(full.iter().map(|dir| tree(dir)).collect::<Vec<_>>(), files);
    server.stop();
}
