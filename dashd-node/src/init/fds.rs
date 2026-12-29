//! The descriptor budget: Core's `-maxconnections` sizing against the raised limit, with the
//! descriptors of the node's RocksDB databases that Core's LevelDB does not hold (LevelDB maps its
//! table files and closes them; RocksDB reads them with `pread` and keeps directory handles).

use std::path::{Path, PathBuf};

use dash_args::ArgsManager;
use dashd_store::{DbSchema, MIN_TABLE_FILES, RocksConfig, directory_descriptors};

use super::consts::*;
use crate::{InitFailure, indexes};

/// A RocksDB database the node opens.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NodeDb {
    Chainstate,
    IsDb,
    QuorumDb,
    RecSigDb,
    #[cfg(feature = "dkg-runtime")]
    DkgDb,
    TxIndex,
    AddressIndex,
    TimestampIndex,
    SpentIndex,
    BlockFilter,
    CoinStats,
}

impl NodeDb {
    const COUNT: usize = NodeDb::CoinStats as usize + 1;

    /// Every database, in the order of init's opens.
    pub const ALL: [NodeDb; NodeDb::COUNT] = [
        Self::Chainstate,
        Self::IsDb,
        Self::QuorumDb,
        Self::RecSigDb,
        #[cfg(feature = "dkg-runtime")]
        Self::DkgDb,
        Self::TxIndex,
        Self::AddressIndex,
        Self::TimestampIndex,
        Self::SpentIndex,
        Self::BlockFilter,
        Self::CoinStats,
    ];

    /// Its directory in the network's data directory.
    pub fn dir(self, net_dir: &Path) -> PathBuf {
        match self {
            Self::Chainstate => net_dir.join(crate::chainstate::CHAINSTATE_DIR),
            Self::IsDb => net_dir.join(crate::instantsend::ISDB_DIR),
            Self::QuorumDb => net_dir.join(super::quorums::QUORUM_DB_DIR),
            Self::RecSigDb => net_dir.join(super::recsigs::RECSIG_DB_DIR),
            #[cfg(feature = "dkg-runtime")]
            Self::DkgDb => net_dir.join(super::quorums::DKG_DB_DIR),
            Self::TxIndex => indexes::txindex_dir(net_dir),
            Self::AddressIndex => indexes::addressindex_dir(net_dir),
            Self::TimestampIndex => indexes::timestampindex_dir(net_dir),
            Self::SpentIndex => indexes::spentindex_dir(net_dir),
            Self::BlockFilter => indexes::filter_index_dir(net_dir).join("db"),
            Self::CoinStats => indexes::coinstats_dir(net_dir).join("db"),
        }
    }

    pub fn schema(self) -> &'static DbSchema {
        match self {
            Self::Chainstate => &dashd_chainstate::store::CHAINSTATE_SCHEMA,
            Self::IsDb => &dashd_locks::is::db::SCHEMA,
            Self::QuorumDb => &dashd_quorums::QUORUMDB_SCHEMA,
            Self::RecSigDb => &dashd_quorums::RECSIGDB_SCHEMA,
            #[cfg(feature = "dkg-runtime")]
            Self::DkgDb => &dashd_quorums::DKGDB_SCHEMA,
            Self::TxIndex => &dashd_indexes::txindex::TXINDEX_DB,
            Self::AddressIndex => &dashd_indexes::addressindex_db::ADDRESSINDEX_DB,
            Self::TimestampIndex => &dashd_indexes::timestampindex::TIMESTAMPINDEX_DB,
            Self::SpentIndex => &dashd_indexes::spentindex::SPENTINDEX_DB,
            Self::BlockFilter => &dashd_indexes::blockfilter::data::BLOCKFILTER_DB,
            Self::CoinStats => &dashd_indexes::coinstats::data::COINSTATS_DB,
        }
    }

    /// The table files it keeps open given room. Core's LevelDB keeps up to `max_open_files` less
    /// its 10 other files in each table cache, at its default 1000 on 64-bit Unix (64, clipped to
    /// 74, on 32-bit); the node wants that 990 for the chainstate and its own 54 for the others.
    // Core: dbwrapper.cpp:89-111 at the pin; leveldb/db/db_impl.cc:41, :102, :122-125
    fn want(self) -> u32 {
        match self {
            Self::Chainstate => 990,
            _ => 54,
        }
    }
}

/// The databases the node opens with `args`: the chainstate first, then the others in the order
/// init opens them.
pub fn open_databases(args: &ArgsManager, filters: bool) -> Result<Vec<NodeDb>, InitFailure> {
    let mut dbs = vec![NodeDb::Chainstate, NodeDb::IsDb, NodeDb::QuorumDb, NodeDb::RecSigDb];
    #[cfg(feature = "dkg-runtime")]
    if crate::p2p::MasternodeRole::from_args(args).active()
        || args.get_bool_arg("-watchquorums", DEFAULT_WATCH_QUORUMS)?
    {
        dbs.push(NodeDb::DkgDb);
    }
    let indexes = [
        (NodeDb::TxIndex, args.get_bool_arg("-txindex", DEFAULT_TXINDEX)?),
        (NodeDb::AddressIndex, args.get_bool_arg("-addressindex", DEFAULT_ADDRESSINDEX)?),
        (NodeDb::TimestampIndex, args.get_bool_arg("-timestampindex", DEFAULT_TIMESTAMPINDEX)?),
        (NodeDb::SpentIndex, args.get_bool_arg("-spentindex", DEFAULT_SPENTINDEX)?),
        (NodeDb::BlockFilter, filters),
        (NodeDb::CoinStats, args.get_bool_arg("-coinstatsindex", DEFAULT_COINSTATSINDEX)?),
    ];
    dbs.extend(indexes.into_iter().filter_map(|(db, on)| on.then_some(db)));
    Ok(dbs)
}

/// Each open database's most open table files; `None` for one the budget does not cover.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TableFiles([Option<u32>; NodeDb::COUNT]);

impl TableFiles {
    pub fn get(&self, db: NodeDb) -> Option<u32> {
        self.0[db as usize]
    }
}

/// How one of the node's databases opens.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DbOpen {
    /// [`RocksConfig::table_files`].
    pub table_files: Option<u32>,
    /// `-forcecompactdb`, which Core reads in every `CDBWrapper`'s constructor.
    pub compact: bool,
}

impl DbOpen {
    /// The open of a database whose rows this start deletes after it, with `wipe`. Core deletes
    /// them before it opens, so its compaction never sees them.
    pub fn wiping(self, wipe: bool) -> DbOpen {
        DbOpen {
            compact: self.compact && !wipe,
            ..self
        }
    }

    /// [`RocksConfig`]'s defaults, opened this way, with two compactions at once at most: every
    /// database has its own threads, and only the chainstate's grow with the number of cores.
    pub fn config(self) -> RocksConfig {
        let default = RocksConfig::default();
        RocksConfig {
            table_files: self.table_files,
            compact_at_open: self.compact,
            max_background_jobs: default.max_background_jobs.min(3),
            ..default
        }
    }
}

/// How the node's databases open.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DbOpens {
    pub table_files: TableFiles,
    pub compact: bool,
}

impl DbOpens {
    pub fn get(&self, db: NodeDb) -> DbOpen {
        DbOpen {
            table_files: self.table_files.get(db),
            compact: self.compact,
        }
    }
}

/// What the budget settles: Core's `nFD` and `nMaxConnections`, and the databases' table files.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FdBudget {
    pub fd: i32,
    pub max_connections: i32,
    pub table_files: TableFiles,
}

/// Core's sizing, in Core's `int` arithmetic, with `dbs`' directory descriptors and table files.
/// The request adds what the databases want; the connections give way to their floors (each
/// database's directories and [`MIN_TABLE_FILES`]); the databases take what is left after the
/// connections, up to what they want, the chainstate first. `None` is Core's "Not enough file
/// descriptors available.": fewer than Core's minimum plus the floors.
///
/// `raise` is [`raise_file_descriptor_limit`](super::checks::raise_file_descriptor_limit);
/// `fd_setsize` is `FD_SETSIZE` where the node does not poll.
// Core: init.cpp:1323-1342 at the pin
pub fn size_budget(
    user_max_connections: i32,
    bind: i32,
    dbs: &[NodeDb],
    fd_setsize: Option<i32>,
    raise: impl FnOnce(i32) -> i32,
) -> Option<FdBudget> {
    let reserved = MIN_CORE_FILEDESCRIPTORS + MAX_ADDNODE_CONNECTIONS + NUM_FDS_MESSAGE_CAPTURE;
    let directories: i32 = dbs.iter().map(|db| directory_descriptors(db.schema()) as i32).sum();
    let floor = directories + MIN_TABLE_FILES as i32 * dbs.len() as i32;
    let want = directories + dbs.iter().map(|db| db.want() as i32).sum::<i32>();
    let mut max_connections = user_max_connections.max(0);
    let fd = raise(max_connections.wrapping_add(reserved).wrapping_add(bind).wrapping_add(want));
    let fd_max = fd_setsize.unwrap_or(fd);
    max_connections = max_connections
        .min(fd_max.wrapping_sub(bind).wrapping_sub(reserved).wrapping_sub(floor))
        .max(0);
    if fd < MIN_CORE_FILEDESCRIPTORS + floor {
        return None;
    }
    max_connections = max_connections.min(fd - reserved - floor).max(0);
    let mut extra = (fd - max_connections - reserved - bind - floor).max(0) as u32;
    let mut table_files = TableFiles::default();
    for &db in dbs {
        let more = extra.min(db.want() - MIN_TABLE_FILES);
        extra -= more;
        table_files.0[db as usize] = Some(MIN_TABLE_FILES + more);
    }
    Some(FdBudget {
        fd,
        max_connections,
        table_files,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_database_merges_with_two_threads_at_most() {
        let jobs = DbOpen::default().config().max_background_jobs;
        assert_eq!(jobs, RocksConfig::default().max_background_jobs.min(3));
    }

    /// Core's `RaiseFileDescriptorLimit` for a soft and a hard limit.
    // Core: util/fs_helpers.cpp:220-242 at the pin
    fn raise(soft: i32, hard: i32) -> impl FnOnce(i32) -> i32 {
        move |min_fd| {
            if soft < min_fd {
                min_fd.min(hard)
            } else {
                soft
            }
        }
    }

    /// Core's `nMaxConnections`, or `None` for its "Not enough file descriptors available.".
    // Core: init.cpp:1323-1342 at the pin
    fn core_connections(
        user: i32,
        bind: i32,
        fd_setsize: Option<i32>,
        raise: impl FnOnce(i32) -> i32,
    ) -> Option<i32> {
        let reserved = MIN_CORE_FILEDESCRIPTORS + MAX_ADDNODE_CONNECTIONS + NUM_FDS_MESSAGE_CAPTURE;
        let mut max = user.max(0);
        let fd = raise(max + reserved + bind);
        max = max.min(fd_setsize.unwrap_or(fd) - bind - reserved).max(0);
        if fd < MIN_CORE_FILEDESCRIPTORS {
            return None;
        }
        Some(max.min(fd - reserved))
    }

    const PLAIN: &[NodeDb] =
        &[NodeDb::Chainstate, NodeDb::IsDb, NodeDb::QuorumDb, NodeDb::RecSigDb, NodeDb::TxIndex];

    /// The tests with it have the numbers of Unix: Windows has no limit to raise.
    #[cfg(unix)]
    fn shares(budget: &FdBudget, dbs: &[NodeDb]) -> Vec<u32> {
        dbs.iter().map(|&db| budget.table_files.get(db).unwrap()).collect()
    }

    #[cfg(unix)]
    #[test]
    fn a_low_limit_gives_connections_to_the_floors() {
        let budget = size_budget(125, 1, PLAIN, None, raise(300, 300)).unwrap();
        assert_eq!((budget.fd, budget.max_connections), (300, 61));
        assert_eq!(shares(&budget, PLAIN), [10; 5]);
        assert_eq!(core_connections(125, 1, None, raise(300, 300)), Some(125));
    }

    #[cfg(unix)]
    #[test]
    fn a_raised_limit_gives_every_database_its_want() {
        let budget = size_budget(125, 1, PLAIN, None, raise(1024, 524288)).unwrap();
        assert_eq!((budget.fd, budget.max_connections), (1520, 125));
        assert_eq!(shares(&budget, PLAIN), [990, 54, 54, 54, 54]);
        let budget = size_budget(125, 1, PLAIN, None, raise(1400, 1400)).unwrap();
        assert_eq!((budget.fd, budget.max_connections), (1400, 125));
        assert_eq!(shares(&budget, PLAIN), [990, 54, 22, 10, 10]);
        assert_eq!(budget.table_files.get(NodeDb::CoinStats), None);
    }

    #[cfg(unix)]
    #[test]
    fn under_the_floors_is_core_s_error() {
        assert_eq!(size_budget(125, 1, PLAIN, None, raise(228, 228)), None);
        assert_eq!(core_connections(125, 1, None, raise(228, 228)), Some(68));
        for (user, fd) in [(0, 229), (125, 229), (125, 237), (0, 238), (125, 239)] {
            let budget = size_budget(user, 1, PLAIN, None, raise(fd, fd)).unwrap();
            assert_eq!((budget.fd, budget.max_connections), (fd, 0), "{user} {fd}");
            assert_eq!(shares(&budget, PLAIN), [10; 5], "{user} {fd}");
        }
        let budget = size_budget(125, 1, PLAIN, None, raise(240, 240)).unwrap();
        assert_eq!((budget.max_connections, shares(&budget, PLAIN)), (1, vec![10; 5]));
    }

    /// The DKG database counts only where the node opens it: an active masternode (a non-empty
    /// `-masternodeblsprivkey`) or `-watchquorums`.
    #[cfg(feature = "dkg-runtime")]
    #[test]
    fn the_dkg_database_counts_only_where_it_opens() {
        let key = format!("-masternodeblsprivkey={}", "11".repeat(32));
        for (argv, dkg) in [
            (&[][..], false),
            (&["-masternodeblsprivkey="][..], false),
            (&["-masternodeblsprivkey=", "-watchquorums=1"][..], true),
            (&["-watchquorums=1"][..], true),
            (&[key.as_str()][..], true),
        ] {
            let dbs = open_databases(&crate::init::test_args(argv), false).unwrap();
            assert_eq!(dbs.contains(&NodeDb::DkgDb), dkg, "{argv:?}");
        }
    }

    /// Never more connections than Core, and never fewer than none; a refusal only under Core's
    /// minimum plus the floors; Core's count wherever the node polls and the limit covers the
    /// request; and, where the floors fit beside Core's reserve, the connections, the reserve and
    /// the databases within the limit, less the `bind` that Core's last clip leaves out.
    #[test]
    fn connections_never_above_core_s() {
        let all = [
            NodeDb::Chainstate,
            NodeDb::IsDb,
            NodeDb::QuorumDb,
            NodeDb::RecSigDb,
            #[cfg(feature = "dkg-runtime")]
            NodeDb::DkgDb,
            NodeDb::TxIndex,
            NodeDb::AddressIndex,
            NodeDb::TimestampIndex,
            NodeDb::SpentIndex,
            NodeDb::BlockFilter,
            NodeDb::CoinStats,
        ];
        let reserved = MIN_CORE_FILEDESCRIPTORS + MAX_ADDNODE_CONNECTIONS + NUM_FDS_MESSAGE_CAPTURE;
        let mut rows = 0;
        for dbs in [PLAIN, &all[..]] {
            let directories = |db: NodeDb| directory_descriptors(db.schema()) as i32;
            let floors: i32 = dbs.iter().map(|&db| 10 + directories(db)).sum();
            let want: i32 = dbs.iter().map(|&db| db.want() as i32 + directories(db)).sum();
            let in_use = |budget: &FdBudget| -> i32 {
                dbs.iter()
                    .map(|&db| budget.table_files.get(db).unwrap() as i32 + directories(db))
                    .sum()
            };
            for fd_setsize in [None, Some(1024)] {
                for user in [-5, 0, 8, 125, 1000, 10000] {
                    for bind in [1, 3] {
                        let request = user.max(0) + reserved + bind + want;
                        let check = |soft: i32, hard: i32| {
                            let case = format!("{fd_setsize:?} {user} {bind} {soft} {hard}");
                            let fd = raise(soft, hard)(request);
                            let core = core_connections(user, bind, fd_setsize, raise(soft, hard));
                            let Some(ours) =
                                size_budget(user, bind, dbs, fd_setsize, raise(soft, hard))
                            else {
                                assert!(fd < MIN_CORE_FILEDESCRIPTORS + floors, "{case}: refused");
                                return;
                            };
                            assert_eq!(ours.fd, fd, "{case}");
                            assert!(ours.max_connections >= 0, "{case}");
                            let core = core.expect("Core starts wherever rdashd does");
                            assert!(ours.max_connections <= core, "{case}");
                            if fd_setsize.is_none() && fd >= request {
                                assert_eq!(ours.max_connections, core, "{case}");
                            }
                            if fd >= reserved + bind + floors {
                                let used = ours.max_connections + reserved + bind + in_use(&ours);
                                assert!(used <= fd + bind, "{case}: {used} > {fd}");
                            }
                        };
                        for soft in [64, 150, 256, 300, 1024, 4096] {
                            for hard in [soft, 2048, 524288] {
                                check(soft, hard);
                                rows += 1;
                            }
                        }
                        for limit in [request - 1, request, request + 1] {
                            check(limit, limit);
                            rows += 1;
                        }
                    }
                }
            }
        }
        assert_eq!(rows, 2 * 2 * 6 * 2 * (6 * 3 + 3));
    }
}
