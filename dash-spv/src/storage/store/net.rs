//! SB16's `NetStore` rows: dash-p2p's images as rows, never files (rule f). `peers.dat` and
//! `anchors.dat` live in the `peers` table, `banlist.json` in `bans`, each keyed by its file name,
//! and each image's backup by that name with `.bak` appended. The bytes are dash-p2p's, unchanged.

use std::sync::Arc;

use dash_kv::{Cf, Commit, KvBatch, KvEngine, KvRead};
use dash_p2p::NetBlob;

use super::hdr::io::HdrIo;
use super::{kv, Result, Store};

const PEERS: Cf = Cf::new(16);
const BANS: Cf = Cf::new(17);

/// One write of the bridge's queue.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum NetWrite {
    Save(NetBlob, Arc<[u8]>),
    Remove(NetBlob),
    /// Moves the image to its backup row; with no image, nothing changes.
    Backup(NetBlob),
}

impl NetWrite {
    pub(crate) fn blob(&self) -> NetBlob {
        match self {
            Self::Save(b, _) | Self::Remove(b) | Self::Backup(b) => *b,
        }
    }
}

fn row(blob: NetBlob, backup: bool) -> (Cf, Vec<u8>) {
    let cf = match blob {
        NetBlob::Bans => BANS,
        NetBlob::Peers | NetBlob::Anchors => PEERS,
    };
    let suffix: &[u8] = if backup {
        b".bak"
    } else {
        b""
    };
    (cf, [blob.file_name().as_bytes(), suffix].concat())
}

impl<E: KvEngine, F: HdrIo> Store<E, F> {
    /// Commits `w` as one Durable batch under the writer mutex and the lease, outside every raise
    /// and lowering. It names no height and no locator. The database is created if absent (D4);
    /// a failed write poisons the writer (D18).
    pub(crate) fn commit_net(&self, w: &NetWrite) -> Result<()> {
        let mut hw = self.hw();
        self.halted()?;
        let db = self.db_create(&mut hw)?;
        let mut lease = self.lease();
        let (cf, key) = row(w.blob(), false);
        let mut b = db.batch();
        match w {
            NetWrite::Save(_, bytes) => b.put(cf, &key, bytes),
            NetWrite::Remove(_) => b.delete(cf, &key),
            NetWrite::Backup(blob) => {
                if let Some(image) = kv(db.get(cf, &key))? {
                    b.put(cf, &row(*blob, true).1, &image);
                    b.delete(cf, &key);
                }
            }
        }
        let _fence = self.fence();
        #[cfg(feature = "__fault-hooks")]
        crate::fault_hooks::reach_store_write(crate::fault_hooks::Fault::NetWrite);
        hw.poison(self.commit(&mut lease, b, Commit::Durable))
    }

    /// The stored image of `blob` (its backup with `backup`).
    pub(crate) fn net_read(&self, blob: NetBlob, backup: bool) -> Result<Option<Vec<u8>>> {
        let Some(db) = self.db() else {
            return Ok(None);
        };
        let (cf, key) = row(blob, backup);
        kv(db.get(cf, &key))
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use dash_kv::MemoryEngine;

    use super::*;
    use crate::storage::store::hdr::io::OsIo;
    use crate::storage::store::{lazy, Layout};

    pub(crate) fn mem_store(dir: &tempfile::TempDir) -> Store<MemoryEngine> {
        Store::open(Layout {
            storage: dir.path().to_path_buf(),
            opener: Box::new(lazy::MemOpener),
            io: Arc::new(OsIo::default()),
            per: 8,
        })
        .unwrap()
    }

    fn save(blob: NetBlob, bytes: &[u8]) -> NetWrite {
        NetWrite::Save(blob, bytes.into())
    }

    fn images(s: &Store<MemoryEngine>) -> Vec<Option<Vec<u8>>> {
        [NetBlob::Peers, NetBlob::Anchors, NetBlob::Bans]
            .into_iter()
            .flat_map(|b| [false, true].map(|backup| s.net_read(b, backup).unwrap()))
            .collect()
    }

    #[test]
    fn rows_follow_the_image_model() {
        let dir = tempfile::tempdir().unwrap();
        let s = mem_store(&dir);
        assert_eq!(s.net_read(NetBlob::Peers, false).unwrap(), None);
        s.commit_net(&NetWrite::Backup(NetBlob::Peers)).unwrap();
        s.commit_net(&save(NetBlob::Peers, b"a")).unwrap();
        s.commit_net(&save(NetBlob::Anchors, b"x")).unwrap();
        s.commit_net(&NetWrite::Backup(NetBlob::Peers)).unwrap();
        s.commit_net(&save(NetBlob::Peers, b"b")).unwrap();
        s.commit_net(&NetWrite::Remove(NetBlob::Anchors)).unwrap();
        s.commit_net(&NetWrite::Remove(NetBlob::Anchors)).unwrap();
        s.commit_net(&save(NetBlob::Bans, b"{}")).unwrap();
        let want: Vec<Option<Vec<u8>>> =
            vec![Some(b"b".to_vec()), Some(b"a".to_vec()), None, None, Some(b"{}".to_vec()), None];
        assert_eq!(images(&s), want);
        s.commit_net(&NetWrite::Backup(NetBlob::Anchors)).unwrap();
        assert_eq!(images(&s), want, "a backup of no image changes nothing");
    }

    #[test]
    fn a_failed_net_write_poisons_the_writer() {
        let dir = tempfile::tempdir().unwrap();
        let s = mem_store(&dir);
        s.commit_net(&save(NetBlob::Peers, b"a")).unwrap();
        s.fail_next_write();
        assert!(matches!(
            s.commit_net(&save(NetBlob::Peers, b"b")),
            Err(super::super::Error::Kv(_))
        ));
        assert!(matches!(
            s.commit_net(&save(NetBlob::Bans, b"c")),
            Err(super::super::Error::Poisoned(_))
        ));
        assert!(s.raise().is_err(), "the header writer refuses too");
        assert_eq!(s.net_read(NetBlob::Peers, false).unwrap(), Some(b"a".to_vec()));
    }

    /// PLAN-r0: a user resync forgets AddrMan and bans, `clear_all` deleting every net row.
    #[test]
    fn clear_all_deletes_the_peers_and_bans_rows() {
        let dir = tempfile::tempdir().unwrap();
        let s = mem_store(&dir);
        for blob in [NetBlob::Peers, NetBlob::Anchors, NetBlob::Bans] {
            s.commit_net(&save(blob, b"old")).unwrap();
            s.commit_net(&NetWrite::Backup(blob)).unwrap();
            s.commit_net(&save(blob, b"new")).unwrap();
        }
        assert!(images(&s).iter().all(Option::is_some));
        s.clear_all().unwrap();
        assert_eq!(images(&s), vec![None; 6]);
    }

    #[test]
    fn net_column_families_match_the_schema() {
        use crate::storage::store::schema::SPV_SCHEMA;
        assert_eq!(SPV_SCHEMA.cf("peers"), Some(PEERS));
        assert_eq!(SPV_SCHEMA.cf("bans"), Some(BANS));
    }
}
