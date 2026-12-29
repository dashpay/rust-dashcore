use super::ProofMemos;
use super::memo::{Memo, memoized};

fn key(n: u8) -> [u8; 32] {
    [n; 32]
}

// Core: v24.0.7 src/unordered_lru_cache.h:42-125, as ProofCache instantiates it
#[test]
fn past_its_bound_a_table_keeps_the_most_recently_used() {
    let memo = Memo::new(16);
    for n in 0..18 {
        memo.insert(key(n), n);
    }
    assert_eq!(memo.len(), 18, "16 and an eighth");
    assert_eq!(memo.get(&key(0)), Some(0));
    memo.insert(key(1), 101);
    assert_eq!(memo.len(), 18, "an overwrite adds nothing");
    assert_eq!(memo.get(&key(99)), None);
    memo.insert(key(18), 18);
    assert_eq!(memo.len(), 16);
    for gone in [2, 3, 4] {
        assert_eq!(memo.get(&key(gone)), None, "{gone}");
    }
    assert_eq!(memo.get(&key(0)), Some(0));
    assert_eq!(memo.get(&key(1)), Some(101));
    for kept in 5..=18 {
        assert_eq!(memo.get(&key(kept)), Some(kept));
    }
}

#[test]
fn a_failure_is_not_kept() {
    let memos = ProofMemos::default();
    let read = |value| memoized(Some(&memos), |m| &m.signers, || key(1), || value);
    assert_eq!(read(Err("no block")), Err("no block"));
    assert_eq!(read(Ok(key(2))), Ok(key(2)));
    assert_eq!(read(Err("no block")), Ok(key(2)));
    assert_eq!(memoized(None, |m| &m.signers, || key(1), || Err(())), Err(()));
}
