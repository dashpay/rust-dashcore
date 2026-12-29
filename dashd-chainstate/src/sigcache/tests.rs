use dash_consensus::hash::sha256;
use dash_consensus::script::{PubKeyRef, ScriptFlags, SigVerifier, verify_lax};
use secp256k1::{Message, PublicKey, SecretKey};

use super::*;

const NONCE: [u8; 32] = [0x5a; 32];

/// Core's entry: `SHA256(nonce ‖ nonce ‖ parts…)`.
fn reference_entry(parts: &[&[u8]]) -> CacheEntry {
    let mut preimage = [NONCE, NONCE].concat();
    for part in parts {
        preimage.extend_from_slice(part);
    }
    let digest = sha256(&preimage);
    CacheEntry(digest)
}

/// A made-up entry for the one-bucket tests.
fn e(k: u64) -> CacheEntry {
    let mut key = [0; 32];
    key[..8].copy_from_slice(&k.to_le_bytes());
    CacheEntry(key)
}

#[test]
fn sizes_follow_apply_args_man_options() {
    let half = DEFAULT_MAX_SIG_CACHE_BYTES / 2;
    assert_eq!(
        CacheSizes::from_max_sig_cache_size(None),
        CacheSizes {
            signature_cache_bytes: half,
            script_execution_cache_bytes: half
        }
    );
    let each = |mib| CacheSizes::from_max_sig_cache_size(Some(mib)).signature_cache_bytes;
    assert_eq!(each(32), half);
    // The functional framework's -maxsigcachesize=1.
    assert_eq!(each(1), 512 << 10);
    assert_eq!(each(0), 0);
    assert_eq!(each(-7), 0);
    let upper = i64::MAX / (1 << 20);
    assert_eq!(each(i64::MAX), usize::try_from(upper * (1 << 20) / 2).unwrap());
    let sizes = CacheSizes::from_max_sig_cache_size(Some(3));
    assert_eq!(sizes.signature_cache_bytes, sizes.script_execution_cache_bytes);
    assert_eq!(sizes.signature_cache_bytes, 3 << 19);
}

#[test]
fn oversized_caches_are_refused_where_core_refuses_them() {
    // Core's setup_bytes refuses more than u32::MAX elements of 32 bytes, before allocating.
    let refused = (u32::MAX as usize + 1) * CORE_ELEMENT_BYTES;
    assert_eq!(
        SigCache::with_nonce(refused, NONCE).unwrap_err(),
        CacheError::TooLarge {
            bytes: refused
        }
    );
    let huge = CacheSizes::from_max_sig_cache_size(Some(i64::MAX));
    assert!(matches!(
        ScriptExecCache::with_nonce(huge.script_execution_cache_bytes, NONCE),
        Err(CacheError::TooLarge { .. })
    ));
}

#[test]
fn capacity_matches_cores_at_the_same_budget() {
    let default = SigCache::with_nonce(DEFAULT_MAX_SIG_CACHE_BYTES / 2, NONCE).unwrap();
    let core = DEFAULT_MAX_SIG_CACHE_BYTES / 2 / CORE_ELEMENT_BYTES;
    assert_eq!(default.cache().shards.len(), MAX_SHARDS);
    // 8 entries of 32 bytes and 3 bytes of state per bucket, less the rounding to whole shards.
    assert!(default.cache().capacity() * 100 >= core * 98, "{}", default.cache().capacity());
    assert!(default.cache().table_bytes() <= DEFAULT_MAX_SIG_CACHE_BYTES / 2);
    // Core's floor is 2 elements; ours is one bucket.
    let empty = SigCache::with_nonce(0, NONCE).unwrap();
    assert_eq!(empty.cache().capacity(), WAYS);
    let small = SigCache::with_nonce(512 << 10, NONCE).unwrap();
    // A small table loses up to 63 buckets to the rounding to 64 shards.
    assert!(small.cache().capacity() * 100 >= (512 << 10) / CORE_ELEMENT_BYTES * 96);
}

#[test]
fn entries_are_cores_salted_hashes() {
    let sig = SigCache::with_nonce(1 << 16, NONCE).unwrap();
    let (sighash, pubkey, der) = ([7; 32], [2; 33], [0x30; 70]);
    assert_eq!(sig.entry(&sighash, &pubkey, &der), reference_entry(&[&sighash, &pubkey, &der]));
    let exec = ScriptExecCache::with_nonce(1 << 16, NONCE).unwrap();
    let txid = [9; 32];
    let flags = ScriptFlags::from_bits(0x0001_4dcf);
    assert_eq!(exec.entry(&txid, flags), reference_entry(&[&txid, &0x0001_4dcfu32.to_le_bytes()]));
    // Another salt gives other entries.
    let other = ScriptExecCache::with_nonce(1 << 16, [0x5b; 32]).unwrap();
    assert_ne!(other.entry(&txid, flags), exec.entry(&txid, flags));
}

/// One bucket: every entry lands in it.
fn one_bucket() -> SaltedCache {
    let cache = SaltedCache::with_bytes(0, NONCE).unwrap();
    assert_eq!((cache.shards.len(), cache.buckets_per_shard), (1, 1));
    cache
}

#[test]
fn erase_is_soft_as_in_cuckoocache() {
    let cache = one_bucket();
    let x = e(42);
    assert!(!cache.contains(x, false));
    cache.insert(x);
    assert!(cache.contains(x, true));
    // `allow_erase` only frees the slot: the entry stays visible until overwritten.
    assert!(cache.contains(x, false));
    assert!(cache.contains(x, true));
    // Filling the free ways leaves it.
    for k in 100..107 {
        cache.insert(e(k));
    }
    assert!(cache.contains(x, false));
    // The next insert takes the erasable way.
    cache.insert(e(200));
    assert!(!cache.contains(x, false));
    assert!((100..107).all(|k| cache.contains(e(k), false)));
    assert!(cache.contains(e(200), false));
}

#[test]
fn inserting_again_keeps_an_erasable_entry() {
    let cache = one_bucket();
    for k in 0..8 {
        cache.insert(e(k));
    }
    assert!(cache.contains(e(3), true));
    // Core's `please_keep`.
    cache.insert(e(3));
    cache.insert(e(99));
    assert!(cache.contains(e(3), false));
    // With nothing erasable the round-robin victim goes: way 0 holds entry 0.
    assert!(!cache.contains(e(0), false));
    assert!(cache.contains(e(99), false));
    cache.insert(e(100));
    assert!(!cache.contains(e(1), false));
}

fn key(seed: u8) -> (SecretKey, [u8; 33]) {
    let secret = SecretKey::from_secret_bytes([seed.max(1); 32]).unwrap();
    (secret, PublicKey::from_secret_key(&secret).serialize())
}

/// The model test (PLAN CS6 "sigcache hits vs twin"): over random sequences of signatures, valid
/// and not, verified with and without `store`, [`CachingVerifier`]'s verdict is always
/// `verify_lax`'s, and the cache holds exactly what Core's would.
#[test]
fn verdicts_never_depend_on_the_cache() {
    let cache = SigCache::with_nonce(1 << 20, NONCE).unwrap();
    let mut state = 0x243f_6a88_85a3_08d3_u64;
    let mut next = move || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    let keys: Vec<_> = (1..=4).map(key).collect();
    let mut stored = std::collections::HashSet::new();
    for _ in 0..600 {
        let r = next();
        let (secret, pubkey) = &keys[(r % 4) as usize];
        let digest = [(r >> 8) as u8 % 6; 32];
        let signed = [(r >> 16) as u8 % 6; 32];
        let der = secp256k1::ecdsa::sign(Message::from_digest(signed), secret).serialize_der();
        let pk = PubKeyRef::new(pubkey).unwrap();
        let store = (r >> 24) & 1 == 1;
        let entry = cache.entry(&digest, pubkey, &der);
        let hit = cache.cache().contains(entry, false);
        assert_eq!(hit, stored.contains(&entry), "only verified signatures are ever stored");
        let ours = CachingVerifier::new(&cache, store).verify(&der, pk, &digest);
        assert_eq!(ours, verify_lax(pk, &digest, &der));
        if ours && store {
            stored.insert(entry);
        }
    }
    assert!(stored.len() > 10, "the sequence stored {} signatures", stored.len());
}

#[test]
fn a_hit_without_store_soft_erases() {
    let cache = SigCache::with_nonce(1 << 16, NONCE).unwrap();
    let (secret, pubkey) = key(9);
    let der = secp256k1::ecdsa::sign(Message::from_digest([1; 32]), &secret).serialize_der();
    let pk = PubKeyRef::new(&pubkey).unwrap();
    // Block connection (no store) verifies and stores nothing.
    assert!(CachingVerifier::new(&cache, false).verify(&der, pk, &[1; 32]));
    let entry = cache.entry(&[1; 32], &pubkey, &der);
    assert!(!cache.cache().contains(entry, false));
    // The mempool stores it; the block then hits and marks it erasable.
    assert!(CachingVerifier::new(&cache, true).verify(&der, pk, &[1; 32]));
    assert!(cache.cache().contains(entry, false));
    assert!(CachingVerifier::new(&cache, false).verify(&der, pk, &[1; 32]));
    let erasable = cache.cache().bucket(entry, |b| b.erasable);
    assert_eq!(erasable.count_ones(), 1);
    // A failing signature is never stored, whatever `store` says.
    assert!(!CachingVerifier::new(&cache, true).verify(&der, pk, &[2; 32]));
    assert!(!cache.cache().contains(cache.entry(&[2; 32], &pubkey, &der), false));
}

#[test]
fn concurrent_inserts_never_create_hits() {
    let cache = SigCache::with_nonce(1 << 14, NONCE).unwrap();
    std::thread::scope(|s| {
        for t in 0..4u8 {
            let cache = &cache;
            s.spawn(move || {
                for i in 0..4_000u32 {
                    let inserted = cache.entry(&[t; 32], &i.to_le_bytes(), b"in");
                    cache.cache().insert(inserted);
                    let never = cache.entry(&[t; 32], &i.to_le_bytes(), b"out");
                    assert!(!cache.cache().contains(never, i % 2 == 0));
                }
            });
        }
    });
}

/// `r` and `s` as minimal DER integers with `pad` zero bytes in front, in a signature whose own
/// length says `extra` bytes more than it has.
fn der(r: &[u8], s: &[u8], pad: usize, extra: u8) -> Vec<u8> {
    let mut body = Vec::new();
    for int in [r, s] {
        let sign = usize::from(int[0] >= 0x80);
        body.extend([0x02, (int.len() + sign + pad) as u8]);
        body.extend(vec![0; sign + pad]);
        body.extend_from_slice(int);
    }
    [&[0x30, body.len() as u8 + extra], &body[..]].concat()
}

/// The group order less `s`, both big-endian.
fn negated(s: &[u8]) -> [u8; 32] {
    let mut n = [0xff; 32];
    n[15] = 0xfe;
    n[16..].copy_from_slice(&[
        0xba, 0xae, 0xdc, 0xe6, 0xaf, 0x48, 0xa0, 0x3b, 0xbf, 0xd2, 0x5e, 0x8c, 0xd0, 0x36, 0x41,
        0x41,
    ]);
    let mut borrow = 0;
    for i in (0..32).rev() {
        let d = i32::from(n[i]) - i32::from(s[i]) - borrow;
        borrow = i32::from(d < 0);
        n[i] = d.rem_euclid(256) as u8;
    }
    n
}

/// The entries of the signatures that verified for the interpreter.
struct Asked<'c>(&'c SigCache, Mutex<Vec<CacheEntry>>);

impl SigVerifier for Asked<'_> {
    fn verify(&self, sig: &[u8], pubkey: PubKeyRef<'_>, sighash: &[u8; 32]) -> bool {
        let valid = verify_lax(pubkey, sighash, sig);
        if valid {
            self.1.lock().unwrap().push(self.0.entry(sighash, pubkey.as_bytes(), sig));
        }
        valid
    }
}

/// Every key form, signature encoding and hash type, spent through P2PKH and through another
/// script over the same pushes: [`SigsAhead`] finds the signatures the interpreter verifies for
/// P2PKH, and with its list [`CachingVerifier`] gives the same verdicts and leaves the same cache
/// as without, for either script.
#[test]
fn signatures_verified_ahead_are_the_interpreters() {
    use dash_consensus::script::opcodes::OP_DROP;
    use dash_consensus::script::{signature_hash, verify_script};
    use dash_primitives::{OutPoint, Transaction, TxHash, TxIn, TxOut, TxType};

    let (secret, compressed) = key(7);
    let full = PublicKey::from_secret_key(&secret).serialize_uncompressed();
    let form = |header: u8| [&[header], &full[1..]].concat();
    let parity = full[64] & 1;
    let pubkeys = [
        compressed.to_vec(),
        full.to_vec(),
        form(6 + parity),
        form(7 - parity),
        form(5),
        compressed[..32].to_vec(),
        [&[2], &[0xff; 32][..]].concat(),
        Vec::new(),
    ];
    let p2pkh = |pubkey: &[u8]| {
        let hash = hash160(pubkey);
        [&[OP_DUP, OP_HASH160, 20], &hash[..], &[OP_EQUALVERIFY, OP_CHECKSIG]].concat()
    };
    let other = |pubkey: &[u8]| {
        let mut script = vec![OP_DROP];
        push_data(&mut script, pubkey);
        script.push(OP_CHECKSIG);
        script
    };
    // Two inputs and one output: `SIGHASH_SINGLE` has no output for the second.
    let spend = |script_sigs: [Vec<u8>; 2]| {
        let inputs = script_sigs.into_iter().zip(0..).map(|(script, n)| {
            TxIn::new(OutPoint::new(TxHash::from([9; 32]), n), script.into(), n)
        });
        let output = TxOut::from_duffs(1, vec![0x51].into());
        Transaction::new(2, TxType::new(0), inputs.collect(), vec![output], 3, vec![])
    };
    let unsigned = spend([Vec::new(), Vec::new()]);
    let (mut found, mut refused, mut others) = (0, 0, 0);
    for (pubkey, spent_by_p2pkh) in pubkeys.iter().flat_map(|k| [(k, true), (k, false)]) {
        let script_pubkey = if spent_by_p2pkh {
            p2pkh(pubkey)
        } else {
            other(pubkey)
        };
        for hash_type in [0x01, 0x02, 0x03, 0x81, 0x82, 0x83, 0x00, 0x50, 0xff_u8] {
            for encoding in 0..9 {
                let script_sig = |n_in: usize| {
                    let sighash =
                        signature_hash(&script_pubkey, &unsigned, n_in, i32::from(hash_type));
                    let compact = secp256k1::ecdsa::sign(Message::from_digest(sighash), &secret)
                        .serialize_compact();
                    let (r, s) = compact.split_at(32);
                    let high = negated(s);
                    let mut wrong = s.to_vec();
                    wrong[31] ^= 1;
                    let mut sig = match encoding {
                        0 => der(r, s, 0, 0),
                        1 => der(r, &high, 0, 0),
                        2 => der(r, s, 3, 0),
                        3 => der(r, s, 0, 5),
                        4 => [&der(r, s, 0, 0)[..], &[0xaa; 4]].concat(),
                        5 => der(r, &wrong, 0, 0),
                        6 => der(&[0xff; 32], s, 0, 0),
                        7 => vec![0x30],
                        _ => Vec::new(),
                    };
                    sig.push(hash_type);
                    let mut script = Vec::new();
                    push_data(&mut script, &sig);
                    push_data(&mut script, pubkey);
                    script
                };
                let tx = TxRef::new(Tx::new(spend([script_sig(0), script_sig(1)])));
                let cache = SigCache::with_nonce(1 << 14, NONCE).unwrap();
                let mut ahead = SigsAhead::new(TxRef::clone(&tx));
                while ahead.step(&cache) {}
                let verified = ahead.into_verified();
                let data = TxSigData::new(tx.raw());
                let run = |flags, verifier: &dyn SigVerifier| {
                    [0, 1].map(|n_in| {
                        verify_script(
                            tx.inputs()[n_in].script_sig().as_bytes(),
                            &script_pubkey,
                            flags,
                            &TransactionSignatureChecker::new(&data, n_in, verifier),
                        )
                    })
                };
                let asked = Asked(&cache, Mutex::default());
                let _ = run(ScriptFlags::NONE, &asked);
                let asked = asked.1.into_inner().unwrap();
                if spent_by_p2pkh {
                    assert_eq!(verified.0, asked, "{hash_type:#x} {encoding} {pubkey:02x?}");
                    found += asked.len();
                    refused += usize::from(asked.is_empty());
                } else {
                    others += asked.iter().filter(|entry| !verified.0.contains(entry)).count();
                }
                for flags in [ScriptFlags::NONE, ScriptFlags::STANDARD] {
                    let caches = [(); 2].map(|()| SigCache::with_nonce(1 << 14, NONCE).unwrap());
                    let without = run(flags, &CachingVerifier::new(&caches[0], true));
                    let with =
                        CachingVerifier::new(&caches[1], true).with_verified(Some(&verified));
                    assert_eq!(run(flags, &with), without);
                    for entry in verified.0.iter().chain(&asked) {
                        let [a, b] = [0, 1].map(|i| caches[i].cache().contains(*entry, false));
                        assert_eq!(a, b);
                    }
                }
            }
        }
    }
    assert!(found > 200 && refused > 200 && others > 200, "{found} {refused} {others}");
}

/// A scriptSig that isn't exactly two pushes is passed over, and each step takes one input.
#[test]
fn only_a_signature_and_a_key_are_looked_at_ahead() {
    use dash_primitives::{OutPoint, Transaction, TxHash, TxIn, TxOut, TxType};

    let (secret, pubkey) = key(3);
    let mut code = vec![OP_DUP, OP_HASH160];
    push_data(&mut code, &hash160(&pubkey));
    code.extend([OP_EQUALVERIFY, OP_CHECKSIG]);
    let spend = |script_sigs: &[Vec<u8>]| {
        let inputs = script_sigs.iter().zip(0..).map(|(script, n)| {
            TxIn::new(OutPoint::new(TxHash::from([9; 32]), n), script.clone().into(), n)
        });
        let output = TxOut::from_duffs(1, vec![0x51].into());
        Transaction::new(2, TxType::new(0), inputs.collect(), vec![output], 3, vec![])
    };
    let unsigned = spend(&vec![Vec::new(); 6]);
    let script_sigs: Vec<_> = (0..6)
        .map(|n_in| {
            let sighash = dash_consensus::script::signature_hash(&code, &unsigned, n_in, 1);
            let sig = secp256k1::ecdsa::sign(Message::from_digest(sighash), &secret);
            let sig = [&sig.serialize_der()[..], &[1]].concat();
            let (mut one, mut both) = (Vec::new(), Vec::new());
            push_data(&mut one, &sig);
            push_data(&mut both, &sig);
            push_data(&mut both, &pubkey);
            match n_in {
                0 | 5 => both,
                1 => one,
                2 => [&both[..], &[0x51]].concat(),
                3 => both[..both.len() - 1].to_vec(),
                _ => Vec::new(),
            }
        })
        .collect();
    let cache = SigCache::with_nonce(1 << 14, NONCE).unwrap();
    let mut ahead = SigsAhead::new(TxRef::new(Tx::new(spend(&script_sigs))));
    let counts: Vec<_> =
        std::iter::from_fn(|| ahead.step(&cache).then_some(ahead.verified.0.len())).collect();
    assert_eq!(counts, [1, 1, 1, 1, 1, 2]);
}
