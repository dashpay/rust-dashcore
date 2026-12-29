use super::*;
use crate::testutil::{mainnet, regtest};

#[path = "core_vectors.rs"]
mod core_vectors;

use core_vectors::{CHECKS, DEFAULT, HARDENED, INFER, RANGE, UNPARSABLE};

/// `UNSOLVABLE`: the descriptor is not expected to be solvable.
const UNSOLVABLE: u32 = 4;

fn parsed(s: &str, p: &KeyIoParams) -> (Descriptor, Keys) {
    let mut keys = Keys::new();
    let desc = parse(s, p, &mut keys, false).unwrap_or_else(|e| panic!("{s}: {e}"));
    (desc, keys)
}

/// Core's `DoCheck`, the parts of it this port has: both forms parse, are ranged as the flags
/// say, and expand at each position to the vector's scripts, with the private keys for a
/// hardened derivation.
// Core: src/test/descriptor_tests.cpp:116-268
#[test]
fn core_check_vectors_parse_and_expand_to_cores_scripts() {
    let p = mainnet();
    for c in CHECKS {
        let (prv, keys_prv) = parsed(c.prv, &p);
        let (pubd, keys_pub) = parsed(c.pub_, &p);
        let range = c.flags & RANGE != 0;
        assert_eq!(prv.is_range(), range, "line {}", c.line);
        assert_eq!(pubd.is_range(), range, "line {}", c.line);
        let provider = if c.flags & HARDENED != 0 {
            &keys_prv
        } else {
            &keys_pub
        };
        let max = if range {
            c.scripts.len()
        } else {
            3
        };
        for pos in 0..max {
            let want: Vec<String> = c.scripts[if range {
                pos
            } else {
                0
            }]
            .iter()
            .map(|s| s.to_string())
            .collect();
            for desc in [&prv, &pubd] {
                let got = desc
                    .expand(
                        pos as u32,
                        &mut Source::Keys(provider, None),
                        &mut SigningProvider::default(),
                        &mut Vec::new(),
                    )
                    .unwrap_or_else(|| panic!("line {}", c.line));
                let got: Vec<String> = got.iter().map(|s| hex(s)).collect();
                assert_eq!(got, want, "line {} pos {pos}", c.line);
            }
        }
        if c.flags & HARDENED != 0 {
            assert!(
                pubd.expand(
                    0,
                    &mut Source::Keys(&keys_pub, None),
                    &mut SigningProvider::default(),
                    &mut Vec::new()
                )
                .is_none(),
                "line {}: no private key",
                c.line
            );
        }
    }
    assert!(CHECKS.iter().any(|c| c.flags == DEFAULT));
}

/// Core's `EqualDescriptor`: equal, with a checksum on only one side ignored.
// Core: src/test/descriptor_tests.cpp:46-56
fn equal_descriptor(mut a: &str, mut b: &str) -> bool {
    let check = |s: &str| s.len() > 9 && s.as_bytes()[s.len() - 9] == b'#';
    if check(a) != check(b) {
        if check(a) {
            a = &a[..a.len() - 9];
        }
        if check(b) {
            b = &b[..b.len() - 9];
        }
    }
    a == b
}

/// Core's `UseHInsteadOfApostrophe`: every `'` as `h`, with the checksum recomputed.
// Core: src/test/descriptor_tests.cpp:58-75
fn use_h_instead_of_apostrophe(desc: &str) -> String {
    let mut ret = desc.replace('\'', "h");
    if get_descriptor_checksum(&ret).is_empty() {
        ret.truncate(desc.len() - 9);
        let sum = get_descriptor_checksum(&ret);
        ret = ret + "#" + &sum;
    }
    ret
}

/// Core's `DoCheck` string and key checks: both forms print as the public form (keeping the
/// written `'` or `h`), only the private form carries keys, and solvability is as the flags
/// say; then again with `h` for every `'` where both forms have one (`Check`).
// Core: src/test/descriptor_tests.cpp:79-120, :270-282
#[test]
fn core_check_vectors_print_as_cores_public_form() {
    let p = mainnet();
    for c in CHECKS {
        for (prv, pubd) in check_cases(c) {
            let parse_priv = ParsedDescriptor::parse(&prv, &p, false).unwrap();
            let parse_pub = ParsedDescriptor::parse(&pubd, &p, false).unwrap();
            for d in [&parse_priv, &parse_pub] {
                let printed = d.to_string(&p);
                assert!(equal_descriptor(&pubd, &printed), "line {}: {printed} vs {pubd}", c.line);
                assert_eq!(d.is_solvable(), c.flags & UNSOLVABLE == 0, "line {}", c.line);
            }
            assert!(parse_priv.has_private_keys(), "line {}", c.line);
            assert!(!parse_pub.has_private_keys(), "line {}", c.line);
        }
    }
}

/// The vectors as Core's `Check` runs them: as written, then with `h` for every `'` where both
/// forms have one.
fn check_cases(c: &core_vectors::Check) -> Vec<(String, String)> {
    let mut cases = vec![(c.prv.to_owned(), c.pub_.to_owned())];
    if c.prv.contains('\'') && c.pub_.contains('\'') {
        cases.push((use_h_instead_of_apostrophe(c.prv), use_h_instead_of_apostrophe(c.pub_)));
    }
    cases
}

/// Core's `DoCheck` string forms: with the secrets, both forms print back as the secret form
/// and as the normalized one; without them, neither prints the secret form.
// Core: src/test/descriptor_tests.cpp:114-132
#[test]
fn core_check_vectors_print_with_their_secrets_and_normalized() {
    let p = mainnet();
    for c in CHECKS {
        for (prv, pubd) in check_cases(c) {
            let with = ParsedDescriptor::parse(&prv, &p, false).unwrap();
            let without = ParsedDescriptor::parse(&pubd, &p, false).unwrap();
            let mut given = ParsedDescriptor::parse(&pubd, &p, false).unwrap();
            for key in with.keys.values() {
                given.add_key(key.clone());
            }
            assert!(without.to_secret_string(&p).is_none(), "line {}", c.line);
            assert!(!without.has_all_secrets() && with.has_all_secrets(), "line {}", c.line);
            for d in [&with, &given] {
                let printed = d.to_secret_string(&p).unwrap();
                assert!(equal_descriptor(&prv, &printed), "line {}", c.line);
                let printed = d.to_normalized_string(None, &p).unwrap();
                assert!(equal_descriptor(c.norm_pub, &printed), "line {}: {printed}", c.line);
            }
            // The one key in the normalized form that the public form does not have.
            let needs_secret = !equal_descriptor(
                c.norm_pub,
                &with.to_string(&p).split('#').next().unwrap().replace('\'', "h"),
            );
            assert_eq!(
                without.to_normalized_string(None, &p).is_none(),
                needs_secret,
                "line {}",
                c.line
            );
        }
    }
}

/// Core's `DoCheck` cache checks: a cache filled at a position expands it again without
/// secrets, to the same scripts, keys and origins; an unhardened last step expands the next
/// position too, a hardened one does not; and the cache holds the keys Core's does.
// Core: src/test/descriptor_tests.cpp:153-240
#[test]
fn core_check_vectors_expand_from_their_cache() {
    const DERIVE_HARDENED: u32 = 16;
    let p = mainnet();
    for c in CHECKS {
        for (prv, pubd) in check_cases(c) {
            let with = ParsedDescriptor::parse(&prv, &p, false).unwrap();
            let without = ParsedDescriptor::parse(&pubd, &p, false).unwrap();
            let last_hardened = c.flags & DERIVE_HARDENED != 0;
            for pos in 0..3 {
                let mut cache = DescriptorCache::default();
                let expanded = with.expand_and_cache(pos, &mut cache).unwrap();
                let cached = without.expand_from_cache(pos, &cache).unwrap();
                assert_eq!(cached.scripts, expanded.scripts, "line {} pos {pos}", c.line);
                assert_eq!(cached.pubkeys, expanded.pubkeys, "line {} pos {pos}", c.line);
                let (out, again) = (expanded.provider, cached.provider);
                assert_eq!(out.pubkeys, again.pubkeys, "line {} pos {pos}", c.line);
                assert_eq!(out.scripts, again.scripts, "line {} pos {pos}", c.line);
                assert_eq!(out.origins, again.origins, "line {} pos {pos}", c.line);

                let extended = c.pub_.contains("xpub");
                let ranged = c.flags & RANGE != 0;
                let derived = cache.all_derived().count();
                let parents = (0..20).filter(|&i| cache.parent(i).is_some()).count();
                if ranged && !last_hardened {
                    assert!(derived == 0 && parents > 0, "line {}", c.line);
                } else if extended {
                    assert_eq!(derived + parents, again.origins.len(), "line {}", c.line);
                } else {
                    assert!(cache.is_empty(), "line {}", c.line);
                }

                let next = without.expand_from_cache(pos + 1, &cache).map(|next| next.scripts);
                if last_hardened {
                    assert!(next.is_none(), "line {}", c.line);
                } else {
                    assert_eq!(next, with.expand(pos + 1), "line {} pos {pos}", c.line);
                }

                // The stored form keeps the extended keys, and the normalized string needs no
                // secret with them.
                let bytes = cache.encode_xpubs();
                let stored = DescriptorCache::decode_xpubs(&bytes).unwrap();
                assert_eq!(stored.encode_xpubs(), bytes, "line {}", c.line);
                let mut restored = stored.clone();
                assert!(without.restore_derived(pos, &cached.pubkeys, &mut restored));
                assert_eq!(restored, cache, "line {}", c.line);
                let printed = without.to_normalized_string(Some(&stored), &p).unwrap();
                assert!(equal_descriptor(c.norm_pub, &printed), "line {}: {printed}", c.line);
            }
        }
    }
}

/// `ExpandPrivate`: the vectors Core marks signable give the secret of each key the expansion
/// names, and none without the secrets.
#[test]
fn signing_keys_are_the_expansions_keys() {
    let p = mainnet();
    for c in CHECKS {
        let with = ParsedDescriptor::parse(c.prv, &p, false).unwrap();
        let without = ParsedDescriptor::parse(c.pub_, &p, false).unwrap();
        for pos in [0, 1, 7] {
            let mut out = SigningProvider::default();
            with.expand_into(pos, &mut out).unwrap();
            let mut want: Vec<_> = out.origins.keys().copied().collect();
            let mut got: Vec<_> =
                with.signing_keys(pos).iter().map(|k| hash160(&k.pubkey())).collect();
            want.sort();
            got.sort();
            assert_eq!(got, want, "line {} pos {pos}", c.line);
            assert!(without.signing_keys(pos).is_empty(), "line {}", c.line);
        }
    }
}

/// A key named twice signs once, and a last step has positions below 2^31 only.
#[test]
fn signing_keys_are_distinct_and_positions_bounded() {
    let p = mainnet();
    let wif = "XJvEUEcFWCHCyruc8ZX5exPZaGe4UR7gC5FHrhwPnQGDs1uWCsT2";
    let twice = ParsedDescriptor::parse(&format!("multi(1,{wif},{wif})"), &p, false).unwrap();
    assert_eq!(twice.signing_keys(u32::MAX).len(), 1);
    assert!(twice.expand(u32::MAX).is_some());

    let xprv = CHECKS.iter().find_map(|c| {
        let key = c.prv.strip_prefix("pkh(")?.split('/').next()?;
        key.starts_with("xprv").then_some(key)
    });
    let xprv = xprv.unwrap();
    let last = (1 << 31) - 1;
    for step in ["*", "*h"] {
        let desc = ParsedDescriptor::parse(&format!("pkh({xprv}/{step})"), &p, false).unwrap();
        let mut cache = DescriptorCache::default();
        assert!(desc.expand_and_cache(last, &mut cache).is_some());
        assert!(desc.expand_from_cache(last, &cache).is_some());
        assert_eq!(desc.signing_keys(last).len(), 1);
        assert!(desc.expand_from_cache(last + 1, &cache).is_none());
        assert!(desc.expand(last + 1).is_none() && desc.signing_keys(last + 1).is_empty());
    }
}

/// The keys come out by id and go back in, and a hardened step's keys fit only their place.
#[test]
fn keys_and_derived_keys_are_kept_apart_from_the_descriptor() {
    let p = mainnet();
    let xprv = "xprv9s21ZrQH143K31xYSDQpPDxsXRTUcvj2iNHm5NUtrGiGG5e2DtALGdso3pGz6ssrdK4PFmM8NSpSBHNqPqm55Qn3LqFtT2emdEXVYsCzC2U";
    let wif = "XJvEUEcFWCHCyruc8ZX5exPZaGe4UR7gC5FHrhwPnQGDs1uWCsT2";
    let text = format!("sh(sortedmulti(1,{xprv}/7/*h,{wif},{xprv}/*))");
    let mut desc = ParsedDescriptor::parse(&text, &p, false).unwrap();
    let secret = desc.to_secret_string(&p).unwrap();
    let mut cache = DescriptorCache::default();
    let expanded = desc.expand_and_cache(4, &mut cache).unwrap();

    let keys = desc.take_keys();
    assert_eq!(keys.len(), 2);
    assert!(!desc.has_private_keys() && desc.to_secret_string(&p).is_none());
    let again = desc.with_keys(|id| keys.get(id).cloned());
    assert!(again.has_all_secrets() && again.to_secret_string(&p) == Some(secret));
    let one = desc.with_keys(|id| (*id == hash160(&expanded.pubkeys[1])).then(|| keys[id].clone()));
    assert!(one.has_private_keys() && !one.has_all_secrets());
    assert!(one.to_secret_string(&p).is_none());

    // What is known prints with its secrets, and the rest without.
    assert_eq!(*again.to_known_secret_string(&p), *again.to_secret_string(&p).unwrap());
    assert_eq!(*desc.to_known_secret_string(&p), desc.to_string(&p));
    let printed = one.to_known_secret_string(&p);
    let xpub = "xpub661MyMwAqRbcFW31YEwpkMuc5THy2PSt5bDMsktWQcFF8syAmRUapSCGu8ED9W6oDMSgv6Zz8idoc4a6mr8BDzTJY47LJhkJ8UB7WEGuduB";
    let (body, _) = printed.split_once('#').unwrap();
    let public = body.replace(wif, &hex(&expanded.pubkeys[1]));
    assert!(equal_descriptor(&public, &one.to_string(&p)));
    assert!(printed.contains(wif) && printed.contains(xpub) && !printed.contains(xprv));
    let read = ParsedDescriptor::parse(&printed, &p, true);
    assert_eq!(read.unwrap().keys.len(), 1);
    let other = desc.with_keys(|id| keys.iter().find(|(k, _)| *k != id).map(|(_, k)| k.clone()));
    assert!(!other.has_private_keys());

    // In the order of the key expressions, which the script's is not here.
    let mut sorted = expanded.pubkeys.clone();
    sorted.sort();
    assert_ne!(sorted, expanded.pubkeys);
    let mut restored = DescriptorCache::decode_xpubs(&cache.encode_xpubs()).unwrap();
    let before = restored.clone();
    let mut wrong = expanded.pubkeys.clone();
    wrong[0] = vec![2; 33];
    wrong[0][1..].fill(0xff);
    // The uncompressed form of a key that is valid.
    let mut long = expanded.pubkeys.clone();
    long[0] = parse_fully_valid(&long[0]).unwrap().serialize_uncompressed().to_vec();
    for wrong in [&wrong[..], &long, &expanded.pubkeys[..2], &[]] {
        assert!(!desc.restore_derived(4, wrong, &mut restored));
        assert_eq!(restored, before);
    }
    assert!(desc.restore_derived(4, &expanded.pubkeys, &mut restored));
    assert_eq!(restored, cache);
}

/// A key with the last step in its path is the parent that the cache has of it.
#[test]
fn the_keys_of_a_hardened_last_step_are_whole() {
    let p = mainnet();
    let xprv = "xprv9s21ZrQH143K31xYSDQpPDxsXRTUcvj2iNHm5NUtrGiGG5e2DtALGdso3pGz6ssrdK4PFmM8NSpSBHNqPqm55Qn3LqFtT2emdEXVYsCzC2U";
    let parse = |text: &str| ParsedDescriptor::parse(text, &p, false).unwrap();
    let key = |path: &str| {
        let mut cache = DescriptorCache::default();
        parse(&format!("pkh({xprv}{path})")).expand_and_cache(0, &mut cache).unwrap();
        *cache.parent(0).unwrap()
    };
    let two = parse(&format!("multi(1,{xprv}/1/*,[d34db33f/7h]{xprv}/1h/2/*h)"));
    assert_eq!(two.hardened_xpubs(5), Some(vec![(1, key("/1h/2/5h"))]));
    assert_eq!(two.hardened_xpubs(1 << 31), None);
    let xpub = encode_ext_pubkey(&key(""), &p);
    assert_eq!(parse(&format!("pkh({xpub}/*h)")).hardened_xpubs(0), None);
    assert_eq!(parse(&format!("pkh({xpub}/*)")).hardened_xpubs(0), Some(Vec::new()));
}

#[test]
fn a_cache_gives_what_is_new_and_refuses_a_changed_key() {
    let p = mainnet();
    let c = |s: &str| {
        let desc = ParsedDescriptor::parse(s, &p, false).unwrap();
        let mut caches = Vec::new();
        for pos in 0..2 {
            let mut cache = DescriptorCache::default();
            desc.expand_and_cache(pos, &mut cache).unwrap();
            caches.push(cache);
        }
        caches
    };
    let xprv = "xprv9s21ZrQH143K31xYSDQpPDxsXRTUcvj2iNHm5NUtrGiGG5e2DtALGdso3pGz6ssrdK4PFmM8NSpSBHNqPqm55Qn3LqFtT2emdEXVYsCzC2U";
    let last = c(&format!("pkh({xprv}/1h/2/*h)"));
    let parent = c(&format!("pkh({xprv}/1h/2/*)"));
    let other = c(&format!("pkh({xprv}/3h/2/*)"));

    let mut cache = last[0].clone();
    assert_eq!(cache.merge_and_diff(&last[1]).unwrap(), last[1]);
    cache.remove(&last[1]);
    assert_eq!(cache, last[0]);
    let diff = cache.merge_and_diff(&parent[0]).unwrap();
    cache.remove(&diff);
    assert_eq!(cache, last[0]);
    cache.merge_and_diff(&last[1]).unwrap();
    assert_eq!(
        cache.all_derived().map(|(i, pos, _)| (i, pos)).collect::<Vec<_>>(),
        [(0, 0), (0, 1)]
    );
    assert!(cache.merge_and_diff(&last[1]).unwrap().is_empty());
    assert_eq!(cache.merge_and_diff(&parent[0]).unwrap(), parent[0]);

    let before = cache.clone();
    assert_eq!(
        cache.merge_and_diff(&other[0]),
        Err("MergeAndDiff: New cached parent xpub does not match already cached parent xpub")
    );
    let mut changed = DescriptorCache::default();
    changed.set_derived(0, 0, *last[1].derived(0, 1).unwrap());
    changed.set_parent(1, *parent[0].parent(0).unwrap());
    assert_eq!(
        cache.merge_and_diff(&changed),
        Err("MergeAndDiff: New cached derived xpub does not match already cached derived xpub")
    );
    let mut changed = DescriptorCache::default();
    changed.set_last_hardened(0, *other[0].last_hardened(0).unwrap());
    assert_eq!(
        cache.merge_and_diff(&changed),
        Err(
            "MergeAndDiff: New cached last hardened xpub does not match already cached last hardened xpub"
        )
    );
    assert_eq!(cache, before, "a refused merge changes nothing");

    let bytes = parent[0].encode_xpubs();
    assert_eq!(bytes.len(), 2 * 79);
    let refused = |bytes: &[u8]| assert!(DescriptorCache::decode_xpubs(bytes).is_none());
    refused(&bytes[..bytes.len() - 1]);
    refused(&[&bytes[..], &bytes[79..]].concat());
    refused(&[&bytes[79..], &bytes[..79]].concat());
    refused(&[&[2], &bytes[1..]].concat());
    refused(&[&bytes[..5], &[0; 74]].concat());
    assert!(DescriptorCache::decode_xpubs(&[]).unwrap().is_empty());
}

/// `addr()` and `raw()` print no secret form, and give an output type as `GetOutputType` does.
// Core: script/descriptor.cpp:710-868
#[test]
fn output_types_and_ids_are_cores() {
    let p = mainnet();
    let key = "03a34b99f22c790c4e36b2b3c2c35a36db06226e41c692fc82b8b56ac1c540c5bd";
    let address = encode_destination(&Destination::PkHash([7; 20]), &p);
    for (desc, typed, single) in [
        (format!("pk({key})"), true, true),
        (format!("pkh({key})"), true, true),
        (format!("combo({key})"), true, false),
        (format!("multi(1,{key})"), false, true),
        (format!("sh(multi(1,{key}))"), true, true),
        (format!("addr({address})"), true, true),
        (format!("raw(21{key}ac)"), true, true),
        ("raw(51)".to_owned(), false, true),
    ] {
        let parsed = ParsedDescriptor::parse(&desc, &p, false).unwrap();
        assert_eq!(parsed.has_output_type(), typed, "{desc}");
        assert_eq!(parsed.is_single_type(), single, "{desc}");
        let printed = parsed.to_string(&p);
        assert_eq!(parsed.id(&p), sha256::Hash::hash(printed.as_bytes()).to_byte_array());
        assert_eq!(parsed.to_normalized_string(None, &p).unwrap(), printed);
        assert!(parsed.to_secret_string(&p).is_none() && !parsed.has_all_secrets(), "{desc}");
    }
}

/// `require_checksum`: "Missing checksum" before any other check of the body; the checksum
/// `GetDescriptorChecksum` reports is the body's, or empty on a `CheckChecksum` failure.
// Core: script/descriptor.cpp:1212-1264, rpc/output_script.cpp:254
#[test]
fn a_required_checksum_is_cores() {
    let p = mainnet();
    let body = "pk(03a34b99f22c790c4e36b2b3c2c35a36db06226e41c692fc82b8b56ac1c540c5bd)";
    let err = |s: &str| ParsedDescriptor::parse(s, &p, true).err().unwrap();
    assert_eq!(err(body), "Missing checksum");
    assert_eq!(err("pk(\u{1})"), "Missing checksum");
    assert_eq!(err("a#b#c"), "Multiple '#' symbols");
    let sum = get_descriptor_checksum(body);
    assert_eq!(sum.len(), 8);
    let with = format!("{body}#{sum}");
    assert!(ParsedDescriptor::parse(&with, &p, true).is_ok());
    assert_eq!(get_descriptor_checksum(&with), sum);
    assert_eq!(get_descriptor_checksum(&format!("{body}#xxxxxxxx")), "");
    assert_eq!(get_descriptor_checksum("pk(\u{1})"), "");
}

/// The apostrophe flag is shared by a key's origin and its path, the last hardened element
/// (or `*'`/`*h`) written deciding it for the whole key.
// Core: script/descriptor.cpp:875-899, 950-1003
#[test]
fn the_last_hardened_marker_decides_a_keys_apostrophes() {
    let p = mainnet();
    let xpub = "xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8";
    let printed = |body: &str| {
        let s = ParsedDescriptor::parse(body, &p, false).unwrap().to_string(&p);
        s[..s.len() - 9].to_owned()
    };
    // The origin's `'`, then the path's `h`: `h` everywhere.
    assert_eq!(
        printed(&format!("pkh([deadbeef/1']{xpub}/2h)")),
        format!("pkh([deadbeef/1h]{xpub}/2h)")
    );
    // The path's `h`, then `*'`: the derivation suffix is checked first, so `h` wins.
    assert_eq!(printed(&format!("pkh({xpub}/2h/*')")), format!("pkh({xpub}/2h/*h)"));
    // `*'` with an unhardened path: `'`.
    assert_eq!(
        printed(&format!("pkh([deadbeef/0h]{xpub}/2/*')")),
        format!("pkh([deadbeef/0']{xpub}/2/*')")
    );
    // No hardened element: the flag stays false, and nothing prints it.
    assert_eq!(
        printed(&format!("pkh([deadbeef/1]{xpub}/2/*)")),
        format!("pkh([deadbeef/1]{xpub}/2/*)")
    );
}

/// The normalized forms Core prints carry its checksum: the port computes the same one.
#[test]
fn checksums_match_cores_normalized_descriptors() {
    let mut seen = 0;
    for c in CHECKS {
        for s in [c.prv, c.pub_, c.norm_pub] {
            if let Some((body, sum)) = s.split_once('#') {
                assert_eq!(descriptor_checksum(body).as_deref(), Some(sum), "line {}", c.line);
                seen += 1;
            }
        }
    }
    assert!(seen >= 5, "{seen}");
}

/// Core's `CheckUnparsable`: both forms fail, the public one with Core's error.
// Core: src/test/descriptor_tests.cpp:22-31
#[test]
fn core_unparsable_vectors_fail_with_cores_error() {
    let p = mainnet();
    for (line, prv, pubd, error) in UNPARSABLE {
        assert!(parse(prv, &p, &mut Keys::new(), false).is_err(), "line {line}");
        assert_eq!(
            parse(pubd, &p, &mut Keys::new(), false).err().as_deref(),
            Some(*error),
            "line {line}"
        );
    }
}

#[test]
fn checksum_errors_are_cores() {
    let p = mainnet();
    let err = |s: &str| parse(s, &p, &mut Keys::new(), false).err().unwrap();
    assert_eq!(err("raw(00)#a#b"), "Multiple '#' symbols");
    assert_eq!(err("raw(00)#abc"), "Expected 8 character checksum, not 3 characters");
    assert_eq!(err("raw(00)#"), "Expected 8 character checksum, not 0 characters");
    // The checksum's presence and length come before the payload's characters.
    assert_eq!(err("pk(\x01)#abc"), "Expected 8 character checksum, not 3 characters");
    assert_eq!(
        parse("pk(\x01)", &p, &mut Keys::new(), true).err().as_deref(),
        Some("Missing checksum")
    );
    let sum = descriptor_checksum("raw(00)").unwrap();
    assert!(parse(&format!("raw(00)#{sum}"), &p, &mut Keys::new(), false).is_ok());
    assert_eq!(
        err("raw(00)#qqqqqqqq"),
        format!("Provided checksum 'qqqqqqqq' does not match computed checksum '{sum}'")
    );
}

/// A descriptor Core parses but does not consume entirely fails with an empty error, and so
/// does an `sh()` with something after its script.
#[test]
fn leftover_input_fails_with_cores_empty_error() {
    let p = mainnet();
    assert_eq!(parse("raw(00))", &p, &mut Keys::new(), false).err().as_deref(), Some(""));
    assert_eq!(parse("raw(00),", &p, &mut Keys::new(), false).err().as_deref(), Some(""));
    let g = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
    assert!(parse(&format!("sh(pk({g}))"), &p, &mut Keys::new(), false).is_ok());
    assert_eq!(
        parse(&format!("sh(pk({g}),1)"), &p, &mut Keys::new(), false).err().as_deref(),
        Some("")
    );
    assert_eq!(
        parse("foo(00)", &p, &mut Keys::new(), false).err().as_deref(),
        Some("'foo(00)' is not a valid descriptor function")
    );
    assert_eq!(
        parse("sh(raw(00))", &p, &mut Keys::new(), false).err().as_deref(),
        Some("Can only have raw() at top level")
    );
}

/// `rpc_generate.py`'s descriptors, on regtest's parameters.
// Core: test/functional/rpc_generate.py:44-105, test_framework/address.py:18
#[test]
fn rpc_generate_descriptors_give_cores_answers() {
    let p = regtest();
    // combo() of a compressed key: its P2PKH script, the address the test reads back.
    let combo = script_from_descriptor(
        "combo(0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798)",
        &p,
    )
    .unwrap();
    let address = decode_destination("yWziQMcwmKjRdzi7eWjwiQX8EjWcd6dSg6", &p).unwrap();
    assert_eq!(combo, address.script());

    let unspendable = decode_destination("yVg3NBUHNEhgDceqwVUjsZHreC5PBHnUo9", &p).unwrap();
    assert_eq!(
        script_from_descriptor("addr(yVg3NBUHNEhgDceqwVUjsZHreC5PBHnUo9)#e5kt0jtk", &p).unwrap(),
        unspendable.script()
    );

    let tpub = "tpubD6NzVbkrYhZ4XgiXtGrdW5XDAPFCL9h7we1vwNCpn8tGbBcgfVYjXyhWo4E1xkh56hjod1RhGjxbaTLV3X4FyWuejifB9jusQ46QzG87VKp";
    assert_eq!(
        script_from_descriptor(&format!("pkh({tpub}/0/*)"), &p),
        Err(DescriptorError::Ranged)
    );
    assert_eq!(
        script_from_descriptor(&format!("pkh({tpub}/0'/0)"), &p),
        Err(DescriptorError::CannotDerive)
    );
    assert!(script_from_descriptor(&format!("pkh({tpub}/0/0)"), &p).is_ok());
    assert_eq!(
        script_from_descriptor("1234", &p),
        Err(DescriptorError::Parse("'1234' is not a valid descriptor function".into()))
    );
    // `MiniWallet`'s descriptor: raw() with Core's checksum.
    let raw = format!("raw(51)#{}", descriptor_checksum("raw(51)").unwrap());
    assert_eq!(script_from_descriptor(&raw, &p).unwrap(), vec![0x51]);
}

/// Of a `combo()`'s scripts, an uncompressed key has its P2PK only, which is taken; a
/// compressed one has three, and the second (P2PKH) is taken.
// Core: script/descriptor.cpp:836-848, rpc/mining.cpp:205-216
#[test]
fn combo_picks_cores_script() {
    let p = mainnet();
    let c = CHECKS.iter().find(|c| c.line == 371).unwrap();
    assert_eq!(hex(&script_from_descriptor(c.pub_, &p).unwrap()), c.scripts[0][0]);
    let c = CHECKS.iter().find(|c| c.line == 365).unwrap();
    assert_eq!(hex(&script_from_descriptor(c.pub_, &p).unwrap()), c.scripts[0][1]);
}

#[test]
fn small_ints_and_multisig_counts_use_cores_pushes() {
    let mut s = Vec::new();
    for n in [0, 1, 16, 17, 20] {
        push_small_int(&mut s, n);
    }
    assert_eq!(s, [0x00, 0x51, 0x60, 0x01, 0x11, 0x01, 0x14]);
}

#[test]
fn key_paths_follow_parse_uint32() {
    let path = |split: &[&str]| parse_key_path(split, &mut false);
    let mut apostrophe = false;
    assert_eq!(
        parse_key_path(&["k", "+1", "2h", "3'"], &mut apostrophe),
        Ok(vec![1, 0x8000_0002, 0x8000_0003])
    );
    assert!(apostrophe, "the last hardened element used '");
    assert_eq!(path(&["k", "+-1"]), Err("Key path value '+-1' is not a valid uint32".into()));
    assert_eq!(path(&["k", ""]), Err("Key path value '' is not a valid uint32".into()));
    assert_eq!(
        path(&["k", "4294967296"]),
        Err("Key path value '4294967296' is not a valid uint32".into())
    );
}

/// Core's `DoCheck` inference half: each script an expansion gives infers, from the provider
/// the expansion filled, to a descriptor as solvable as the flags say that expands back to the
/// script alone with the same key origins; and the origins' paths are the vector's `paths`.
// Core: src/test/descriptor_tests.cpp:144-153, 245-267
#[test]
fn core_check_vectors_infer_back_with_their_key_origins() {
    let p = mainnet();
    for c in CHECKS {
        let (prv, keys_prv) = parsed(c.prv, &p);
        let (pubd, keys_pub) = parsed(c.pub_, &p);
        let keys = if c.flags & HARDENED != 0 {
            &keys_prv
        } else {
            &keys_pub
        };
        let max = if c.flags & RANGE != 0 {
            c.scripts.len()
        } else {
            3
        };
        let mut left: Vec<&[u32]> = c.paths.to_vec();
        for pos in 0..max as u32 {
            for desc in [&pubd, &prv] {
                let mut out = SigningProvider::default();
                let spks = desc
                    .expand(pos, &mut Source::Keys(keys, None), &mut out, &mut Vec::new())
                    .expect("expands");
                for spk in &spks {
                    let inferred = infer_script(spk, Context::Top, &out).expect("top level");
                    assert_eq!(
                        inferred.is_solvable(),
                        c.flags & UNSOLVABLE == 0,
                        "line {}",
                        c.line
                    );
                    let mut again = SigningProvider::default();
                    let back = inferred
                        .expand(
                            0,
                            &mut Source::Keys(&Keys::new(), None),
                            &mut again,
                            &mut Vec::new(),
                        )
                        .expect("expands");
                    assert_eq!(back, std::slice::from_ref(spk), "line {}", c.line);
                    assert_eq!(again.origins, out.origins, "line {}", c.line);
                }
                for origin in out.origins.values() {
                    assert!(
                        c.paths.contains(&origin.path.as_slice()),
                        "line {}: unexpected key path {:?}",
                        c.line,
                        origin.path
                    );
                    left.retain(|path| *path != origin.path.as_slice());
                }
            }
        }
        assert!(left.is_empty(), "line {}: paths not seen {left:?}", c.line);
    }
}

/// Core's `CheckInferDescriptor`: the provider holds the scripts, the public keys and the
/// origins given (`fingerprint/path`, `'` or `h` hardened).
// Core: src/test/descriptor_tests.cpp:281-327, 443-452
#[test]
fn core_infer_vectors_print_as_cores() {
    let p = mainnet();
    for &(line, script, want, scripts, pubkeys) in INFER {
        let mut provider = SigningProvider::default();
        for s in scripts {
            provider.add_script(parse_hex(s).unwrap());
        }
        for &(pubkey, origin) in pubkeys {
            let pubkey = parse_hex(pubkey).unwrap();
            if !origin.is_empty() {
                let split: Vec<&str> = origin.split('/').collect();
                let mut apostrophe = false;
                provider.add_origin(
                    &pubkey,
                    KeyOrigin {
                        fingerprint: parse_hex(split[0]).unwrap().try_into().unwrap(),
                        path: parse_key_path(&split, &mut apostrophe).unwrap(),
                    },
                );
            }
            provider.add_pubkey(pubkey);
        }
        let got = infer_descriptor_with(&parse_hex(script).unwrap(), &provider, &p);
        assert_eq!(got, add_checksum(want.to_string()), "line {line}");
    }
    assert_eq!(INFER.len(), 5);
}

/// The `[fingerprint/path]` origins `scantxoutset`'s inference prints for the scripts its
/// needles expand to: a constant key's own id prefix, a ranged xpub's root id prefix with the
/// position, an origin's fingerprint before the key's path; the first origin under a key
/// stays; `pkh()` and `combo()` make P2PKH scripts infer as `pkh()`, `sh()` and `combo()`
/// make P2SH ones infer as `sh()`; `multi()` alone records no public key, and `addr()` nothing.
// Core: script/descriptor.cpp:211-217, 264-270, 347-360, 675-686, 779-855, 1131-1210
#[test]
fn expansions_infer_with_cores_origins_per_shape() {
    let p = regtest();
    let key = "03a34b99f22c790c4e36b2b3c2c35a36db06226e41c692fc82b8b56ac1c540c5bd";
    let key_fp = hex(&hash160(&parse_hex(key).unwrap())[..4]);
    let xpub = "tpubD6NzVbkrYhZ4WaWSyoBvQwbpLkojyoTZPRsgXELWz3Popb3qkjcJyJUGLnL4qHHoQvao8ESaAstxYSnhyswJ76uZPStJRJCTKvosUCJZL5B";
    let expand = |descs: &[&str], pos: u32| {
        let mut out = SigningProvider::default();
        let mut scripts = Vec::new();
        for d in descs {
            scripts.extend(
                ParsedDescriptor::parse(d, &p, false).unwrap().expand_into(pos, &mut out).unwrap(),
            );
        }
        (scripts, out)
    };
    let infer = |script: &[u8], out: &SigningProvider| {
        let s = infer_descriptor_with(script, out, &p);
        s[..s.len() - 9].to_string()
    };

    // pk(): a constant key behind its own id's fingerprint.
    let (s, out) = expand(&[&format!("pk({key})")], 0);
    assert_eq!(infer(&s[0], &out), format!("pk([{key_fp}]{key})"));
    // The dummy provider (ScriptToUniv) has no origins.
    assert_eq!(infer(&s[0], &SigningProvider::default()), format!("pk({key})"));

    // pkh(): the public key is known, so P2PKH infers as pkh(); alone it is addr().
    let (s, out) = expand(&[&format!("pkh({key})")], 0);
    assert_eq!(infer(&s[0], &out), format!("pkh([{key_fp}]{key})"));
    assert!(infer(&s[0], &SigningProvider::default()).starts_with("addr("));

    // pkh(xpub/0/*): the root's fingerprint, the path and the position.
    let root_fp = {
        let xp = decode_ext_pubkey(xpub, &p).unwrap();
        hex(&hash160(&xp.pubkey.serialize())[..4])
    };
    for pos in [0, 3, 1000] {
        let (s, out) = expand(&[&format!("pkh({xpub}/0/*)")], pos);
        let got = infer(&s[0], &out);
        assert!(got.starts_with(&format!("pkh([{root_fp}/0/{pos}]")), "{got}");
    }
    // A hardened step prints with h, and an origin's fingerprint replaces the root's.
    let (s, out) = expand(&[&format!("pkh([deadbeef/44'/1']{xpub}/0/*)")], 7);
    assert!(infer(&s[0], &out).starts_with("pkh([deadbeef/44h/1h/0/7]"));

    // combo(): P2PK, P2PKH and P2SH-P2PKH.
    let (s, out) = expand(&[&format!("combo({key})")], 0);
    assert_eq!(infer(&s[0], &out), format!("pk([{key_fp}]{key})"));
    assert_eq!(infer(&s[1], &out), format!("pkh([{key_fp}]{key})"));
    assert_eq!(infer(&s[2], &out), format!("sh(pkh([{key_fp}]{key}))"));

    // sh(multi()): the redeem script is known, each key with its origin.
    let key2 = "02df12b7035bdac8e3bab862a3a83d06ea6b17b6753d52edecba9be46f5d09e076";
    let key2_fp = hex(&hash160(&parse_hex(key2).unwrap())[..4]);
    let (s, out) = expand(&[&format!("sh(multi(1,{key},[01020304/5]{key2}))")], 0);
    assert_eq!(infer(&s[0], &out), format!("sh(multi(1,[{key_fp}]{key},[01020304/5]{key2}))"));
    assert_ne!(key2_fp, "01020304");
    // multi() records no public key: a P2PKH of its key stays addr().
    let p2pkh = Destination::PkHash(hash160(&parse_hex(key).unwrap())).script();
    assert!(infer(&p2pkh, &out).starts_with("addr("));

    // The first origin under a key stays, across descriptors expanded into one provider.
    let (s, out) = expand(&[&format!("pk([aabbccdd/1]{key})"), &format!("pkh({key})")], 0);
    assert_eq!(infer(&s[0], &out), format!("pk([aabbccdd/1]{key})"));
    assert_eq!(infer(&s[1], &out), format!("pkh([aabbccdd/1]{key})"));
    let (_, out) = expand(&[&format!("pkh({key})"), &format!("pk([aabbccdd/1]{key})")], 0);
    assert_eq!(infer(&p2pkh, &out), format!("pkh([{key_fp}]{key})"));

    // addr() and raw() record nothing.
    let addr = encode_destination(&Destination::PkHash(hash160(&parse_hex(key).unwrap())), &p);
    let (s, out) = expand(&[&format!("addr({addr})"), &format!("raw({})", hex(&p2pkh))], 0);
    assert_eq!(infer(&s[0], &out), format!("addr({addr})"));
    assert_eq!(infer(&s[1], &out), format!("addr({addr})"));

    // An uncompressed combo() key gives P2PK only, but records its public key.
    let ukey = "04a34b99f22c790c4e36b2b3c2c35a36db06226e41c692fc82b8b56ac1c540c5bd5b8dec5235a0fa8722476c7709c02559e3aa73aa03918ba2d492eea75abea235";
    let ukey_fp = hex(&hash160(&parse_hex(ukey).unwrap())[..4]);
    let (s, out) = expand(&[&format!("combo({ukey})")], 0);
    assert_eq!(s.len(), 1);
    let up2pkh = Destination::PkHash(hash160(&parse_hex(ukey).unwrap())).script();
    assert_eq!(infer(&up2pkh, &out), format!("pkh([{ukey_fp}]{ukey})"));
}

/// A key that does not derive leaves the provider as it was.
#[test]
fn a_failed_expansion_records_nothing() {
    let p = mainnet();
    let c = CHECKS.iter().find(|c| c.flags & HARDENED != 0).expect("a hardened vector");
    let (pubd, keys_pub) = parsed(c.pub_, &p);
    let mut out = SigningProvider::default();
    assert!(
        pubd.expand(0, &mut Source::Keys(&keys_pub, None), &mut out, &mut Vec::new()).is_none()
    );
    assert!(out.origins.is_empty() && out.pubkeys.is_empty() && out.scripts.is_empty());
}

/// `hex` gives the per-byte `format!` encoder's text for every byte value, one at a time and all
/// together, and nothing for no bytes.
#[test]
fn hex_matches_the_per_byte_encoder() {
    let per_byte = |bytes: &[u8]| bytes.iter().map(|b| format!("{b:02x}")).collect::<String>();
    let all: Vec<u8> = (0..=255).collect();
    assert_eq!(hex(&all), per_byte(&all));
    for b in all {
        assert_eq!(hex(&[b]), per_byte(&[b]));
    }
    assert_eq!(hex(&[]), "");
}
