//
// This file is a part of rust-dashcore.
// SPDX-License-Identifier: CC0-1.0
// See the accompanying file LICENSE or https://creativecommons.org/publicdomain/zero/1.0
//

//! An earlier single file of vectors by the reference script, and what the script
//! computes for random inputs. `tests/data/bls24_509/README.md` says where each is from.
//!
//! Two groups of the single file are about secret keys and have no test here:
//! `secret_keys` and `share_encryption`. Of `messages`, the signatures are verified.

use hashes::sha256d;
use hex_conservative::DisplayHex;
use serde_json::Value;

use super::curve::{Affine, Jacobian};
use super::field::{Field, SquareRoot};
use super::fp::Fp;
use super::tower::{Fp24, Fp4};
use super::*;

const VECTORS: &str = include_str!("../../tests/data/bls24_509/bls24_vectors.json");

const DIFFERENTIAL: &str = include_str!("../../tests/data/bls24_509/differential.json");

fn vectors() -> Value {
    let document: Value = serde_json::from_str(VECTORS).expect("the vectors are JSON");
    document[0].clone()
}

pub(super) fn differential() -> Value {
    serde_json::from_str(DIFFERENTIAL).expect("the cases are JSON")
}

fn cases(value: &Value) -> &Vec<Value> {
    value.as_array().expect("an array")
}

pub(super) fn bytes(value: &Value) -> Vec<u8> {
    hex_conservative::decode_to_vec(value.as_str().expect("a string")).expect("hex")
}

pub(super) fn hash(value: &Value) -> [u8; 32] {
    bytes(value).try_into().expect("32 bytes")
}

fn g1(value: &Value) -> G1Point {
    G1Point::from_bytes(&bytes(value)).expect("a point of G1")
}

fn g2(value: &Value) -> G2Point {
    G2Point::from_bytes(&bytes(value)).expect("a point of G2")
}

pub(super) fn list<T>(value: &Value, read: impl Fn(&Value) -> T) -> Vec<T> {
    cases(value).iter().map(read).collect()
}

fn fp(value: &Value) -> Fp {
    Fp::from_be_bytes(&bytes(value).try_into().expect("64 bytes")).expect("below p")
}

fn hex(bytes: &[u8]) -> String {
    bytes.to_lower_hex_string()
}

fn flag(value: &Value) -> bool {
    value.as_bool().expect("a flag")
}

/// Returns the error that stands for a reason the reference script gives.
fn error_of(reason: &Value, found: Bls24Error) -> Bls24Error {
    match reason.as_str().expect("a reason") {
        "the compression bit is clear" => Bls24Error::NotCompressed,
        "the point at infinity with another bit set" if found == Bls24Error::InfinityWithSign => {
            Bls24Error::InfinityWithSign
        }
        "the point at infinity with another bit set" => Bls24Error::InfinityNotZero,
        "a coordinate is not below p" => Bls24Error::CoordinateNotBelowModulus,
        "no point has this x" => Bls24Error::NotOnCurve,
        // The point has order 2. No error tells its two encodings apart.
        "the sign bit is set for y = 0" => Bls24Error::NotInSubgroup,
        "the point is outside the group of order r" => Bls24Error::NotInSubgroup,
        "a share at the id zero" => Bls24Error::IdZero,
        "two shares at one id" => Bls24Error::IdRepeated,
        other => panic!("a reason without an error: {other}"),
    }
}

#[test]
fn generators_are_those_of_the_reference() {
    // The public key of the secret 1, and the proof that verifies under it for it
    let aggregate = &vectors()["aggregate"];
    let key_of_one = &aggregate["public_keys"][1];
    assert_eq!(hex(&G2Point::generator().to_bytes()), *key_of_one);
    let first = &differential()["scalar_mul_g1"][0];
    assert_eq!(hex(&G1Point::generator().to_bytes()), first["point"]);
}

#[test]
fn verification_vectors() {
    for case in cases(&vectors()["verification"]) {
        let result =
            verify(&g2(&case["public_key"]), &hash(&case["message"]), &g1(&case["signature"]));
        assert_eq!(result.is_ok(), flag(&case["valid"]), "{}", case["case"]);
    }
}

#[test]
fn possession_vectors() {
    for case in cases(&vectors()["possession"]) {
        let (key, proof) = (g2(&case["public_key"]), g1(&case["proof"]));
        let result = verify_possession(&key, &proof, &hash(&case["m_pop"]));
        assert_eq!(result.is_ok(), flag(&case["valid"]), "{}", case["case"]);
    }
}

#[test]
fn recovery_vectors() {
    let recovery = &vectors()["recovery"];
    let ids = list(&recovery["ids"], hash);
    let shares = list(&recovery["signature_shares"], g1);
    let (message, public_key) = (hash(&recovery["message"]), g2(&recovery["public_key"]));
    let recover_from = |members: &Value| {
        let members = list(members, |index| index.as_u64().expect("an index") as usize);
        let shares: Vec<_> = members.iter().map(|index| shares[*index]).collect();
        let ids: Vec<_> = members.iter().map(|index| ids[*index]).collect();
        recover(&shares, &ids).expect("a recovery")
    };

    for members in cases(&recovery["members"]) {
        let recovered = recover_from(members);
        assert_eq!(hex(&recovered.to_bytes()), recovery["recovered"]);
        assert_eq!(verify(&public_key, &message, &recovered), Ok(()));
    }

    let too_few = recover_from(&recovery["too_few"]["members"]);
    assert_eq!(hex(&too_few.to_bytes()), recovery["too_few"]["result"]);
    assert_eq!(verify(&public_key, &message, &too_few), Err(Bls24Error::VerificationFailed));

    for case in cases(&recovery["refused"]) {
        let result = recover(&list(&case["signature_shares"], g1), &list(&case["ids"], hash));
        let error = result.expect_err("no recovery");
        assert_eq!(error, error_of(&case["reason"], error), "{}", case["case"]);
    }
}

#[test]
fn aggregate_vectors() {
    let vectors = vectors();
    for name in ["aggregate", "aggregate_repeated"] {
        let aggregate = &vectors[name];
        let message = hash(&aggregate["message"]);
        let keys = list(&aggregate["public_keys"], g2);
        let signature = G1Point::sum(&list(&aggregate["signatures"], g1));
        assert_eq!(hex(&G2Point::sum(&keys).to_bytes()), aggregate["aggregate_key"]);
        assert_eq!(hex(&signature.to_bytes()), aggregate["aggregate_signature"]);
        assert_eq!(verify_same_message(&keys, &message, &signature), Ok(()));
        assert_eq!(verify(&g2(&aggregate["aggregate_key"]), &message, &signature), Ok(()));

        let other_message = hash(&vectors["verification"][0]["message"]);
        assert_eq!(
            verify_same_message(&keys, &other_message, &signature),
            Err(Bls24Error::VerificationFailed)
        );
        assert_eq!(
            verify_same_message(&keys[1..], &message, &signature),
            Err(Bls24Error::VerificationFailed)
        );
    }

    // The aggregate with the factors of the BLS12-381 quorums verifies under its own sum of
    // the keys, and is no aggregate of this curve.
    let aggregate = &vectors["aggregate"];
    let message = hash(&aggregate["message"]);
    let keys = list(&aggregate["public_keys"], g2);
    let weighted = &vectors["aggregate_weighted"];
    let (weighted_key, weighted_signature) =
        (g2(&weighted["aggregate_key"]), g1(&weighted["aggregate_signature"]));
    assert_eq!(verify(&weighted_key, &message, &weighted_signature), Ok(()));
    assert_eq!(
        verify_same_message(&keys, &message, &weighted_signature),
        Err(Bls24Error::VerificationFailed)
    );
    assert_eq!(
        verify(&weighted_key, &message, &g1(&aggregate["aggregate_signature"])),
        Err(Bls24Error::VerificationFailed)
    );
}

#[test]
fn keys_that_sum_to_infinity_sign_nothing() {
    let cancelling = &vectors()["aggregate_cancelling"];
    let message = hash(&cancelling["message"]);
    let keys = list(&cancelling["public_keys"], g2);
    let signatures = list(&cancelling["signatures"], g1);

    let m_pops = list(&cancelling["m_pops"], hash);
    for ((key, proof), m_pop) in keys.iter().zip(list(&cancelling["proofs"], g1)).zip(&m_pops) {
        assert_eq!(verify_possession(key, &proof, m_pop), Ok(()));
    }
    assert_eq!(hex(&G2Point::sum(&keys).to_bytes()), cancelling["aggregate_key"]);
    assert_eq!(hex(&G1Point::sum(&signatures).to_bytes()), cancelling["aggregate_signature"]);
    assert!(G2Point::sum(&keys).is_infinity() && G1Point::sum(&signatures).is_infinity());
    assert!(!flag(&cancelling["valid"]));
    assert_eq!(
        verify_same_message(&keys, &message, &G1Point::sum(&signatures)),
        Err(Bls24Error::PointAtInfinity)
    );
    // The pairing equation holds for the two points at infinity. The refusal is a rule.
    assert_eq!(
        verify_same_message(&keys, &message, &signatures[0]),
        Err(Bls24Error::PointAtInfinity)
    );

    let third = &cancelling["with_a_third"];
    let keys = [keys, [g2(&third["public_key"])].to_vec()].concat();
    let signatures = [signatures, [g1(&third["signature"])].to_vec()].concat();
    assert_eq!(hex(&G2Point::sum(&keys).to_bytes()), third["aggregate_key"]);
    assert_eq!(hex(&G1Point::sum(&signatures).to_bytes()), third["aggregate_signature"]);
    assert!(flag(&third["valid"]));
    assert_eq!(verify_same_message(&keys, &message, &G1Point::sum(&signatures)), Ok(()));
}

/// Decodes as the group of the encoding's length, and gives the encoding of what decoded.
fn decode(encoding: &[u8]) -> Result<(bool, Vec<u8>), Bls24Error> {
    if encoding.len() == G1_LEN {
        G1Point::from_bytes(encoding).map(|point| (point.is_infinity(), point.to_bytes().to_vec()))
    } else {
        G2Point::from_bytes(encoding).map(|point| (point.is_infinity(), point.to_bytes().to_vec()))
    }
}

#[test]
fn rejected_and_accepted_vectors() {
    let vectors = vectors();
    for case in cases(&vectors["rejected"]) {
        let encoding = bytes(&case["encoding"]);
        assert_eq!(
            encoding.len(),
            if case["group"] == "G1" {
                G1_LEN
            } else {
                G2_LEN
            }
        );
        let error = decode(&encoding).expect_err("no point");
        assert_eq!(error, error_of(&case["reason"], error), "{}", case["case"]);
    }
    for case in cases(&vectors["accepted"]) {
        let encoding = bytes(&case["encoding"]);
        assert_eq!(
            encoding.len(),
            if case["group"] == "G1" {
                G1_LEN
            } else {
                G2_LEN
            }
        );
        assert_eq!(decode(&encoding), Ok((flag(&case["infinity"]), encoding)), "{}", case["case"]);
    }
}

#[test]
fn wrong_lengths_are_no_points() {
    let generator = G2Point::generator().to_bytes();
    for len in [0, 1, G1_LEN - 1, G1_LEN + 1, G2_LEN - 1] {
        assert_eq!(G1Point::from_bytes(&generator[..len]), Err(Bls24Error::InvalidLength(len)));
    }
    for len in [0, 1, G1_LEN, G2_LEN - 1] {
        assert_eq!(G2Point::from_bytes(&generator[..len]), Err(Bls24Error::InvalidLength(len)));
    }
    assert_eq!(
        G2Point::from_bytes(&[generator, generator].concat()),
        Err(Bls24Error::InvalidLength(2 * G2_LEN))
    );
}

/// The inner step of a decoder of keys on points that no decoder of keys accepts.
#[test]
fn sign_of_y_vectors() {
    for case in cases(&vectors()["sign_of_y"]) {
        let encoding = bytes(&case["encoding"]);
        let point = g2::decode_on_curve(&encoding).expect("a point of the twist");
        assert_eq!(point.y.coefficients().to_vec(), list(&case["y"], fp));
        assert_eq!(point.y.is_larger_than_negative(), flag(&case["sign_bit"]));
        assert_eq!(g2::encode(&point).to_vec(), encoding);
        assert_eq!(G2Point::from_bytes(&encoding), Err(Bls24Error::NotInSubgroup));

        let sum = Jacobian::from(point).add(&Jacobian::from(G2Point::generator().0)).to_affine();
        assert_eq!(hex(&g2::encode(&sum)), case["sum_with_generator"]);
    }
}

#[test]
fn hash_to_curve_vectors() {
    for case in cases(&vectors()["hash_to_curve"]) {
        let dst = case["dst"].as_str().expect("a tag").as_bytes();
        assert!(dst == SIG_DST || dst == POP_DST);
        let message = bytes(&case["message"]);
        assert_eq!(hex(&hash_to_curve::expand_message_xmd(&message, dst)), case["uniform_bytes"]);
        let [u0, u1] = hash_to_curve::hash_to_field(&message, dst);
        assert_eq!((u0, u1), (fp(&case["u0"]), fp(&case["u1"])));
        let (q0, q1) = (hash_to_curve::map_to_curve(u0), hash_to_curve::map_to_curve(u1));
        assert_eq!(q0, Affine::new(fp(&case["q0"]["x"]), fp(&case["q0"]["y"])));
        assert_eq!(q1, Affine::new(fp(&case["q1"]["x"]), fp(&case["q1"]["y"])));
        let sum = Jacobian::from(q0).add(&Jacobian::from(q1)).to_affine();
        assert_eq!(sum, Affine::new(fp(&case["sum"]["x"]), fp(&case["sum"]["y"])));
        assert_eq!(hex(&g1::encode(&hash_to_curve::hash_to_g1(&message, dst))), case["point"]);
    }
}

/// What a quorum signs is `SHA256d` of its type, its hash, the request id and the message
/// hash, and the signature is over those 32 bytes as they come out of the hash.
#[test]
fn signatures_of_the_message_vectors_verify() {
    let messages = &vectors()["messages"];
    let quorum_key = g2(&messages["quorum_public_key"]);
    let quorum_hash = bytes(&messages["quorum_hash"]);
    let instantsend_lock = &messages["instantsend_locks"][0];
    for (name, object, message_hash) in [
        ("chainlock", &messages["chainlock"], "block_hash"),
        ("instantsend_lock", instantsend_lock, "txid"),
        ("asset_unlock", &messages["asset_unlock"], "message_hash"),
        ("ehf_signal", &messages["ehf_signal"], "message_hash"),
    ] {
        let llmq_type = object["llmq_type"].as_u64().expect("a type") as u8;
        let signed = [
            &[llmq_type][..],
            &quorum_hash,
            &bytes(&object["request_id"]),
            &bytes(&object[message_hash]),
        ]
        .concat();
        let sign_hash = sha256d::Hash::hash(&signed).to_byte_array();
        assert_eq!(hex(&sign_hash), object["sign_hash"], "{name}");
        assert_eq!(verify(&quorum_key, &sign_hash, &g1(&object["signature"])), Ok(()), "{name}");
    }
    assert_eq!(messages["recovered_signature"]["signature"], messages["chainlock"]["signature"]);

    for commitment in cases(&messages["commitments"]) {
        let commitment_hash = hash(&commitment["commitment_hash"]);
        let quorum_signature = g1(&commitment["quorum_signature"]);
        assert_eq!(verify(&quorum_key, &commitment_hash, &quorum_signature), Ok(()));

        let signers: Vec<G2Point> = list(&commitment["operator_public_keys"], g2)
            .into_iter()
            .zip(list(&commitment["signers"], flag))
            .filter_map(|(key, signs)| signs.then_some(key))
            .collect();
        assert_eq!(hex(&G2Point::sum(&signers).to_bytes()), commitment["sum_of_signers_keys"]);
        let members_signature = g1(&commitment["members_signature"]);
        assert_eq!(verify_same_message(&signers, &commitment_hash, &members_signature), Ok(()));
        assert_eq!(
            verify_same_message(&signers[1..], &commitment_hash, &members_signature),
            Err(Bls24Error::VerificationFailed)
        );
    }
}

/// An InstantSend lock of version 3 is the version 1 layout with a 64-byte signature and no
/// epoch, and its request ids are those of DIP-10.
#[test]
fn instantsend_lock_layout_and_request_ids() {
    let locks = list(&vectors()["messages"]["instantsend_locks"], |lock| lock.clone());
    assert!(!locks.is_empty());
    for lock in locks {
        assert_eq!(lock["version"].as_u64(), Some(3));
        let mut outpoints = Vec::new();
        for input in list(&lock["inputs"], |input| input.clone()) {
            let mut outpoint = bytes(&input["txid"]);
            let index = input["index"].as_u64().expect("an index") as u32;
            outpoint.extend_from_slice(&index.to_le_bytes());
            outpoints.push(outpoint);
        }
        let serialized_inputs = [vec![outpoints.len() as u8], outpoints.concat()].concat();
        let expected = [
            &[3][..],
            &serialized_inputs,
            &bytes(&lock["txid"]),
            &bytes(&lock["cycle_hash"]),
            &bytes(&lock["signature"]),
        ]
        .concat();
        let isdlock = bytes(&lock["isdlock"]);
        assert_eq!(isdlock, expected);
        assert_eq!(isdlock.len(), 1 + 1 + 36 * outpoints.len() + 32 + 32 + G1_LEN);
        assert_eq!(hex(&sha256d::Hash::hash(&isdlock).to_byte_array()), lock["inventory_hash"]);

        let request_id = [&b"\x06islock"[..], &serialized_inputs].concat();
        assert_eq!(hex(&sha256d::Hash::hash(&request_id).to_byte_array()), lock["request_id"]);
        let input_ids: Vec<String> = outpoints
            .iter()
            .map(|outpoint| {
                let preimage = [&b"\x06inlock"[..], outpoint].concat();
                hex(&sha256d::Hash::hash(&preimage).to_byte_array())
            })
            .collect();
        assert_eq!(
            input_ids,
            list(&lock["input_request_ids"], |id| id.as_str().expect("hex").to_owned())
        );
    }
}

#[test]
fn aggregate_over_distinct_messages() {
    let vectors = vectors();
    // The four objects of the message vectors are signed by one key over four hashes. Each
    // signature is also one of a second "signer" below, which is the same key.
    let messages = &vectors["messages"];
    let quorum_key = g2(&messages["quorum_public_key"]);
    let objects = [
        &messages["chainlock"],
        &messages["instantsend_locks"][0],
        &messages["asset_unlock"],
        &messages["ehf_signal"],
    ];
    let hashes: Vec<_> = objects.iter().map(|object| hash(&object["sign_hash"])).collect();
    let signatures: Vec<_> = objects.iter().map(|object| g1(&object["signature"])).collect();
    let keys = [quorum_key; 4];
    let signature = G1Point::sum(&signatures);
    assert_eq!(verify_aggregated(&keys, &hashes, &signature), Ok(()));

    // Another key signs another message.
    let other = &vectors["aggregate"];
    let mut more_keys = keys.to_vec();
    more_keys.push(g2(&other["public_keys"][1]));
    let mut more_hashes = hashes.clone();
    more_hashes.push(hash(&other["message"]));
    let more = G1Point::sum([&signature, &g1(&other["signatures"][1])]);
    assert_eq!(verify_aggregated(&more_keys, &more_hashes, &more), Ok(()));
    more_keys.swap(0, 4);
    assert_eq!(
        verify_aggregated(&more_keys, &more_hashes, &more),
        Err(Bls24Error::VerificationFailed)
    );

    assert_eq!(
        verify_aggregated(&keys[..3], &hashes[..3], &signature),
        Err(Bls24Error::VerificationFailed)
    );
    assert_eq!(verify_aggregated(&[], &[], &signature), Err(Bls24Error::EmptyInput));
    assert_eq!(verify_aggregated(&keys, &hashes[..3], &signature), Err(Bls24Error::LengthMismatch));
    assert_eq!(
        verify_aggregated(&keys, &hashes, &G1Point::INFINITY),
        Err(Bls24Error::PointAtInfinity)
    );
    let mut with_infinity = keys;
    with_infinity[2] = G2Point::INFINITY;
    assert_eq!(
        verify_aggregated(&with_infinity, &hashes, &signature),
        Err(Bls24Error::PointAtInfinity)
    );
    // Twice one hash is refused, though the sum of the two signatures would verify.
    let twice = G1Point::sum([&signatures[0], &signatures[0]]);
    assert_eq!(
        verify_aggregated(&keys[..2], &[hashes[0], hashes[0]], &twice),
        Err(Bls24Error::MessageRepeated)
    );
    assert_eq!(verify_same_message(&keys[..2], &hashes[0], &twice), Ok(()));
    assert_eq!(verify_same_message(&[], &hashes[0], &twice), Err(Bls24Error::EmptyInput));
    // No registered key is the point at infinity, so no list of signers has it.
    assert_eq!(
        verify_same_message(&[keys[0], keys[1], G2Point::INFINITY], &hashes[0], &twice),
        Err(Bls24Error::PointAtInfinity)
    );
}

fn scalar_mul<F: Field>(point: &Affine<F>, scalar: &Value) -> Affine<F> {
    Jacobian::from(*point).mul_be_bytes(&bytes(scalar)).to_affine()
}

#[test]
fn points_times_numbers_are_those_of_the_reference() {
    let (vectors, differential) = (vectors(), differential());
    for case in cases(&differential["scalar_mul_g1"]) {
        let product = scalar_mul(&G1Point::generator().0, &case["scalar"]);
        assert_eq!(hex(&g1::encode(&product)), case["point"]);
    }
    for case in cases(&differential["scalar_mul_g2"]) {
        let product = scalar_mul(&G2Point::generator().0, &case["scalar"]);
        assert_eq!(hex(&g2::encode(&product)), case["point"]);
    }

    // A public key is the generator of G2 times a number, and a signature is the mapped
    // message times it. The numbers of the vectors are public.
    let cancelling = &vectors["aggregate_cancelling"];
    let hashed = hash_to_curve::hash_to_g1(&hash(&cancelling["message"]), SIG_DST);
    for index in 0..2 {
        let number = &cancelling["secrets"][index];
        let key = scalar_mul(&G2Point::generator().0, number);
        assert_eq!(hex(&g2::encode(&key)), cancelling["public_keys"][index]);
        assert_eq!(hex(&g1::encode(&scalar_mul(&hashed, number))), cancelling["signatures"][index]);
    }
    for case in cases(&differential["signatures"]) {
        let key = scalar_mul(&G2Point::generator().0, &case["secret"]);
        assert_eq!(hex(&g2::encode(&key)), case["public_key"]);
        let hashed = hash_to_curve::hash_to_g1(&bytes(&case["message"]), SIG_DST);
        assert_eq!(hex(&g1::encode(&scalar_mul(&hashed, &case["secret"]))), case["signature"]);
    }
}

#[test]
fn differential_hash_to_curve() {
    for case in cases(&differential()["hash_to_curve"]) {
        let dst = case["dst"].as_str().expect("a tag").as_bytes();
        let point = hash_to_curve::hash_to_g1(&bytes(&case["message"]), dst);
        assert_eq!(hex(&g1::encode(&point)), case["point"]);
        assert!(g1::is_in_subgroup(&point));
    }
}

#[test]
fn differential_map_to_curve() {
    for case in cases(&differential()["map_to_curve"]) {
        let point = hash_to_curve::map_to_curve(fp(&case["u"]));
        assert_eq!(point, Affine::new(fp(&case["x"]), fp(&case["y"])));
    }
}

#[test]
fn differential_signatures() {
    for case in cases(&differential()["signatures"]) {
        let (key, signature) = (g2(&case["public_key"]), g1(&case["signature"]));
        let message = hash(&case["message"]);
        assert_eq!(verify(&key, &message, &signature), Ok(()));

        let failed = Err(Bls24Error::VerificationFailed);
        assert_eq!(verify(&key, &hash(&case["other_message"]), &signature), failed);
        assert_eq!(verify(&key, &message, &signature.neg()), failed);
        assert_eq!(verify(&key.neg(), &message, &signature), failed);
        assert_eq!(verify_possession(&key, &signature, &message), failed);
    }
}

/// A proof of possession signs the 32-byte `m_pop` alone under the tag of proofs.
#[test]
fn differential_possession() {
    let failed = Err(Bls24Error::VerificationFailed);
    for case in cases(&differential()["possession"]) {
        let (key, proof, m_pop) =
            (g2(&case["public_key"]), g1(&case["proof"]), hash(&case["m_pop"]));
        assert_eq!(verify_possession(&key, &proof, &m_pop), Ok(()));
        assert_eq!(verify_possession(&key, &proof, &hash(&case["other_m_pop"])), failed);
        assert_eq!(verify_possession(&g2(&case["other_public_key"]), &proof, &m_pop), failed);
        assert_eq!(verify_possession(&key, &proof.neg(), &m_pop), failed);
        assert_eq!(verify_possession(&key, &g1(&case["signature_of_m_pop"]), &m_pop), failed);
        assert_eq!(verify_possession(&key, &g1(&case["proof_of_key_and_m_pop"]), &m_pop), failed);
        assert_eq!(verify(&key, &m_pop, &proof), failed);
        assert_eq!(
            verify_possession(&G2Point::INFINITY, &proof, &m_pop),
            Err(Bls24Error::PointAtInfinity)
        );
        assert_eq!(
            verify_possession(&key, &G1Point::INFINITY, &m_pop),
            Err(Bls24Error::PointAtInfinity)
        );
    }
}

/// Returns the coefficients of an element of `Fp24` as a polynomial in `w` over the base
/// field, modulo `w^24 - 2 * w^12 + 2`, lowest first: `u = w^12 - 1` and `v = w^6`.
fn polynomial_in_w(f: &Fp24) -> Vec<Fp> {
    let mut polynomial = [Fp::ZERO; 24];
    for (k, coefficient) in f.coefficients().iter().enumerate() {
        let [c0, c1, c2, c3] = coefficient.coefficients();
        polynomial[k] = c0 - c1;
        polynomial[k + 6] = c2 - c3;
        polynomial[k + 12] = c1;
        polynomial[k + 18] = c3;
    }
    polynomial.to_vec()
}

#[test]
fn differential_pairings() {
    for case in cases(&differential()["pairings"]) {
        let (on_curve, on_twist) = (g1(&case["g1"]), g2(&case["g2"]));
        let value =
            pairing::final_exponentiation(pairing::miller_loop(&[(on_curve.0, on_twist.0)]));
        assert_eq!(polynomial_in_w(&value), list(&case["value"], fp));
    }
}

/// Decodes without the subgroup check, and gives what the reference's cases record.
fn decode_on_curve(encoding: &[u8]) -> Result<(bool, Vec<Fp>), Bls24Error> {
    if encoding.len() == G1_LEN {
        g1::decode_on_curve(encoding).map(|point| (point.infinity, [point.y].to_vec()))
    } else {
        g2::decode_on_curve(encoding).map(|point| (point.infinity, point.y.coefficients().to_vec()))
    }
}

#[test]
fn differential_decoding() {
    let differential = differential();
    let mut reasons = Vec::new();
    for case in cases(&differential["decode_g1"]).iter().chain(cases(&differential["decode_g2"])) {
        let encoding = bytes(&case["encoding"]);
        if case["reason"].is_null() {
            let infinity = flag(&case["infinity"]);
            assert_eq!(decode(&encoding), Ok((infinity, encoding.clone())));
            if !infinity {
                assert_eq!(decode_on_curve(&encoding), Ok((false, list(&case["y"], fp))));
            }
        } else {
            let error = decode(&encoding).expect_err("no point");
            assert_eq!(error, error_of(&case["reason"], error), "{}", case["encoding"]);
            reasons.push(error);
        }
    }
    for reason in [
        Bls24Error::NotCompressed,
        Bls24Error::InfinityWithSign,
        Bls24Error::InfinityNotZero,
        Bls24Error::CoordinateNotBelowModulus,
        Bls24Error::NotOnCurve,
        Bls24Error::NotInSubgroup,
    ] {
        assert!(reasons.contains(&reason), "no case of {reason}");
    }
}

#[test]
fn differential_threshold() {
    let threshold = &differential()["threshold"];
    let ids = list(&threshold["ids"], hash);
    let shares = list(&threshold["signature_shares"], g1);
    let verification_vector = list(&threshold["verification_vector"], g2);
    let message = hash(&threshold["message"]);

    for ((id, share), expected) in
        ids.iter().zip(&shares).zip(cases(&threshold["public_key_shares"]))
    {
        let key_share = public_key_share(&verification_vector, id).expect("a share");
        assert_eq!(hex(&key_share.to_bytes()), *expected);
        assert_eq!(verify(&key_share, &message, share), Ok(()));
    }
    assert_eq!(public_key_share(&verification_vector, &[0; 32]), Err(Bls24Error::IdZero));
    assert_eq!(public_key_share(&[], &ids[0]), Err(Bls24Error::EmptyInput));
    assert_eq!(public_key_share(&verification_vector[..1], &ids[0]), Ok(verification_vector[0]));

    for case in cases(&threshold["recoveries"]) {
        let members = list(&case["members"], |index| index.as_u64().expect("an index") as usize);
        let member_shares: Vec<_> = members.iter().map(|index| shares[*index]).collect();
        let member_ids: Vec<_> = members.iter().map(|index| ids[*index]).collect();
        let recovered = recover(&member_shares, &member_ids).expect("a recovery");
        assert_eq!(hex(&recovered.to_bytes()), case["recovered"]);
        assert_eq!(
            verify(&verification_vector[0], &message, &recovered).is_ok(),
            flag(&case["valid"])
        );
    }
    assert_eq!(recover(&[], &[]), Err(Bls24Error::EmptyInput));
    assert_eq!(recover(&shares[..2], &ids[..3]), Err(Bls24Error::LengthMismatch));
    assert_eq!(
        recover(&[shares[0], G1Point::INFINITY], &ids[..2]),
        Err(Bls24Error::PointAtInfinity)
    );
}

/// Dash Core checks many signatures at once: each signature and its key are multiplied by
/// a factor the verifier draws, the keys of one message are summed, and all the signatures
/// are summed. That is one aggregate over distinct messages.
#[test]
fn weighted_batch_is_an_aggregate_over_distinct_messages() {
    let signed = list(&differential()["signatures"], |case| {
        (g2(&case["public_key"]), hash(&case["message"]), g1(&case["signature"]))
    });
    let weights: Vec<[u8; 16]> = (1..).take(signed.len()).map(|i| [i; 16]).collect();
    let batch = |signed: &[(G2Point, [u8; 32], G1Point)]| {
        let keys: Vec<_> =
            signed.iter().zip(&weights).map(|((key, ..), w)| key.mul_public(w)).collect();
        let hashes: Vec<_> = signed.iter().map(|(_, hash, _)| *hash).collect();
        let signatures: Vec<_> =
            signed.iter().zip(&weights).map(|((.., sig), w)| sig.mul_public(w)).collect();
        verify_aggregated(&keys, &hashes, &G1Point::sum(&signatures))
    };
    assert_eq!(batch(&signed), Ok(()));

    // Two wrong signatures whose errors cancel in a plain sum do not cancel in the batch.
    let mut forged = signed.clone();
    let generator = G1Point::generator();
    forged[0].2 = G1Point::sum([&forged[0].2, &generator]);
    forged[1].2 = G1Point::sum([&forged[1].2, &generator.neg()]);
    let (keys, hashes): (Vec<_>, Vec<_>) =
        forged.iter().map(|(key, hash, _)| (*key, *hash)).unzip();
    let plain_sum = G1Point::sum(forged.iter().map(|(.., signature)| signature));
    assert_eq!(verify_aggregated(&keys, &hashes, &plain_sum), Ok(()));
    assert_eq!(batch(&forged), Err(Bls24Error::VerificationFailed));
}

#[test]
fn points_times_public_numbers_stay_in_the_group() {
    let (g1, g2) = (G1Point::generator(), G2Point::generator());
    assert_eq!(g1.mul_public(&[]), G1Point::INFINITY);
    assert_eq!(g2.mul_public(&[0; 52]), G2Point::INFINITY);
    assert_eq!(g1.mul_public(&[1]), g1);
    assert_eq!(g2.mul_public(&[0, 2]), G2Point::sum([&g2, &g2]));
    assert_eq!(G1Point::INFINITY.mul_public(&[0xff; 16]), G1Point::INFINITY);
    for case in cases(&differential()["scalar_mul_g1"]) {
        let product = g1.mul_public(&bytes(&case["scalar"]));
        assert_eq!(hex(&product.to_bytes()), case["point"]);
        assert_eq!(G1Point::from_bytes(&product.to_bytes()), Ok(product));
    }
    for case in cases(&differential()["scalar_mul_g2"]) {
        let product = g2.mul_public(&bytes(&case["scalar"]));
        assert_eq!(hex(&product.to_bytes()), case["point"]);
        assert_eq!(G2Point::from_bytes(&product.to_bytes()), Ok(product));
    }
}

#[test]
fn sums_and_negatives() {
    let (g1, g2) = (G1Point::generator(), G2Point::generator());
    assert!(G1Point::sum([]).is_infinity() && G2Point::sum([]).is_infinity());
    assert_eq!(G1Point::sum([&g1]), g1);
    assert_eq!(G1Point::sum([&g1, &g1.neg()]), G1Point::INFINITY);
    assert_eq!(G2Point::sum([&g2, &g2.neg()]), G2Point::INFINITY);
    assert_eq!(G1Point::INFINITY.neg(), G1Point::INFINITY);
    assert_eq!(G2Point::sum([&g2, &G2Point::INFINITY]), g2);
    assert_eq!(hex(&G1Point::INFINITY.to_bytes()[..2]), "c000");
    assert_eq!(G2Point::from_bytes(&G2Point::INFINITY.to_bytes()), Ok(G2Point::INFINITY));
    assert_eq!(Fp4::ONE + Fp4::ZERO, Fp4::ONE);
}
