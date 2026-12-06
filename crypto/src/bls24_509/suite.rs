//
// This file is a part of rust-dashcore.
// SPDX-License-Identifier: CC0-1.0
// See the accompanying file LICENSE or https://creativecommons.org/publicdomain/zero/1.0
//

//! The vector suite `bls24-509`, which a reference script in plain integers writes for
//! every implementation of these signatures.
//!
//! The test writes every file of the suite again from the inputs alone, and then the
//! manifest, and compares the bytes. Points and verifications come from this module. The
//! operations on secret numbers, which the module does not have, are computed here with
//! integers, and secrets are multiplied with points as public numbers.

use std::collections::BTreeSet;

use hashes::bitcoin_hashes::hmac::HmacEngine;
use hashes::bitcoin_hashes::{sha384, HashEngine as _};
use hashes::{sha256, sha256d};
use hex_conservative::DisplayHex;
use serde_json::Value;

use super::curve::{Affine, Jacobian};
use super::g2::tests::COFACTOR;
use super::natural::Natural;
use super::scalar::tests::order;
use super::tests::{bytes, differential, hash, list};
use super::*;

const MANIFEST: &str = include_str!("../../tests/data/bls24_509/vectors/MANIFEST.json");

/// The SHA-256 of `MANIFEST.json` of the frozen suite.
const MANIFEST_SHA256: &str = "e7d54e5120961304b49433c96fee2a8aaf98f4a96ea23943686ced80f804dd01";

const FILES: [(&str, &str); 7] = [
    ("curve.json", include_str!("../../tests/data/bls24_509/vectors/curve.json")),
    ("encoding.json", include_str!("../../tests/data/bls24_509/vectors/encoding.json")),
    ("hash_to_curve.json", include_str!("../../tests/data/bls24_509/vectors/hash_to_curve.json")),
    ("keys.json", include_str!("../../tests/data/bls24_509/vectors/keys.json")),
    ("signatures.json", include_str!("../../tests/data/bls24_509/vectors/signatures.json")),
    ("aggregation.json", include_str!("../../tests/data/bls24_509/vectors/aggregation.json")),
    ("threshold.json", include_str!("../../tests/data/bls24_509/vectors/threshold.json")),
];

/// The earlier single file, which the manifest lists beside the suite.
const SINGLE_FILE: &str = include_str!("../../tests/data/bls24_509/bls24_vectors.json");

/// A JSON value that keeps the order of the keys of an object, as the suite is written.
#[derive(Clone, Debug, PartialEq)]
enum Json {
    Null,
    Bool(bool),
    /// An integer, as written
    Number(String),
    String(String),
    Array(Vec<Json>),
    Object(Vec<(String, Json)>),
}

impl Json {
    fn parse(text: &str) -> Self {
        let mut parser = Parser {
            bytes: text.as_bytes(),
            at: 0,
        };
        let value = parser.value();
        parser.skip_space();
        assert_eq!(parser.at, text.len(), "text after the JSON value");
        value
    }

    fn get(&self, key: &str) -> Option<&Json> {
        match self {
            Self::Object(fields) => fields.iter().find(|(name, _)| name == key).map(|(_, v)| v),
            _ => None,
        }
    }

    fn field(&self, key: &str) -> &Json {
        self.get(key).unwrap_or_else(|| panic!("no field {key}"))
    }

    fn items(&self) -> &[Json] {
        match self {
            Self::Array(items) => items,
            other => panic!("not an array: {other:?}"),
        }
    }

    fn text(&self) -> &str {
        match self {
            Self::String(text) => text,
            other => panic!("not a string: {other:?}"),
        }
    }

    fn value(&self) -> Value {
        serde_json::from_str(&self.write()).expect("the writer writes JSON")
    }

    /// Returns the text `json.dumps(value, indent=2)` of Python writes.
    fn write(&self) -> String {
        let mut out = String::new();
        self.write_into(&mut out, 0);
        out
    }

    fn write_into(&self, out: &mut String, depth: usize) {
        let indent = |out: &mut String, depth: usize| out.push_str(&" ".repeat(2 * depth));
        match self {
            Self::Null => out.push_str("null"),
            Self::Bool(value) => out.push_str(if *value {
                "true"
            } else {
                "false"
            }),
            Self::Number(digits) => out.push_str(digits),
            Self::String(text) => write_string(out, text),
            Self::Array(items) if items.is_empty() => out.push_str("[]"),
            Self::Object(fields) if fields.is_empty() => out.push_str("{}"),
            Self::Array(items) => {
                out.push_str("[\n");
                for (i, item) in items.iter().enumerate() {
                    indent(out, depth + 1);
                    item.write_into(out, depth + 1);
                    out.push_str(if i + 1 < items.len() {
                        ",\n"
                    } else {
                        "\n"
                    });
                }
                indent(out, depth);
                out.push(']');
            }
            Self::Object(fields) => {
                out.push_str("{\n");
                for (i, (name, value)) in fields.iter().enumerate() {
                    indent(out, depth + 1);
                    write_string(out, name);
                    out.push_str(": ");
                    value.write_into(out, depth + 1);
                    out.push_str(if i + 1 < fields.len() {
                        ",\n"
                    } else {
                        "\n"
                    });
                }
                indent(out, depth);
                out.push('}');
            }
        }
    }
}

/// Writes a string as Python's `json.dumps` does with `ensure_ascii`.
fn write_string(out: &mut String, text: &str) {
    out.push('"');
    for c in text.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            c if !(' '..='~').contains(&c) => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
}

struct Parser<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl Parser<'_> {
    fn skip_space(&mut self) {
        while self.bytes.get(self.at).is_some_and(u8::is_ascii_whitespace) {
            self.at += 1;
        }
    }

    fn eat(&mut self, expected: u8) {
        self.skip_space();
        assert_eq!(self.bytes[self.at], expected, "at byte {}", self.at);
        self.at += 1;
    }

    fn peek(&mut self) -> u8 {
        self.skip_space();
        self.bytes[self.at]
    }

    fn keyword(&mut self, word: &str, value: Json) -> Json {
        assert!(self.bytes[self.at..].starts_with(word.as_bytes()));
        self.at += word.len();
        value
    }

    fn value(&mut self) -> Json {
        match self.peek() {
            b'{' => {
                self.eat(b'{');
                let mut fields = Vec::new();
                while self.peek() != b'}' {
                    if !fields.is_empty() {
                        self.eat(b',');
                    }
                    let name = self.string();
                    self.eat(b':');
                    fields.push((name, self.value()));
                }
                self.eat(b'}');
                Json::Object(fields)
            }
            b'[' => {
                self.eat(b'[');
                let mut items = Vec::new();
                while self.peek() != b']' {
                    if !items.is_empty() {
                        self.eat(b',');
                    }
                    items.push(self.value());
                }
                self.eat(b']');
                Json::Array(items)
            }
            b'"' => Json::String(self.string()),
            b't' => self.keyword("true", Json::Bool(true)),
            b'f' => self.keyword("false", Json::Bool(false)),
            b'n' => self.keyword("null", Json::Null),
            _ => {
                let start = self.at;
                while self.bytes.get(self.at).is_some_and(|b| b.is_ascii_digit() || *b == b'-') {
                    self.at += 1;
                }
                assert!(self.at > start, "no value at byte {start}");
                Json::Number(
                    String::from_utf8(self.bytes[start..self.at].to_vec()).expect("digits"),
                )
            }
        }
    }

    fn string(&mut self) -> String {
        self.eat(b'"');
        let mut out = String::new();
        loop {
            let b = self.bytes[self.at];
            self.at += 1;
            match b {
                b'"' => return out,
                b'\\' => {
                    let escaped = self.bytes[self.at];
                    self.at += 1;
                    out.push(match escaped {
                        b'n' => '\n',
                        b'r' => '\r',
                        b't' => '\t',
                        b'b' => '\u{8}',
                        b'f' => '\u{c}',
                        b'u' => {
                            let digits = std::str::from_utf8(&self.bytes[self.at..self.at + 4])
                                .expect("hex digits");
                            self.at += 4;
                            char::from_u32(u32::from_str_radix(digits, 16).expect("hex"))
                                .expect("a character")
                        }
                        other => other as char,
                    });
                }
                b => out.push(b as char),
            }
        }
    }
}

fn s(text: impl Into<String>) -> Json {
    Json::String(text.into())
}

fn hex(bytes: &[u8]) -> Json {
    s(bytes.to_lower_hex_string())
}

fn object(fields: Vec<(&str, Json)>) -> Json {
    Json::Object(fields.into_iter().map(|(name, value)| (name.to_owned(), value)).collect())
}

fn fp_hex(element: fp::Fp) -> Json {
    hex(&element.to_be_bytes())
}

fn fp4_hex(element: tower::Fp4) -> Json {
    Json::Array(element.coefficients().into_iter().map(fp_hex).collect())
}

fn point_json(point: &Affine<fp::Fp>) -> Json {
    object(vec![("x", fp_hex(point.x)), ("y", fp_hex(point.y))])
}

fn number(value: &Natural, len: usize) -> Json {
    hex(&value.to_be_bytes(len))
}

/// Returns the name the suite has for a refusal of this module.
fn reason(error: Bls24Error) -> &'static str {
    match error {
        Bls24Error::VerificationFailed => "not_verified",
        Bls24Error::InvalidLength(_) => "wrong_size",
        Bls24Error::NotCompressed => "not_compressed",
        Bls24Error::InfinityWithSign => "infinity_with_sign",
        Bls24Error::InfinityNotZero => "infinity_not_zero",
        Bls24Error::CoordinateNotBelowModulus => "coordinate_not_below_p",
        Bls24Error::NotOnCurve => "not_on_curve",
        Bls24Error::NotInSubgroup => "not_in_subgroup",
        Bls24Error::PointAtInfinity => "is_infinity",
        Bls24Error::MessageRepeated => "message_repeated",
        Bls24Error::IdZero => "id_zero",
        Bls24Error::IdRepeated => "id_repeated",
        Bls24Error::EmptyInput | Bls24Error::LengthMismatch => {
            panic!("the suite has no case of {error:?}")
        }
    }
}

type Outcome = Result<Json, &'static str>;

fn g1(value: &Value) -> Result<G1Point, &'static str> {
    G1Point::from_bytes(&bytes(value)).map_err(reason)
}

fn g2(value: &Value) -> Result<G2Point, &'static str> {
    G2Point::from_bytes(&bytes(value)).map_err(reason)
}

fn g1_list(value: &Value) -> Result<Vec<G1Point>, &'static str> {
    list(value, g1).into_iter().collect()
}

fn g2_list(value: &Value) -> Result<Vec<G2Point>, &'static str> {
    list(value, g2).into_iter().collect()
}

fn verified(result: Result<(), Bls24Error>) -> Outcome {
    result.map_err(reason)?;
    Ok(object(vec![("verified", Json::Bool(true))]))
}

fn not_infinity(is_infinity: bool) -> Result<(), &'static str> {
    if is_infinity {
        Err("is_infinity")
    } else {
        Ok(())
    }
}

/// Refuses bytes that are no secret key: 52 bytes of a number above zero and below `r`.
fn secret(value: &Value) -> Result<Vec<u8>, &'static str> {
    let data = bytes(value);
    if data.len() != 52 {
        return Err("wrong_size");
    }
    let number = Natural::from_be_bytes(&data);
    if number == Natural::from(0) {
        return Err("secret_zero");
    }
    if number >= order() {
        return Err("secret_not_below_r");
    }
    Ok(data)
}

fn mod_order(value: &Natural) -> Natural {
    value % &order()
}

/// Returns the polynomial with these coefficients, lowest first, at `x`, modulo `r`.
fn evaluate(coefficients: &[Natural], x: &Natural) -> Natural {
    coefficients.iter().rev().fold(Natural::from(0), |sum, c| mod_order(&(&(&sum * x) + c)))
}

fn hmac_sha384(key: &[u8], parts: &[&[u8]]) -> Vec<u8> {
    let mut engine = HmacEngine::<sha384::HashEngine>::new(key);
    for part in parts {
        engine.input(part);
    }
    engine.finalize().as_ref().to_vec()
}

/// KeyGen of the IETF BLS signature draft with SHA-384, `L = 77` and an empty `key_info`.
/// Returns the secret and the salt, PRK and OKM of the round that gave it.
fn key_gen(seed: &[u8]) -> (Natural, [Vec<u8>; 3]) {
    let mut salt = b"BLS-SIG-KEYGEN-SALT-".to_vec();
    loop {
        salt = sha384::Hash::hash(&salt).to_byte_array().to_vec();
        let prk = hmac_sha384(&salt, &[seed, &[0]]);
        let mut okm = Vec::new();
        let mut block = Vec::new();
        for counter in 1..=2 {
            block = hmac_sha384(&prk, &[&block, &[0, 77], &[counter]]);
            okm.extend_from_slice(&block);
        }
        okm.truncate(77);
        let secret = mod_order(&Natural::from_be_bytes(&okm));
        if secret != Natural::from(0) {
            return (secret, [salt, prk, okm]);
        }
    }
}

fn sha256d_of(parts: &[&[u8]]) -> [u8; 32] {
    sha256d::Hash::hash(&parts.concat()).to_byte_array()
}

/// Recomputes how an `m_pop` was made from what the suite gives of it, and checks that it
/// is the `m_pop` of the case. Returns the construction as the suite writes it.
fn pop_construction(key: &G2Point, given: &Json, m_pop: &[u8]) -> Json {
    let encoding = key.to_bytes();
    let key_id = sha256d_of(&[&[0x05, 0xfd, 0x00, 0x01], &encoding]);
    let chain_id = bytes(&given.field("chain_id").value());
    let anchor_type = given.field("anchor_type").clone();
    let mut fields = vec![
        ("public_key", hex(&encoding)),
        ("key_id", hex(&key_id)),
        ("chain_id", hex(&chain_id)),
        ("anchor_type", anchor_type.clone()),
    ];
    let (anchor, type_byte) = match anchor_type {
        Json::Number(ref digits) if digits == "1" => (bytes(&given.field("anchor").value()), 1),
        Json::Number(ref digits) if digits == "2" => {
            let parts: Vec<Vec<u8>> = ["key_id_owner", "pub_key_operator", "key_id_voting"]
                .iter()
                .map(|name| bytes(&given.field(name).value()))
                .collect();
            let refs: Vec<&[u8]> = parts.iter().map(Vec::as_slice).collect();
            (sha256d_of(&refs).to_vec(), 2)
        }
        other => panic!("an anchor type of no meaning: {other:?}"),
    };
    fields.push(("anchor", hex(&anchor)));
    if type_byte == 2 {
        for name in ["key_id_owner", "pub_key_operator", "key_id_voting"] {
            fields.push((name, given.field(name).clone()));
        }
    }
    let purpose = b"DashPQMN/pop/v1";
    let rebuilt = sha256d_of(&[
        &[purpose.len() as u8],
        purpose,
        &chain_id,
        &[0x04, type_byte],
        &anchor,
        &key_id,
    ]);
    assert_eq!(rebuilt[..], *m_pop, "the m_pop of the case is not the one its construction makes");
    object(fields)
}

fn constant(input: &Value) -> Json {
    let seed_abs = Natural::from(SEED_ABS);
    let one = Natural::from(1);
    match input["name"].as_str().expect("a name") {
        "x" => object(vec![
            ("negative", Json::Bool(true)),
            ("magnitude", hex(&SEED_ABS.to_be_bytes())),
        ]),
        "p" => object(vec![("value", number(&Natural::from_words(&fp::MODULUS), 64))]),
        "r" => object(vec![("value", number(&order(), 52))]),
        "h" => {
            let cofactor = (&seed_abs + &one).pow(2).divided_exactly_by(&Natural::from(3));
            object(vec![("value", number(&cofactor, 13))])
        }
        "h2" => {
            let point = g2::decode_on_curve(&bytes(&input["point"])).expect("a point of the twist");
            let times = |n: &Natural| Jacobian::from(point).mul_be_bytes(&n.to_be_bytes(256));
            assert!(times(&(&*COFACTOR * &order())).is_infinity());
            assert!(!times(&order()).is_infinity());
            object(vec![("value", number(&COFACTOR, 204))])
        }
        "h_eff" => object(vec![("value", number(&(&seed_abs + &one), 8))]),
        "twist_b" => object(vec![("value", fp4_hex(g2::B))]),
        "g1_generator" => {
            let generator = G1Point::generator();
            object(vec![
                ("x", fp_hex(generator.0.x)),
                ("y", fp_hex(generator.0.y)),
                ("encoded", hex(&generator.to_bytes())),
            ])
        }
        "g2_generator" => {
            let generator = G2Point::generator();
            object(vec![
                ("x", fp4_hex(generator.0.x)),
                ("y", fp4_hex(generator.0.y)),
                ("encoded", hex(&generator.to_bytes())),
            ])
        }
        other => panic!("an unknown constant: {other}"),
    }
}

fn weighted_sum<P: Copy>(points: &[P], factors: &Value, mul: impl Fn(&P, &[u8]) -> P) -> Vec<P> {
    points.iter().zip(list(factors, bytes)).map(|(point, factor)| mul(point, &factor)).collect()
}

/// Returns the output of an operation on an input, or why it is refused, and sets what
/// the suite gives beside the case. `given` is the case's own `reference_only`, of which
/// only the inputs of an `m_pop` are taken.
fn run(operation: &str, input: &Value, given: Option<&Json>, beside: &mut Option<Json>) -> Outcome {
    Ok(match operation {
        "constant" => constant(input),
        "g1_check" => object(vec![("infinity", Json::Bool(g1(&input["encoding"])?.is_infinity()))]),
        "g2_check" => object(vec![("infinity", Json::Bool(g2(&input["encoding"])?.is_infinity()))]),
        "g2_sign_of_ordinate" => {
            let point = g2::decode_on_curve(&bytes(&input["encoding"])).map_err(reason)?;
            *beside = Some(object(vec![("y", fp4_hex(point.y))]));
            let sum = Jacobian::from(point).add(&Jacobian::from(G2Point::generator().0));
            object(vec![("sum_with_generator", hex(&g2::encode(&sum.to_affine())))])
        }
        "g1_weighted_sum" => {
            let products =
                weighted_sum(&g1_list(&input["points"])?, &input["factors"], G1Point::mul_public);
            object(vec![("point", hex(&G1Point::sum(&products).to_bytes()))])
        }
        "g2_weighted_sum" => {
            let products =
                weighted_sum(&g2_list(&input["points"])?, &input["factors"], G2Point::mul_public);
            object(vec![("point", hex(&G2Point::sum(&products).to_bytes()))])
        }
        "hash_to_g1" => {
            let (dst, message) = (bytes(&input["dst"]), bytes(&input["message"]));
            let [u0, u1] = hash_to_curve::hash_to_field(&message, &dst);
            let (q0, q1) = (hash_to_curve::map_to_curve(u0), hash_to_curve::map_to_curve(u1));
            let sum = Jacobian::from(q0).add(&Jacobian::from(q1)).to_affine();
            *beside = Some(object(vec![
                ("q0", point_json(&q0)),
                ("q1", point_json(&q1)),
                ("sum", point_json(&sum)),
            ]));
            let point = hash_to_curve::hash_to_g1(&message, &dst);
            object(vec![
                ("uniform_bytes", hex(&hash_to_curve::expand_message_xmd(&message, &dst))),
                ("u0", fp_hex(u0)),
                ("u1", fp_hex(u1)),
                ("x", fp_hex(point.x)),
                ("y", fp_hex(point.y)),
                ("point", hex(&g1::encode(&point))),
            ])
        }
        "secret_key_check" => {
            secret(&input["secret"])?;
            object(vec![])
        }
        "secret_key_from_seed" => {
            let seed = bytes(&input["seed"]);
            if seed.len() < 32 {
                return Err("seed_too_short");
            }
            let (secret, [salt, prk, okm]) = key_gen(&seed);
            *beside =
                Some(object(vec![("salt", hex(&salt)), ("prk", hex(&prk)), ("okm", hex(&okm))]));
            let key = G2Point::generator().mul_public(&secret.to_be_bytes(52));
            object(vec![("secret", number(&secret, 52)), ("public_key", hex(&key.to_bytes()))])
        }
        "secret_key_public_key" => {
            let key = G2Point::generator().mul_public(&secret(&input["secret"])?);
            object(vec![("public_key", hex(&key.to_bytes()))])
        }
        "secret_key_add" => {
            let [a, b] = ["a", "b"].map(|name| Natural::from_be_bytes(&bytes(&input[name])));
            object(vec![("sum", number(&mod_order(&(&a + &b)), 52))])
        }
        "secret_key_sign" => {
            let secret = secret(&input["secret"])?;
            let hashed = G1Point(hash_to_curve::hash_to_g1(&hash(&input["message"]), SIG_DST));
            object(vec![("signature", hex(&hashed.mul_public(&secret).to_bytes()))])
        }
        "secret_key_prove_possession" => {
            let secret = secret(&input["secret"])?;
            let m_pop: [u8; 32] = bytes(&input["m_pop"]).try_into().map_err(|_| "wrong_size")?;
            let key = G2Point::generator().mul_public(&secret);
            *beside = given.map(|given| pop_construction(&key, given, &m_pop));
            let hashed = G1Point(hash_to_curve::hash_to_g1(&m_pop, POP_DST));
            object(vec![("proof", hex(&hashed.mul_public(&secret).to_bytes()))])
        }
        "verify" => {
            let (key, signature) = (g2(&input["public_key"])?, g1(&input["signature"])?);
            return verified(verify(&key, &hash(&input["message"]), &signature));
        }
        "verify_possession" => {
            let key = g2(&input["public_key"])?;
            let m_pop = bytes(&input["m_pop"]);
            *beside = given.map(|given| pop_construction(&key, given, &m_pop));
            let proof = g1(&input["proof"])?;
            let m_pop: [u8; 32] = m_pop.try_into().map_err(|_| "wrong_size")?;
            return verified(verify_possession(&key, &proof, &m_pop));
        }
        "verify_aggregated" => {
            let keys = g2_list(&input["public_keys"])?;
            let hashes = list(&input["messages"], hash);
            return verified(verify_aggregated(&keys, &hashes, &g1(&input["signature"])?));
        }
        "aggregate_public_keys" => {
            let sum = G2Point::sum(&g2_list(&input["public_keys"])?);
            not_infinity(sum.is_infinity())?;
            object(vec![("public_key", hex(&sum.to_bytes()))])
        }
        "aggregate_signatures" => {
            let sum = G1Point::sum(&g1_list(&input["signatures"])?);
            not_infinity(sum.is_infinity())?;
            object(vec![("signature", hex(&sum.to_bytes()))])
        }
        "secret_key_share" => {
            let id = hash(&input["id"]);
            let x = Natural::from_be_bytes(&id);
            if x == Natural::from(0) {
                return Err("id_zero");
            }
            *beside = Some(object(vec![("id_as_number", number(&x, 52))]));
            let coefficients = list(&input["coefficients"], |c| Natural::from_be_bytes(&bytes(c)));
            object(vec![("share", number(&evaluate(&coefficients, &x), 52))])
        }
        "public_key_share" => {
            let vector = g2_list(&input["verification_vector"])?;
            let share = public_key_share(&vector, &hash(&input["id"])).map_err(reason)?;
            object(vec![("public_key", hex(&share.to_bytes()))])
        }
        "secret_key_share_verify" => {
            let vector = g2_list(&input["verification_vector"])?;
            let committed = public_key_share(&vector, &hash(&input["id"])).map_err(reason)?;
            let share = secret(&input["share"])?;
            if G2Point::generator().mul_public(&share) != committed {
                return Err("not_verified");
            }
            object(vec![("verified", Json::Bool(true))])
        }
        "recover_signature" => {
            let shares = g1_list(&input["signature_shares"])?;
            let recovered = recover(&shares, &list(&input["ids"], hash)).map_err(reason)?;
            object(vec![("signature", hex(&recovered.to_bytes()))])
        }
        "revealed_shares_verify" => {
            let vector = g2_list(&input["verification_vector"])?;
            let xs = list(&input["ids"], |id| Natural::from_be_bytes(&hash(id)));
            if xs.contains(&Natural::from(0)) {
                return Err("id_zero");
            }
            let shares: Vec<Natural> = list(&input["shares"], secret)
                .into_iter()
                .map(|share| share.map(|share| Natural::from_be_bytes(&share)))
                .collect::<Result<_, _>>()?;
            let weights = list(&input["weights"], |w| Natural::from_be_bytes(&bytes(w)));
            let mut factors: Vec<Natural> = (0..vector.len())
                .map(|j| {
                    xs.iter().zip(&weights).fold(Natural::from(0), |sum, (x, w)| {
                        let power = (0..j).fold(Natural::from(1), |p, _| mod_order(&(&p * x)));
                        mod_order(&(&sum + &(w * &power)))
                    })
                })
                .collect();
            let weighted = shares
                .iter()
                .zip(&weights)
                .fold(Natural::from(0), |sum, (s, w)| mod_order(&(&sum + &(w * s))));
            factors.push(mod_order(&(&order() - &weighted)));
            let points = vector.iter().copied().chain([G2Point::generator()]);
            let products: Vec<G2Point> = points
                .zip(&factors)
                .map(|(point, factor)| point.mul_public(&factor.to_be_bytes(52)))
                .collect();
            let factors = Json::Array(factors.iter().map(|f| number(f, 52)).collect());
            if !G2Point::sum(&products).is_infinity() {
                *beside = Some(object(vec![("factors", factors)]));
                return Err("not_verified");
            }
            object(vec![("factors", factors), ("verified", Json::Bool(true))])
        }
        other => panic!("an operation without a function: {other}"),
    })
}

/// Writes a file of the suite again: each case with its inputs, and with the output or the
/// refusal and the values beside it that this test computes.
fn reproduce(
    original: &Json,
    operations: &mut BTreeSet<String>,
    reasons: &mut BTreeSet<String>,
) -> Json {
    let mut file = original.clone();
    let Json::Object(fields) = &mut file else {
        panic!("a file is an object")
    };
    let (_, groups) = fields.iter_mut().find(|(name, _)| name == "groups").expect("groups");
    let Json::Array(groups) = groups else {
        panic!("groups is an array")
    };
    for group in groups {
        let operation = group.field("operation").text().to_owned();
        operations.insert(operation.clone());
        let Json::Object(group_fields) = group else {
            panic!("a group is an object")
        };
        let (_, cases) = group_fields.iter_mut().find(|(name, _)| name == "cases").expect("cases");
        let Json::Array(cases) = cases else {
            panic!("cases is an array")
        };
        for case in cases {
            let input = case.field("input").clone();
            let mut beside = None;
            let outcome = run(&operation, &input.value(), case.get("reference_only"), &mut beside);
            let mut written = vec![
                ("id", case.field("id").clone()),
                ("description", case.field("description").clone()),
                ("input", input),
            ];
            match outcome {
                Ok(output) => written.push(("output", output)),
                Err(refused) => {
                    reasons.insert(refused.to_owned());
                    written.push(("valid", Json::Bool(false)));
                    written.push(("reason", s(refused)));
                }
            }
            if let Some(beside) = beside {
                written.push(("reference_only", beside));
            }
            let written = object(written);
            assert_eq!(written.write(), case.write(), "{}", case.field("id").text());
            *case = written;
        }
    }
    file
}

fn sha256_hex(text: &str) -> String {
    sha256::Hash::hash(text.as_bytes()).to_string()
}

/// The suite and its manifest, written again byte for byte: the SHA-256 of the manifest is
/// the hash the specification names.
#[test]
fn suite_and_manifest_are_written_again_byte_for_byte() {
    let manifest = Json::parse(MANIFEST);
    let mut operations = BTreeSet::new();
    let mut reasons = BTreeSet::new();
    let mut listed = Vec::new();
    let mut total = 0;
    for (name, content) in FILES {
        let original = Json::parse(content);
        let text = reproduce(&original, &mut operations, &mut reasons).write() + "\n";
        assert_eq!(text, content, "{name}");
        let cases: usize =
            original.field("groups").items().iter().map(|g| g.field("cases").items().len()).sum();
        total += cases;
        listed.push((
            name.to_owned(),
            object(vec![
                ("sha256", s(sha256_hex(&text))),
                ("cases", Json::Number(cases.to_string())),
            ]),
        ));
    }
    let written = object(vec![
        ("suite", s("bls24-509")),
        ("format", Json::Number("1".to_owned())),
        ("generator", manifest.field("generator").clone()),
        ("generator_sha256", manifest.field("generator_sha256").clone()),
        ("reasons", manifest.field("reasons").clone()),
        ("files", Json::Object(listed)),
        (
            "other_files",
            object(vec![(
                "bls24_vectors.json",
                object(vec![("sha256", s(sha256_hex(SINGLE_FILE)))]),
            )]),
        ),
    ]);
    let text = written.write() + "\n";
    assert_eq!(text, MANIFEST);
    assert_eq!(sha256_hex(&text), MANIFEST_SHA256);
    assert_eq!(total, 270);

    // Every operation has a function here, and every reason of the manifest is met.
    assert_eq!(operations.len(), 23);
    let all: BTreeSet<String> =
        manifest.field("reasons").items().iter().map(|r| r.text().to_owned()).collect();
    assert_eq!(reasons, all);

    // The differential cases are by the script that wrote the suite.
    assert_eq!(manifest.field("generator_sha256").value(), differential()["reference_sha256"]);
}

#[test]
fn writer_is_that_of_python() {
    let text = "{\n  \"a\": [],\n  \"b\": {},\n  \"c\": [\n    1,\n    true,\n    null,\n    \"q\\\"\\\\\"\n  ]\n}";
    assert_eq!(Json::parse(text).write(), text);
}
