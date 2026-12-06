"""Writes differential.json: what Dash Core's reference script computes for random inputs.

    python3 differential.py <dash>/contrib/bls24 > differential.json

The reference script, contrib/bls24/reference.py of Dash Core, is the oracle: it computes
every expected value below with plain integers and affine formulas. Nothing here comes from
the implementation under test. The inputs are drawn from a fixed seed, so the output is the
same on every run.
"""

import hashlib
import json
import random
import sys

sys.path.insert(0, sys.argv[1])
import reference as ref  # noqa: E402

P, R = ref.P, ref.R
rng = random.Random(0x424C533234353039)


def scalar_hex(k):
    return k.to_bytes(52, "big").hex()


def g1(point):
    return ref.encode(point, 64).hex()


def g2(point):
    return ref.encode(point, 256).hex()


def random_scalar():
    return rng.randrange(1, R)


def random_bytes(n):
    return bytes(rng.randrange(256) for _ in range(n))


def decode_case(encoding):
    size = len(encoding)
    try:
        point = ref.decode(encoding, size)
    except ValueError as reason:
        return {"encoding": encoding.hex(), "reason": str(reason)}
    case = {"encoding": encoding.hex(), "reason": None, "infinity": point is None}
    if point is not None:
        case["y"] = [f"{c:0128x}" for c in ref.flatten(point[1])]
    return case


def curve_point(curve, size):
    """A point of the curve with a random x, in the group or not"""
    f = curve.f
    while True:
        x = rng.randrange(P) if size == 64 else ((rng.randrange(P), rng.randrange(P)), (rng.randrange(P), rng.randrange(P)))
        y = ref.field_sqrt(f, f.add(f.mul(f.mul(x, x), x), curve.b))
        if y is not None:
            return (x, y if rng.randrange(2) else f.neg(y))


def with_flags(encoding, flags):
    return bytes([(encoding[0] & 0x1f) | flags]) + encoding[1:]


def decode_cases(curve, size, generator, count):
    cases = []
    for _ in range(count):
        # anything at all
        cases.append(decode_case(random_bytes(size)))
        # every combination of the flags over a random body, and over a body of zeros
        flags = rng.randrange(8) << 5
        cases.append(decode_case(with_flags(random_bytes(size), flags)))
        cases.append(decode_case(with_flags(bytes(size), flags)))
        # a point of the curve, which is outside the group but by a rare chance
        cases.append(decode_case(ref.encode(curve_point(curve, size), size)))
        # a point of the group with either flag for y
        point = curve.mul(generator, random_scalar())
        cases.append(decode_case(ref.encode(point, size)))
        cases.append(decode_case(with_flags(ref.encode(point, size), 0x80 | rng.randrange(2) << 5)))
        # a coordinate at or just around p
        position = rng.randrange(size // 64)
        encoding = bytearray(ref.encode(point, size))
        encoding[64 * position:64 * (position + 1)] = (P + rng.randrange(-2, 3)).to_bytes(64, "big")
        encoding[0] |= 0x80
        cases.append(decode_case(bytes(encoding)))
    return cases


def fp24_hex(a):
    return [f"{c:0128x}" for c in a]


def main():
    out = {"scalar_mul_g1": [], "scalar_mul_g2": [], "hash_to_curve": [], "signatures": [], "pairings": []}
    for k in [1, 2, 3, R - 1, R - 2] + [random_scalar() for _ in range(6)]:
        out["scalar_mul_g1"].append({"scalar": scalar_hex(k), "point": g1(ref.E1.mul(ref.G1_GENERATOR, k))})
    for k in [1, 2, 3, R - 1] + [random_scalar() for _ in range(4)]:
        out["scalar_mul_g2"].append({"scalar": scalar_hex(k), "point": g2(ref.E2.mul(ref.G2_GENERATOR, k))})

    for length in [0, 1, 31, 32, 33, 47, 48, 49, 127, 128, 129, 255, 256, 257, 1000]:
        for dst in (ref.SIG_DST, ref.POP_DST):
            message = random_bytes(length)
            out["hash_to_curve"].append({"dst": dst.decode(), "message": message.hex(), "point": g1(ref.hash_to_g1(message, dst))})

    for _ in range(6):
        secret, message = random_scalar(), random_bytes(32)
        public, signature = ref.public_key(secret), ref.sign(secret, message)
        assert ref.verify(public, message, signature)
        other = random_bytes(32)
        assert not ref.verify(public, other, signature)
        out["signatures"].append({"secret": scalar_hex(secret), "public_key": g2(public), "message": message.hex(), "signature": g1(signature),
                                  "other_message": other.hex()})

    # e(a * g1, b * g2) to the power 3, in F_p[w] / (w^24 - 2 * w^12 + 2), coefficients lowest first. The reference
    # runs its loop over |x|, which gives the inverse of the pairing, as does the implementation.
    exponent = 3 * (P**24 - 1) // R
    for a, b in [(1, 1), (2, 1), (1, 2), (R - 1, 1)] + [(random_scalar(), random_scalar()) for _ in range(3)]:
        on_curve, on_twist = ref.E1.mul(ref.G1_GENERATOR, a), ref.E2.mul(ref.G2_GENERATOR, b)
        value = ref.fp24_pow(ref.miller_loop(on_twist, on_curve), exponent)
        out["pairings"].append({"a": scalar_hex(a), "b": scalar_hex(b), "g1": g1(on_curve), "g2": g2(on_twist), "value": fp24_hex(value)})

    out["decode_g1"] = decode_cases(ref.E1, 64, ref.G1_GENERATOR, 12)
    out["decode_g2"] = decode_cases(ref.E2, 256, ref.G2_GENERATOR, 4)

    # A polynomial of degree 3 over seven members: signature shares, public key shares, recoveries
    coefficients = [random_scalar() for _ in range(4)]
    ids = [random_bytes(32) for _ in range(6)] + [bytes(31) + b"\x01"]
    message = random_bytes(32)
    shares = [ref.sign(ref.secret_share(coefficients, member_id), message) for member_id in ids]
    threshold = {"message": message.hex(), "ids": [member_id.hex() for member_id in ids],
                 "verification_vector": [g2(ref.public_key(c)) for c in coefficients],
                 "public_key_shares": [g2(ref.public_key(ref.secret_share(coefficients, member_id))) for member_id in ids],
                 "signature_shares": [g1(share) for share in shares], "recoveries": []}
    for size in (1, 2, 3, 4, 4, 4, 5, 7):
        members = rng.sample(range(len(ids)), size)
        recovered = ref.recover([(ids[i], shares[i]) for i in members])
        threshold["recoveries"].append({"members": members, "recovered": g1(recovered),
                                        "valid": ref.verify(ref.public_key(coefficients[0]), message, recovered)})
    assert [r["valid"] for r in threshold["recoveries"]] == [False] * 3 + [True] * 5
    out["threshold"] = threshold

    # The map at the inputs where it has nothing to invert, at the ends of the field and at random ones
    third = pow(3, -1, P)
    out["map_to_curve"] = []
    for u in [0, third, P - third, 1, P - 1, 2, P - 2] + [rng.randrange(P) for _ in range(8)]:
        x, y = ref.map_to_curve_svdw(u)
        out["map_to_curve"].append({"u": f"{u:0128x}", "x": f"{x % P:0128x}", "y": f"{y % P:0128x}"})

    # Proofs of possession over a 32-byte m_pop alone, under the tag of proofs. Refused beside each: the same proof
    # for another m_pop or another key, the key's signature of m_pop under the tag of signatures, and a proof over the
    # key's encoding followed by m_pop, the form before the freeze.
    out["possession"] = []
    for _ in range(4):
        secret, other_secret = random_scalar(), random_scalar()
        m_pop, other_m_pop = random_bytes(32), random_bytes(32)
        public = ref.public_key(secret)
        proof = ref.prove_possession(secret, m_pop)
        signature = ref.sign(secret, m_pop)
        earlier = ref.E1.mul(ref.hash_to_g1(ref.encode(public, 256) + m_pop, ref.POP_DST), secret)
        assert ref.verify_possession(public, proof, m_pop)
        assert not ref.verify_possession(public, proof, other_m_pop)
        assert not ref.verify_possession(public, signature, m_pop)
        assert not ref.verify_possession(public, earlier, m_pop)
        out["possession"].append({"secret": scalar_hex(secret), "public_key": g2(public), "m_pop": m_pop.hex(), "proof": g1(proof),
                                  "other_m_pop": other_m_pop.hex(), "other_public_key": g2(ref.public_key(other_secret)),
                                  "signature_of_m_pop": g1(signature), "proof_of_key_and_m_pop": g1(earlier)})

    out["reference_sha256"] = hashlib.sha256(open(ref.__file__, "rb").read()).hexdigest()
    json.dump(out, sys.stdout, indent=1)
    sys.stdout.write("\n")


if __name__ == "__main__":
    main()
