#!/usr/bin/env python3
"""Records what Dash Core's own UniValue says about a set of settings.json documents (BL-68).

Not part of Core. Compiles univalue-judge.cpp with the four UniValue sources of a Core tag, runs it
over the fixed cases below, random documents and random mutations of the fixed cases, and writes one
`document<TAB>verdict` a line. tests/core_judges.rs replays the file. To record it again:
  python3 dash-coreimport/scripts/univalue-capture.py --core <dash checkout> --tag v24.0.7 \\
      --out dash-coreimport/tests/data/univalue-v24/cases.txt
A larger --documents and --mutations with another --seed make a wider search; replay it the same way.
"""
import argparse
import pathlib
import random
import subprocess
import tempfile

SOURCES = ["include/univalue.h", "include/univalue_escapes.h", "include/univalue_utffilter.h",
           "lib/univalue.cpp", "lib/univalue_get.cpp", "lib/univalue_read.cpp", "lib/univalue_write.cpp"]

NUMBERS = [b"0", b"-0", b"-", b"1.", b"1.5", b"1e", b"1e+", b"1E-7", b"01", b"-01", b"0.0e0", b"1e400",
           b"2147483647", b"2147483648", b"-2147483648", b"-2147483649", b"9223372036854775807",
           b"9223372036854775808", b"-9223372036854775808", b"-9223372036854775809",
           b"123456789012345678901234567890"]
WORDS = [b"null", b"nul", b"true", b"truex", b"false", b"fals"]
STRINGS = [b'""', b'"a"', b'"\\u0000"', b'"\\ud800"', b'"\\udc00"', b'"\\uD834\\uDD1E"', b'"\\ud834\\u0041"',
           b'"\\u00e9"', b'"\xc3\xa9"', b'"\xc0\x80"', b'"\xc1\xbf"', b'"\xed\xa0\x80"',
           b'"\xed\xa0\x80\xed\xb0\x80"', b'"\xf4\x90\x80\x80"', b'"\xf7\xbf\xbf\xbf"',
           b'"\xf8\x88\x80\x80\x80"', b'"\x80"', b'"\xe2\x82"', b'"\x7f"', b'"\\/\\b\\f\\n\\r\\t\\"\\\\"',
           b'"\\x"', b'"\\u12"', b'"\\u12G4"', b'"\\uABCD"']
NESTED = [b"[]", b"[1,]", b"[,1]", b"[1,,2]", b"[1 2]", b"{}", b'{"a":1,}', b'{"a":1,"a":2}',
          b'{"a":{"b":1,"b":2}}', b'{"a" 1}', b'{"a":}', b"{:1}", b"{1:1}", b"[[[]]]", b'["a":1]',
          b'{"a":[]:1}', b"[[] []]", b"[]]", b'{"a":1]', b"[1}"]
KEYS = [b'"a"', b'"b"', b'"c d"', b'""', b'"\\u0061"', b'"\xc3\xa9"']
VALUES = NUMBERS + WORDS + STRINGS + NESTED
SPACES = [b" ", b"\t", b"\n", b"\r", b"\x0c", b"\x0b", b"\x00"]
ALPHABET = (b'{}[],:"\\/ -+.eE0123456789ntrufalsuxDd\x00\x01\x08\x09\x0a\x0b\x0c\x0d\x1f\x7f\x80\xbf\xc0'
            b'\xc1\xc2\xdf\xe0\xed\xef\xf0\xf4\xf5\xf7\xf8\xff')


def fixed_cases():
    cases = {b"", b"[1]", b'"x"', b"1", b"-", b'{"a":1,"a":2}', b'{"a":1,"b":{"a":1,"a":2}}',
             b'{"k":["a","b"]}', b'{"k":["a);str(b"]}'}
    for value in VALUES:
        cases |= {value, b'{"k":' + value, b'{"k":' + value + b"} x", b' {"k":' + value + b"}\n",
                  b'{"k":' + value + b"}"}
    for space in SPACES:
        cases |= {b'{"k":' + space + b"1}", b'{"k":1' + space + b"}", space + b"{}", b"{}" + space}
    for depth in (511, 512, 513):  # MAX_JSON_DEPTH is 512
        cases.add(b'{"k":' + b"[" * (depth - 1) + b"]" * (depth - 1) + b"}")
        cases.add(b'{"k":' * (depth - 1) + b"{}" + b"}" * (depth - 1))
    return cases


def document(rng, depth=0):
    """A random value, mostly one Core reads."""
    space = b"".join(rng.choices(SPACES[:4], k=rng.choice((0, 0, 0, 1, 2))))
    kind = rng.randrange(5) if depth else 4
    if kind < 3 or depth == 4:
        return space + rng.choice(rng.choice((NUMBERS, WORDS, STRINGS, STRINGS)))
    items = [document(rng, depth + 1) + space for _ in range(rng.randrange(4))]
    if kind == 3:
        return space + b"[" + b",".join(items) + b"]"
    return b"{" + b",".join(rng.choice(KEYS) + space + b":" + item for item in items) + b"}" + space


def mutate(rng, case):
    out = bytearray(case)
    for _ in range(rng.randint(1, 4)):
        kind, at = rng.randrange(4), rng.randint(0, len(out))
        if kind == 0:
            out.insert(at, rng.choice(ALPHABET))
        elif kind == 1 and out:
            del out[min(at, len(out) - 1)]
        elif kind == 2 and out:
            out[min(at, len(out) - 1)] = rng.choice(ALPHABET)
        else:
            out[at:at] = rng.choice(VALUES)
    return bytes(out)


def escape(data):
    return "".join(chr(b) if 0x20 < b < 0x7f and b != 0x25 else f"%{b:02X}" for b in data)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--core", required=True, help="a Dash Core git checkout")
    parser.add_argument("--tag", required=True)
    parser.add_argument("--out", required=True, type=pathlib.Path)
    parser.add_argument("--documents", type=int, default=2000)
    parser.add_argument("--mutations", type=int, default=1000)
    parser.add_argument("--seed", type=int, default=1)
    args = parser.parse_args()

    rng = random.Random(args.seed)
    cases = fixed_cases()
    short = sorted(c for c in cases if len(c) < 100)
    cases |= {document(rng) for _ in range(args.documents)}
    cases |= {mutate(rng, rng.choice(short)) for _ in range(args.mutations)}
    lines = sorted(escape(c) for c in cases)

    with tempfile.TemporaryDirectory() as tmp:
        root = pathlib.Path(tmp)
        for name in SOURCES:
            path = root / name
            path.parent.mkdir(exist_ok=True)
            path.write_bytes(subprocess.run(["git", "-C", args.core, "show", f"{args.tag}:src/univalue/{name}"],
                                            check=True, capture_output=True).stdout)
        judge = root / "judge"
        subprocess.run(["g++", "-std=c++20", "-O1", f"-I{root}/include", "-o", judge,
                        pathlib.Path(__file__).with_name("univalue-judge.cpp"), *sorted((root / "lib").glob("*.cpp"))],
                       check=True)
        out = subprocess.run([judge], input="\n".join(lines) + "\n", check=True, capture_output=True, text=True).stdout
    verdicts = out.splitlines()
    assert len(verdicts) == len(lines), "one verdict a document"
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text("".join(f"{a}\t{b}\n" for a, b in zip(lines, verdicts)))
    refused = verdicts.count("refused")
    print(f"{len(lines)} documents, {refused} refused, {len(lines) - refused} read")


if __name__ == "__main__":
    main()
