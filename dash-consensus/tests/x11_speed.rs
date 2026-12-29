//! How long the two X11s `hash::x11` can be take on this CPU, as a whole and stage by stage:
//! `cargo test --release -p dash-consensus --features dash-x11 --test x11_speed -- --ignored --nocapture`.
//! base-sdk's `dash-pow` chooses its code at build time (its AES needs `-C target-feature=+aes`,
//! which Apple's targets have by default), `dash-x11` at run time. For the whole hash "chosen" is
//! `hash::x11`, for a stage what `dash-x11` chose.

#![expect(clippy::disallowed_types, clippy::disallowed_methods, reason = "it measures time")]

use std::hint::black_box;
use std::time::Instant;

use dash_consensus::hash;
use dash_pow::__deps::digest::Digest;
use dash_pow::__private as pow;
use dash_x11::{Implementation, Stage};

/// Nanoseconds per call of each function: the least of 15 rounds in which they take turns.
fn time<const N: usize>(calls: u32, mut fns: [&mut dyn FnMut(); N]) -> [f64; N] {
    let mut best = [f64::MAX; N];
    for _ in 0..15 {
        for (f, best) in fns.iter_mut().zip(&mut best) {
            let start = Instant::now();
            for _ in 0..calls {
                f();
            }
            *best = best.min(start.elapsed().as_nanos() as f64 / f64::from(calls));
        }
    }
    best
}

fn line(name: &str, t: [f64; 3]) {
    let [old, portable, auto] = t;
    println!(
        "{name:<9} dash-pow {old:8.0} ns, dash-x11 portable {portable:8.0} ns ({:4.2}x), chosen {auto:8.0} ns ({:4.2}x)",
        portable / old,
        auto / old
    );
}

fn stage<D: Digest>(stage: Stage, input: &[u8]) {
    let (portable, auto) = (Implementation::standard(), Implementation::auto());
    let t = time(
        2_000,
        [
            &mut || _ = black_box(D::digest(black_box(input))),
            &mut || _ = black_box(portable.stage(stage, black_box(input))),
            &mut || _ = black_box(auto.stage(stage, black_box(input))),
        ],
    );
    line(stage.name(), t);
}

#[test]
#[ignore = "a measurement, not a check"]
fn x11_speed() {
    let (portable, auto) = (Implementation::standard(), Implementation::auto());
    println!(
        "{} aes at build time: {}, dash-x11 chooses '{}'",
        std::env::consts::ARCH,
        cfg!(target_feature = "aes"),
        auto.name()
    );
    let header = [0x5a; 80];
    let input = [0x5a; 64];
    let whole = || {
        time(
            1_000,
            [
                &mut || _ = black_box(dash_pow::X11::digest(black_box(&header))),
                &mut || _ = black_box(portable.x11(black_box(&header))),
                &mut || _ = black_box(hash::x11(black_box(&header))),
            ],
        )
    };
    line("x11", whole());
    stage::<pow::Blake512>(Stage::Blake, &header);
    stage::<pow::Bmw512>(Stage::Bmw, &input);
    stage::<pow::Groestl512>(Stage::Groestl, &input);
    stage::<pow::Skein512>(Stage::Skein, &input);
    stage::<pow::Jh512>(Stage::Jh, &input);
    stage::<pow::Keccak512>(Stage::Keccak, &input);
    stage::<pow::Luffa512>(Stage::Luffa, &input);
    stage::<pow::CubeHash512>(Stage::Cubehash, &input);
    stage::<pow::Shavite512>(Stage::Shavite, &input);
    stage::<pow::Simd512>(Stage::Simd, &input);
    stage::<pow::Echo512>(Stage::Echo, &input);
    line("x11 again", whole());
}
