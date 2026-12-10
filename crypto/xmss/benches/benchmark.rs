use criterion::{Criterion, criterion_group, criterion_main};
use std::hint::black_box;
use xmss::{LeafIndex, XmssSecretKey, verify};

/// A leaf above the reserved ones, as consensus messages use.
const LEAF: LeafIndex = 1 << 15;

fn benchmark(c: &mut Criterion) {
    let seed = [1; 32];
    let message = [2; 32];
    let secret_key = XmssSecretKey::from_seed(&seed);
    let public_key = secret_key.public_key();
    let signature = secret_key.sign(&message, LEAF).unwrap();

    c.bench_function("key_gen", |b| {
        b.iter(|| XmssSecretKey::from_seed(black_box(&seed)))
    });

    // The tree of the leaf's range is built by the signature above.
    c.bench_function("sign", |b| {
        b.iter(|| secret_key.sign(black_box(&message), LEAF).unwrap())
    });

    c.bench_function("verify", |b| {
        b.iter(|| {
            assert!(verify(
                black_box(&public_key),
                black_box(&message),
                black_box(&signature)
            ))
        })
    });
}

criterion_group!(benches, benchmark);
criterion_main!(benches);
