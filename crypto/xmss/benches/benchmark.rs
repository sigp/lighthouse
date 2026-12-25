use criterion::{Criterion, criterion_group, criterion_main};
use std::hint::black_box;
use xmss::{XmssSecretKey, verify};

fn benchmark(c: &mut Criterion) {
    let seed = [1; 32];
    let message = [2; 40];
    let secret_key = XmssSecretKey::from_seed_pruned(&seed, 10).unwrap();
    let public_key = secret_key.public_key();
    let signature = secret_key.sign(&message, 0).unwrap();

    // Key generation hashes every one-time key: the time is linear in the number of leaves.
    let mut key_gen = c.benchmark_group("key_gen");
    key_gen.sample_size(10);
    for log2_leaves in [10, 16, 20] {
        key_gen.bench_function(format!("2^{log2_leaves} leaves"), |b| {
            b.iter(|| XmssSecretKey::from_seed_pruned(black_box(&seed), log2_leaves).unwrap())
        });
    }
    key_gen.finish();

    c.bench_function("sign", |b| {
        b.iter(|| secret_key.sign(black_box(&message), 0).unwrap())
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
