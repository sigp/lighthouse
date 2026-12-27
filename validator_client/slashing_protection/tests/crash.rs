//! Kills a process that allocates XMSS leaves with SIGKILL, and checks no leaf comes out twice.
use slashing_protection::SlashingDatabase;
use std::collections::HashSet;
use std::io::{BufRead, BufReader, Read};
use std::num::NonZeroU64;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tempfile::tempdir;
use xmss::XmssPublicKey;
use xmss_leaf_counter::KeyLeaves;

const DB_ENV: &str = "XMSS_CRASH_TEST_DB";
const ROUNDS: usize = 100;

fn key() -> XmssPublicKey {
    XmssPublicKey::from_bytes(&[7; xmss::XMSS_PUBLIC_KEY_BYTES_LEN]).unwrap()
}

/// The child: allocates leaves forever and prints each one once it has it.
#[test]
#[ignore]
fn child() {
    let Ok(path) = std::env::var(DB_ENV) else {
        return;
    };
    let db = SlashingDatabase::open(Path::new(&path)).unwrap();
    let batch_size = NonZeroU64::new(3).unwrap();
    loop {
        let leaf = db
            .next_xmss_leaf(&key(), KeyLeaves(1 << 32), batch_size)
            .unwrap()
            .unwrap();
        println!("leaf {leaf}");
    }
}

/// A small xorshift, so the test needs no extra dependency.
fn next_random(state: &mut u64) -> u64 {
    *state ^= *state << 13;
    *state ^= *state >> 7;
    *state ^= *state << 17;
    *state
}

#[test]
fn kill_9_never_reuses_a_leaf() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("db.sqlite");
    SlashingDatabase::create(&path)
        .unwrap()
        .register_xmss_key(&key(), 1)
        .unwrap();

    let seed = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos() as u64
        | 1;
    let mut random = seed;
    let mut seen = HashSet::new();

    for round in 0..ROUNDS {
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "crash::child", "--ignored", "--nocapture"])
            .env(DB_ENV, &path)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();

        // Let it allocate some leaves, then kill it at a random point, often mid-commit.
        let before_kill = 1 + next_random(&mut random) % 50;
        let mut read = 0;
        while read < before_kill {
            let Some(line) = lines.next() else {
                let mut stderr = String::new();
                child
                    .stderr
                    .take()
                    .unwrap()
                    .read_to_string(&mut stderr)
                    .unwrap();
                panic!("child died in round {round} (seed {seed}): {stderr}");
            };
            let line = line.unwrap();
            if let Some(leaf) = line.strip_prefix("leaf ") {
                let leaf: u64 = leaf.parse().unwrap();
                assert!(
                    seen.insert(leaf),
                    "leaf {leaf} came out twice (round {round}, seed {seed})"
                );
                read += 1;
            }
        }
        std::thread::sleep(Duration::from_micros(next_random(&mut random) % 2000));
        child.kill().unwrap();
        child.wait().unwrap();

        // Leaves it printed before it died count too.
        for line in lines {
            let line = line.unwrap();
            if let Some(leaf) = line.strip_prefix("leaf ") {
                let leaf: u64 = leaf.parse().unwrap();
                assert!(
                    seen.insert(leaf),
                    "leaf {leaf} came out twice (round {round}, seed {seed})"
                );
            }
        }
    }

    assert!(seen.len() >= ROUNDS);
}
