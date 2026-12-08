//! leanVM's pinned in-process API. No child process or socket is involved.
use crate::{
    Error, Proof, ProverBackend, Statement, check_packed_claims, check_shape, statements_to_claims,
};
use lean_vm::{AggregateClaims, AggregateProof, OutputClaims};
use lean_xmss::{LeanXmssPublicKey, LeanXmssSignature};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::{
    OnceLock,
    atomic::{AtomicBool, Ordering},
};
use xmss::XmssSignature;

pub const MAX_CHILDREN_PER_AGGREGATE: usize = lean_vm::MAX_RECURSIONS;
static SETUP: OnceLock<(usize, Result<(), String>)> = OnceLock::new();
// A panic may poison leanVM's process-wide internals. Never submit another request afterwards.
static FAILED: AtomicBool = AtomicBool::new(false);

pub struct InProcessBackend {
    log_inv_rate: usize,
}

impl InProcessBackend {
    pub fn new(threads: usize, log_inv_rate: u8) -> Result<Self, Error> {
        let log_inv_rate = usize::from(log_inv_rate);
        if !(lean_vm::MIN_LOG_INV_RATE..=lean_vm::MAX_LOG_INV_RATE).contains(&log_inv_rate) {
            return Err(Error::InvalidInput(
                "leanVM inverse rate is out of range".into(),
            ));
        }
        let (configured, result) = SETUP.get_or_init(|| {
            let result = catch_unwind(|| lean_vm::setup(threads))
                .map_err(|_| "thread pool or CPU tier initialization failed".to_owned());
            (threads, result)
        });
        if *configured != threads {
            return Err(Error::Initialization(format!(
                "process already configured with {configured} prover threads, requested {threads}"
            )));
        }
        result
            .as_ref()
            .map_err(|error| Error::Initialization(error.clone()))?;
        Ok(Self { log_inv_rate })
    }

    pub fn protocol_version(&self) -> u32 {
        lean_vm::PROTOCOL_VERSION
    }

    fn aggregate(
        &self,
        children: &[(AggregateClaims, Vec<u8>)],
        signatures: Vec<(LeanXmssPublicKey, lean_xmss::Message, LeanXmssSignature)>,
        expected: &AggregateClaims,
    ) -> Result<Vec<u8>, Error> {
        guarded(|| {
            let children = children
                .iter()
                .map(|(claims, bytes)| {
                    AggregateProof::from_bytes(bytes)
                        .map(|proof| (claims.clone(), proof))
                        .ok_or(Error::InvalidChild)
                })
                .collect::<Result<Vec<_>, _>>()?;
            let mut measurement = pq_measurement::global().and_then(|_| {
                let messages = expected
                    .lean_xmss
                    .iter()
                    .map(|(_, message)| *message)
                    .collect::<std::collections::BTreeSet<_>>()
                    .into_iter()
                    .collect::<Vec<_>>();
                pq_measurement::proof::Call::start(children.len(), signatures.len(), &messages)
            });
            if let Some(measurement) = &mut measurement {
                measurement.starting();
            }
            let result = lean_vm::aggregate(
                &children,
                signatures,
                vec![],
                None,
                OutputClaims::All,
                self.log_inv_rate,
            );
            if let Some(measurement) = &mut measurement {
                measurement.backend_finished();
            }
            let (claims, proof) = result.map_err(|error| match error {
                lean_vm::AggregateError::ProvingFailed => Error::ProvingFailed(error.to_string()),
                lean_vm::AggregateError::InvalidChild => Error::InvalidChild,
                lean_vm::AggregateError::InvalidInput(_)
                | lean_vm::AggregateError::InvalidSignature => {
                    Error::InvalidInput(error.to_string())
                }
            })?;
            if claims != *expected {
                return Err(Error::ClaimsMismatch {
                    expected: expected.num_signature_claims(),
                    found: claims.num_signature_claims(),
                });
            }
            let bytes = proof.to_bytes();
            if let Some(measurement) = measurement {
                measurement.returned(bytes.len());
            }
            Ok(bytes)
        })
    }
}

fn guarded<T>(operation: impl FnOnce() -> Result<T, Error>) -> Result<T, Error> {
    if FAILED.load(Ordering::Acquire) {
        return Err(Error::BackendPanicked);
    }
    catch_unwind(AssertUnwindSafe(operation)).unwrap_or_else(|_| {
        FAILED.store(true, Ordering::Release);
        Err(Error::BackendPanicked)
    })
}

impl ProverBackend for InProcessBackend {
    fn name(&self) -> &'static str {
        "leanvm-in-process"
    }

    fn prove(
        &self,
        statements: &[Statement],
        signatures: &[Vec<XmssSignature>],
    ) -> Result<Proof, Error> {
        check_shape(statements, signatures)?;
        let expected = statements_to_claims(statements);
        if expected.lean_xmss.is_empty() {
            return Ok(Proof::default());
        }
        let signatures = statements
            .iter()
            .zip(signatures)
            .flat_map(|(statement, group)| {
                statement.pubkeys.iter().zip(group).map(|(key, signature)| {
                    (
                        LeanXmssPublicKey::from_bytes(key.as_bytes()),
                        statement.message,
                        LeanXmssSignature::from_bytes(signature.as_bytes()),
                    )
                })
            })
            .collect();
        self.aggregate(&[], signatures, &expected)
            .map(Proof::from_bytes)
    }

    fn merge(&self, children: &[(Vec<Statement>, Proof)]) -> Result<Proof, Error> {
        let mut level = Vec::with_capacity(children.len());
        for (statements, proof) in children {
            let claims = statements_to_claims(statements);
            match (claims.lean_xmss.is_empty(), proof.is_empty()) {
                (true, true) => {}
                (false, false) => level.push((claims, proof.as_bytes().to_vec())),
                _ => {
                    return Err(Error::InvalidInput(
                        "child claims and proof emptiness differ".into(),
                    ));
                }
            }
        }
        while level.len() > 1 {
            let mut next = Vec::with_capacity(level.len().div_ceil(MAX_CHILDREN_PER_AGGREGATE));
            for chunk in level.chunks(MAX_CHILDREN_PER_AGGREGATE) {
                if let [only] = chunk {
                    next.push(only.clone());
                    continue;
                }
                let expected = union(chunk);
                let proof = self.aggregate(chunk, vec![], &expected)?;
                next.push((expected, proof));
                if level.len() > MAX_CHILDREN_PER_AGGREGATE {
                    pq_measurement::proof::intermediate_ready();
                }
            }
            level = next;
        }
        Ok(level
            .pop()
            .map(|(_, bytes)| Proof::from_bytes(bytes))
            .unwrap_or_default())
    }

    fn merge_for_statements(
        &self,
        children: &[(Vec<Statement>, Proof)],
        output: &[Statement],
        max_proof_bytes: usize,
    ) -> Result<Proof, Error> {
        check_packed_claims(children, output)?;
        let proof = self.merge(children)?;
        if proof.len() > max_proof_bytes {
            return Err(Error::InvalidInput(
                "packed proof exceeds its byte bound".into(),
            ));
        }
        Ok(proof)
    }

    fn verify(&self, statements: &[Statement], proof: &Proof) -> Result<bool, Error> {
        let claims = statements_to_claims(statements);
        if claims.lean_xmss.is_empty() || proof.is_empty() {
            return Ok(claims.lean_xmss.is_empty() && proof.is_empty());
        }
        guarded(|| {
            Ok(AggregateProof::from_bytes(proof.as_bytes())
                .is_some_and(|proof| proof.verify(&claims)))
        })
    }
}

fn union(children: &[(AggregateClaims, Vec<u8>)]) -> AggregateClaims {
    let mut lean_xmss: Vec<_> = children
        .iter()
        .flat_map(|(claims, _)| claims.lean_xmss.iter().copied())
        .collect();
    lean_xmss.sort_unstable();
    lean_xmss.dedup();
    AggregateClaims {
        lean_xmss,
        lean_sphincs: vec![],
        da_commitment: None,
    }
}

pub fn merge_plan(children: usize) -> (usize, usize) {
    let (mut remaining, mut rounds, mut proofs) = (children, 0usize, 0usize);
    while remaining > 1 {
        let full = remaining / MAX_CHILDREN_PER_AGGREGATE;
        let leftover = remaining % MAX_CHILDREN_PER_AGGREGATE;
        proofs = proofs
            .saturating_add(full)
            .saturating_add(usize::from(leftover > 1));
        remaining = full.saturating_add(usize::from(leftover > 0));
        rounds = rounds.saturating_add(1);
    }
    (rounds, proofs)
}

#[cfg(all(test, not(feature = "fake_crypto")))]
mod tests {
    use super::*;
    use xmss::XmssSecretKey;

    #[test]
    fn real_prove_merge_verify_and_reject_wrong_claims() {
        let backend = InProcessBackend::new(0, 2).unwrap();
        let key = XmssSecretKey::from_seed(&[43; 32]);
        let mut children = vec![];
        for (leaf, message) in [(32_769, [1; 32]), (32_770, [2; 32])] {
            let statement = Statement {
                pubkeys: vec![key.public_key()],
                leaf_index: leaf,
                message,
            };
            let signature = key.sign(&message, leaf as u32).unwrap();
            let proof = backend
                .prove(std::slice::from_ref(&statement), &[vec![signature]])
                .unwrap();
            assert!(
                backend
                    .verify(std::slice::from_ref(&statement), &proof)
                    .unwrap()
            );
            children.push((vec![statement], proof));
        }
        let statements: Vec<_> = children
            .iter()
            .flat_map(|(statements, _)| statements.clone())
            .collect();
        let merged = backend
            .merge_for_statements(&children, &statements, 1_000_000)
            .unwrap();
        assert!(backend.verify(&statements, &merged).unwrap());
        assert!(!backend.verify(&statements[..1], &merged).unwrap());
        assert!(
            !backend
                .verify(&statements, &Proof::from_bytes(vec![0xff; 64]))
                .unwrap()
        );
        assert_eq!(backend.merge(&children[..1]).unwrap(), children[0].1);
        assert!(
            backend
                .merge_for_statements(&children, &statements[..1], 1_000_000)
                .is_err()
        );
        assert!(backend.prove(&statements[..1], &[]).is_err());
        assert!(backend.verify(&[], &Proof::default()).unwrap());
    }

    #[test]
    fn real_merge_sixteen_children_across_epoch_leaves() {
        // The same key signs once at each epoch leaf in the first two children.
        // All other children use distinct keys, as a key must not sign twice at one leaf.
        let backend = InProcessBackend::new(0, 2).unwrap();
        let mut children = Vec::new();
        for child in 0..16u8 {
            let key = XmssSecretKey::from_seed(&[child.max(1); 32]);
            let leaf = 32_768 + u32::from(child > 0);
            let message = [child; 32];
            let statement = Statement {
                pubkeys: vec![key.public_key()],
                leaf_index: u64::from(leaf),
                message,
            };
            let signature = key.sign(&message, leaf).unwrap();
            children.push(make_verified_child(&backend, statement, vec![signature]));
        }
        let merged = verify_merged_children(&backend, &children, 16);
        children.reverse();
        let reordered = verify_merged_children(&backend, &children, 16);
        let statements: Vec<_> = children
            .iter()
            .flat_map(|(stmts, _)| stmts.clone())
            .collect();
        assert!(backend.verify(&statements, &merged).unwrap());
        assert!(backend.verify(&statements, &reordered).unwrap());
    }

    // The benchmark generator's public, sparse XMSS fixtures are acceptable here only if
    // each signature passes verification with this checkout's exact leanVM dependency.
    #[test]
    #[ignore = "release gate requiring 32,768 fixed-size XMSS fixture files"]
    fn real_merge_sixteen_full_committee_proofs() {
        use std::{collections::BTreeSet, path::PathBuf, time::Instant};

        let directory = PathBuf::from(std::env::var_os("PQ_OBSERVER_MERGE_FIXTURES").unwrap());
        let threads = std::env::var("PQ_OBSERVER_MERGE_THREADS")
            .ok()
            .map_or(8, |value| value.parse().unwrap());
        let expected_messages = std::env::var("PQ_OBSERVER_MERGE_MESSAGES")
            .ok()
            .map_or(16, |value| value.parse().unwrap());
        let backend = InProcessBackend::new(threads, 2).unwrap();
        let cache = std::env::var_os("PQ_OBSERVER_MERGE_CHILD_CACHE").map(PathBuf::from);
        if let Some(cache) = &cache {
            std::fs::create_dir_all(cache).unwrap();
        }
        let mut children = Vec::new();
        let mut keys = BTreeSet::new();
        let mut messages = BTreeSet::new();
        assert!([1, 16].contains(&expected_messages));
        for child in 0..16 {
            let mut pubkeys = Vec::new();
            let mut signatures = Vec::new();
            let mut expected = None;
            for signer in 0..2_048 {
                let index = child * 2_048 + signer;
                let path = directory.join(format!("key-{index:05}.bin"));
                let record = std::fs::read(path).unwrap();
                assert_eq!(record.len(), 64 + xmss::XMSS_SIGNATURE_BYTES_LEN);
                let pubkey = xmss::XmssPublicKey::from_bytes(&record[..32]).unwrap();
                let message: [u8; 32] = record[32..64].try_into().unwrap();
                let signature = XmssSignature::from_bytes(&record[64..]).unwrap();
                let leaf = signature.leaf_index();
                assert_eq!(leaf, 32_768);
                assert_eq!(*expected.get_or_insert(message), message);
                assert!(xmss::verify(&pubkey, leaf, &message, &signature));
                assert!(keys.insert(*pubkey.as_bytes()));
                pubkeys.push(pubkey);
                signatures.push(signature);
            }
            let message = expected.unwrap();
            messages.insert(message);
            let statement = Statement {
                pubkeys,
                message,
                leaf_index: 32_768,
            };
            let start = Instant::now();
            let mut reused = false;
            let cache_file = cache
                .as_ref()
                .map(|cache| cache.join(format!("child-{child:02}.proof")));
            let proof = if let Some(path) = cache_file.as_ref().filter(|path| path.is_file()) {
                let proof = Proof::from_bytes(std::fs::read(path).unwrap());
                let statements = vec![statement];
                assert!(backend.verify(&statements, &proof).unwrap());
                reused = true;
                (statements, proof)
            } else {
                let proof = make_verified_child(&backend, statement, signatures);
                if let Some(path) = cache_file {
                    let temporary = path.with_extension("partial");
                    std::fs::write(&temporary, proof.1.as_bytes()).unwrap();
                    std::fs::rename(&temporary, path).unwrap();
                }
                proof
            };
            eprintln!(
                "child={} proof_bytes={} reused={reused} prepare_ms={}",
                child + 1,
                proof.1.len(),
                start.elapsed().as_millis(),
            );
            children.push(proof);
        }
        assert_eq!(messages.len(), expected_messages);
        assert_eq!(keys.len(), 32_768);
        eprintln!(
            "leanvm={} protocol={} configured_threads={threads} distinct_messages={} claims={}",
            crate::LEANVM_REV,
            backend.protocol_version(),
            messages.len(),
            keys.len(),
        );
        verify_merged_children(&backend, &children, 32_768);
    }

    fn make_verified_child(
        backend: &InProcessBackend,
        statement: Statement,
        signatures: Vec<XmssSignature>,
    ) -> (Vec<Statement>, Proof) {
        let statements = vec![statement];
        let proof = backend.prove(&statements, &[signatures]).unwrap();
        assert!(!proof.is_empty());
        assert!(backend.verify(&statements, &proof).unwrap());
        (statements, proof)
    }

    fn verify_merged_children(
        backend: &InProcessBackend,
        children: &[(Vec<Statement>, Proof)],
        expected_claims: usize,
    ) -> Proof {
        use std::time::Instant;

        assert_eq!(merge_plan(children.len()), (1, 1));
        let mut statements: Vec<_> = children
            .iter()
            .flat_map(|(stmts, _)| stmts.clone())
            .collect();
        assert_eq!(
            statements_to_claims(&statements).lean_xmss.len(),
            expected_claims
        );
        let start = Instant::now();
        let output = backend.merge(children).unwrap();
        let merge = start.elapsed();
        let start = Instant::now();
        assert!(backend.verify(&statements, &output).unwrap());
        let verify = start.elapsed();
        eprintln!(
            "merge_ms={} verify_ms={} input_bytes={} output_bytes={}",
            merge.as_millis(),
            verify.as_millis(),
            children.iter().map(|(_, proof)| proof.len()).sum::<usize>(),
            output.len(),
        );
        let last = statements.last_mut().unwrap();
        last.pubkeys.pop();
        assert!(!backend.verify(&statements, &output).unwrap());
        let last = statements.last_mut().unwrap();
        last.pubkeys
            .clone_from(&children.last().unwrap().0[0].pubkeys);
        last.message[0] ^= 1;
        assert!(!backend.verify(&statements, &output).unwrap());
        statements.last_mut().unwrap().message[0] ^= 1;
        assert!(
            !backend
                .verify(&statements, &Proof::from_bytes(vec![0xff; 64]))
                .unwrap()
        );
        output
    }

    #[test]
    fn merge_plan_counts_recursive_requests() {
        assert_eq!(merge_plan(1), (0, 0));
        assert_eq!(merge_plan(16), (1, 1));
        assert_eq!(merge_plan(17), (2, 2));
        assert_eq!(merge_plan(32), (2, 3));
    }
}
