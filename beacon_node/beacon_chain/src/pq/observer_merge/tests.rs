use super::*;
use slot_clock::ManualSlotClock;
use ssz::ProgressiveBitList;
use types::{AttestationData, AttestationPq, CommitteeBitsPq, Epoch, MainnetEthSpec};

fn schedule() -> Schedule {
    Schedule {
        rotation: vec![1, 2, 4, 8, 16],
        fork_slot: Slot::new(0),
        slots_per_epoch: 32,
    }
}

fn entry(
    slot: Slot,
    committee: usize,
    variant: u8,
    root: Hash256,
    signers: u64,
    proof_bytes: usize,
) -> Arc<CompactIndexedAttestationPq<MainnetEthSpec>> {
    let mut committee_bits = CommitteeBitsPq::<MainnetEthSpec>::default();
    committee_bits.set(committee, true).unwrap();
    let mut aggregation_bits = ProgressiveBitList::with_capacity(8);
    for pos in 0..signers as usize {
        aggregation_bits.set(pos, true).unwrap();
    }
    Arc::new(CompactIndexedAttestationPq {
        attestation: AttestationPq {
            aggregation_bits,
            committee_bits,
            data: AttestationData {
                slot,
                beacon_block_root: root,
                ..AttestationData::default()
            },
        },
        attesting_indices: (0..signers).collect(),
        proof: vec![variant; proof_bytes].try_into().unwrap(),
        statement: pq_prover::Statement {
            pubkeys: (0..signers)
                .map(|index| pq_prover::XmssPublicKey::from([index as u8; 32]))
                .collect(),
            leaf_index: 32_768 + slot.as_u64() / 32,
            message: [variant; 32],
        },
    })
}

#[test]
fn rotating_schedule_has_disjoint_fixed_windows_and_new_stage_separation() {
    let schedule = schedule();
    for (stage, committees) in schedule.rotation.iter().copied().enumerate() {
        let start = Slot::new(stage as u64 * 256);
        let geometry = schedule.geometry(start, Some(99)).unwrap();
        assert_eq!(geometry.committees, committees);
        assert_eq!(geometry.span, 16 / committees);
        let mut prior = None::<Window>;
        for slot in geometry.start.as_u64()..geometry.end.as_u64() {
            let slot = Slot::new(slot);
            if let Some(window) = geometry.covering(slot) {
                assert!(window.start <= slot && slot <= window.end);
                assert!(window.start >= geometry.start && window.end < geometry.end);
                assert_eq!(window.cutoff(), window.end + 2);
                assert_eq!(
                    (window.end.as_u64() - window.start.as_u64() + 1) * committees,
                    16
                );
                if slot == window.end {
                    if let Some(prior) = prior {
                        assert!(prior.end < window.start);
                        assert_eq!(window.end.as_u64() - prior.end.as_u64(), geometry.cadence());
                    } else {
                        assert_eq!(window.start, start);
                    }
                    prior = Some(window);
                }
            }
        }
        let next = schedule.geometry(geometry.end, None).unwrap();
        assert_eq!(next.stage, geometry.stage + 1);
    }
    let static_schedule = Schedule {
        rotation: vec![],
        ..schedule
    };
    assert_eq!(
        static_schedule
            .geometry(Slot::new(32), Some(3))
            .unwrap()
            .span,
        0
    );
    assert!(static_schedule.geometry(Slot::new(32), None).is_none());
}

#[test]
fn collection_freezes_contiguous_slots_and_never_replaces_at_cutoff() {
    let observer = ObserverMerge::<MainnetEthSpec> {
        intake: Mutex::default(),
        origin: Instant::now(),
        contention: AtomicU64::new(0),
        schedule: schedule(),
        output: PathBuf::new(),
        threads: 8,
    };
    let clock = ManualSlotClock::new(
        Slot::new(0),
        Duration::from_secs(1000),
        Duration::from_secs(12),
    );
    let root = Hash256::repeat_byte(1);
    let alternative = Hash256::repeat_byte(2);
    let first = Slot::new(16);
    let window = observer
        .schedule
        .geometry(first, None)
        .unwrap()
        .covering(first)
        .unwrap();
    let canonical_roots = (16..=31)
        .map(|slot| VoteRoot {
            slot: Slot::new(slot),
            root,
            skipped_block: Some(slot == 16),
        })
        .collect::<Vec<_>>();

    clock.set_slot(31);
    observer.offer(&clock, &entry(first, 0, 1, root, 1, 10));
    assert_eq!(observer.intake.lock().held(), (0, 0));
    observer.intake.lock().live_from = Some(first);

    // Arrival order need not match vote-slot order. An open window has one common cutoff.
    for slot in (16..=31).rev().filter(|&slot| slot != 18) {
        observer.offer(&clock, &entry(Slot::new(slot), 0, 1, root, 1, 10));
    }
    let selected = entry(first, 0, 1, root, 4, 40);
    let weak = Arc::downgrade(&selected);
    observer.offer(&clock, &selected);
    observer.offer(&clock, &entry(first, 0, 2, alternative, 8, 20));
    observer.offer(&clock, &entry(first, 0, 1, root, 4, 45));
    drop(selected);
    clock.set_slot(window.cutoff().as_u64());
    observer.offer(&clock, &entry(first, 0, 1, root, 8, 60));
    assert!(weak.upgrade().is_some());

    let mut intake = observer.intake.lock();
    let snapshot = intake.freeze(window, Some(&canonical_roots));
    assert_eq!(snapshot.items.len(), 15);
    assert_eq!(snapshot.verified_masks[2], 0);
    assert_eq!(snapshot.canonical_masks[2], 0);
    assert_eq!(snapshot.noncanonical_variants, 1);
    assert!(Arc::ptr_eq(
        &snapshot.items[0].1.entry,
        &weak.upgrade().unwrap()
    ));
    assert_eq!(snapshot.items[0].1.entry.proof.len(), 40);
    assert_eq!(intake.held(), (0, 0));
    intake.pause();
    assert!(intake.live_from.is_none());
    assert_eq!(intake.generation, 1);
}

#[test]
fn capacity_accounts_for_in_flight_inputs_through_sync_reset() {
    let mut intake = Intake::<MainnetEthSpec>::default();
    let point = Point::now(Instant::now());
    let root = Hash256::ZERO;
    let schedule = schedule();
    let start = Slot::new(0);
    intake.live_from = Some(start);
    let window = schedule
        .geometry(start, None)
        .unwrap()
        .covering(start)
        .unwrap();
    let roots = (0..CHILDREN)
        .map(|slot| VoteRoot {
            slot: Slot::new(slot as u64),
            root,
            skipped_block: None,
        })
        .collect::<Vec<_>>();
    let max_bytes = MainnetEthSpec::max_stark_proof_size();
    let big = entry(start, 0, 1, root, 1, max_bytes);
    for root in &roots {
        intake.retain(root.slot, 0, &big, point);
    }
    let selected = intake.freeze(window, Some(&roots));
    assert_eq!(selected.items.len(), CHILDREN);
    intake.set_in_flight(&selected);
    for slot in 20..(20 + MAX_RETAINED_ENTRIES as u64 * 2) {
        intake.retain(Slot::new(slot), 0, &big, point);
    }
    let (bytes, entries) = intake.held();
    assert!(bytes <= MAX_RETAINED_BYTES);
    assert!(bytes + big.retained_bytes() > MAX_RETAINED_BYTES);
    assert!(entries <= MAX_RETAINED_ENTRIES);
    intake.pause();
    assert_eq!(intake.held(), (selected.retained_bytes, CHILDREN));
    // A sync reset clears candidates but leaves the native job's reservation intact.
    drop(selected);
    intake.clear_in_flight();
    assert_eq!(intake.held(), (0, 0));

    let small = entry(Slot::new(0), 0, 1, root, 1, 1);
    for slot in 0..MAX_RETAINED_ENTRIES as u64 * 2 {
        intake.retain(Slot::new(slot), 0, &small, point);
    }
    assert_eq!(
        intake.held(),
        (
            MAX_RETAINED_ENTRIES * small.retained_bytes(),
            MAX_RETAINED_ENTRIES
        )
    );
}

#[test]
fn opt_in_requires_pq_and_a_real_prover() {
    let mut config = ChainConfig::default();
    let mut spec = MainnetEthSpec::default_spec();
    assert!(
        ObserverMerge::<MainnetEthSpec>::new(&config, &spec)
            .unwrap()
            .is_none()
    );
    config.pq_observer_merge_output = Some(PathBuf::from("unused-path"));
    config.pq_prover = Some(PqProverConfig::InProcess { threads: 8 });
    assert!(ObserverMerge::<MainnetEthSpec>::new(&config, &spec).is_err());
    spec.pq_fork_epoch = Some(Epoch::new(0));
    config.pq_measurement = true;
    assert!(ObserverMerge::<MainnetEthSpec>::new(&config, &spec).is_err());
    config.pq_measurement = false;
    config.pq_prover = Some(PqProverConfig::Reference);
    assert!(ObserverMerge::<MainnetEthSpec>::new(&config, &spec).is_err());
    config.pq_prover = Some(PqProverConfig::InProcess { threads: 8 });
    assert!(
        ObserverMerge::<MainnetEthSpec>::new(&config, &spec)
            .unwrap()
            .is_some()
    );
}

#[test]
fn a_busy_window_is_discarded_and_reset_invalidates_the_running_generation() {
    let schedule = schedule();
    let point = Point::now(Instant::now());
    let root = Hash256::ZERO;
    let mut intake = Intake::<MainnetEthSpec>::default();
    intake.live_from = Some(Slot::new(0));
    let generation = intake.generation;
    let complete_window = |intake: &mut Intake<_>, start: u64| {
        let start = Slot::new(start);
        let window = schedule
            .geometry(start, None)
            .unwrap()
            .covering(start)
            .unwrap();
        let roots: Vec<_> = (window.start.as_u64()..=window.end.as_u64())
            .map(|vote| {
                let slot = Slot::new(vote);
                intake.retain(slot, 0, &entry(slot, 0, 1, root, 1, 10), point);
                VoteRoot {
                    slot,
                    root,
                    skipped_block: None,
                }
            })
            .collect();
        (window, intake.freeze(window, Some(&roots)))
    };
    let (first, selected) = complete_window(&mut intake, 0);
    assert_eq!(
        intake.admission_skip(first, selected.items.len(), false, true),
        None
    );
    intake.set_in_flight(&selected);

    let (second, skipped) = complete_window(&mut intake, 16);
    assert_eq!(skipped.items.len(), CHILDREN);
    assert_eq!(
        intake.admission_skip(second, skipped.items.len(), true, false),
        Some("experiment_worker_busy"),
    );
    drop(skipped);
    assert_eq!(intake.held(), (selected.retained_bytes, CHILDREN));
    assert!(intake.freeze(second, None).items.is_empty());
    assert!(intake.is_live_generation(generation));
    intake.pause();
    intake.live_from = Some(Slot::new(33));
    assert!(!intake.is_live_generation(generation));
    assert_eq!(intake.held(), (selected.retained_bytes, CHILDREN));
    drop(selected);
    intake.clear_in_flight();
    assert_eq!(intake.held(), (0, 0));
}

#[test]
fn worker_forwards_exact_children_and_reports_actual_workload() {
    use pq_prover::{Error, Proof, ProverBackend, Statement, XmssSignature};
    use std::sync::atomic::AtomicUsize;

    #[derive(Clone, Copy)]
    enum ResultMode {
        Valid,
        Invalid,
        VerifyError,
        MergeError,
    }

    struct Backend {
        children: Vec<(Vec<Statement>, Proof)>,
        mode: ResultMode,
        calls: AtomicUsize,
    }

    impl ProverBackend for Backend {
        fn name(&self) -> &'static str {
            "observer-test"
        }

        fn prove(&self, _: &[Statement], _: &[Vec<XmssSignature>]) -> Result<Proof, Error> {
            panic!("private observer tried to prove raw signatures");
        }

        fn merge(&self, children: &[(Vec<Statement>, Proof)]) -> Result<Proof, Error> {
            assert_eq!(children.len(), CHILDREN);
            assert_eq!(children, self.children);
            assert_eq!(self.calls.fetch_add(1, Ordering::Relaxed), 0);
            if matches!(self.mode, ResultMode::MergeError) {
                return Err(Error::InvalidChild);
            }
            Ok(Proof::from_bytes(vec![0xc0; 17]))
        }

        fn verify(&self, statements: &[Statement], proof: &Proof) -> Result<bool, Error> {
            let expected: Vec<_> = self
                .children
                .iter()
                .flat_map(|(statements, _)| statements.clone())
                .collect();
            assert_eq!(statements, expected);
            assert_eq!(proof.as_bytes(), &[0xc0; 17]);
            assert_eq!(self.calls.fetch_add(1, Ordering::Relaxed), 1);
            match self.mode {
                ResultMode::Valid => Ok(true),
                ResultMode::Invalid => Ok(false),
                ResultMode::VerifyError => Err(Error::BackendPanicked),
                ResultMode::MergeError => panic!("verification after a failed merge"),
            }
        }
    }

    let origin = Instant::now();
    let root = Hash256::ZERO;
    let selection = |partial| {
        (0..CHILDREN)
            .map(|committee| {
                let group = if partial && committee == 1 {
                    0
                } else {
                    committee
                };
                let member_count = 128;
                let signers = member_count - usize::from(partial && committee == 0);
                let slot = Slot::new(1024);
                let mut entry = entry(slot, committee, committee as u8, root, 1, 10 + committee);
                let candidate = Arc::get_mut(&mut entry).unwrap();
                candidate.attestation.aggregation_bits =
                    ProgressiveBitList::with_capacity(member_count);
                candidate.attesting_indices.clear();
                candidate.statement.pubkeys.clear();
                candidate.statement.message = [group as u8; 32];
                for signer in 0..signers {
                    candidate
                        .attestation
                        .aggregation_bits
                        .set(signer, true)
                        .unwrap();
                    let index = (group * member_count + signer) as u64;
                    candidate.attesting_indices.push(index);
                    let mut key = [0; 32];
                    key[..8].copy_from_slice(&index.to_le_bytes());
                    candidate
                        .statement
                        .pubkeys
                        .push(pq_prover::XmssPublicKey::from(key));
                }
                (
                    committee as u64,
                    intake::Candidate {
                        entry,
                        observed: Point::now(origin),
                        id: committee as u64 + 1,
                    },
                )
            })
            .collect::<Vec<_>>()
    };

    for (mode, partial, expected, verifier) in [
        (ResultMode::Valid, false, "success", Some(true)),
        (ResultMode::Valid, true, "success", Some(true)),
        (ResultMode::Invalid, true, "output_invalid", Some(false)),
        (ResultMode::VerifyError, true, "verification_failed", None),
        (ResultMode::MergeError, true, "merge_failed", None),
    ] {
        let selection = selection(partial);
        let backend = Backend {
            children: selection
                .iter()
                .map(|(_, candidate)| {
                    (
                        vec![candidate.entry.statement.clone()],
                        Proof::from_bytes(candidate.entry.proof.to_vec()),
                    )
                })
                .collect(),
            mode,
            calls: AtomicUsize::new(0),
        };
        let result = worker::merge(&backend, selection, 16, origin);
        assert_eq!(result.success(), verifier == Some(true));
        let json = json!(result);
        assert_eq!(json["outcome"], expected);
        assert_eq!(json["inputs"].as_array().unwrap().len(), CHILDREN);
        assert_eq!(json["workload"]["raw_signatures"], 0);
        assert_eq!(
            json["workload"]["class"],
            if partial {
                "live_partial"
            } else {
                "nominal_full"
            }
        );
        assert_eq!(
            json["workload"]["input_claim_occurrences"],
            if partial { 2047 } else { 2048 }
        );
        assert_eq!(
            json["workload"]["unique_claims"],
            if partial { 1920 } else { 2048 }
        );
        assert_eq!(
            json["workload"]["distinct_signing_roots"],
            if partial { 15 } else { 16 }
        );
        assert_eq!(json["verifier_result"], json!(verifier));
        let timed = |field: &str| {
            json[field]["mono_ns"]
                .as_str()
                .unwrap()
                .parse::<u64>()
                .unwrap()
        };
        assert!(timed("worker_started") <= timed("merge_started"));
        assert!(timed("merge_started") <= timed("merge_returned"));
        if matches!(mode, ResultMode::MergeError) {
            assert_eq!(backend.calls.load(Ordering::Relaxed), 1);
            assert!(json["verify_started"].is_null());
            assert!(json["verify_returned"].is_null());
            assert!(json["output_proof_bytes"].is_null());
        } else {
            assert_eq!(backend.calls.load(Ordering::Relaxed), 2);
            assert!(timed("merge_returned") <= timed("verify_started"));
            assert!(timed("verify_started") <= timed("verify_returned"));
            assert_eq!(json["output_proof_bytes"], 17);
            assert_eq!(json["output_fits_attestation_proof"], true);
        }
    }
}
