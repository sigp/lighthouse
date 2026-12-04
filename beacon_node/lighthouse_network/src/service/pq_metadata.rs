//! Metadata from the original decoded gossip object. No proof serialization or extra decoding.
use pq_measurement::gossip::{AggregateMetadata, MAX_RECORDED_AGGREGATION_BITS};
use ssz::Encode;
use tree_hash::TreeHash;
use types::{AttestationPq, EthSpec, SignedAggregateAndProofPq};

pub(super) fn decoded<E: EthSpec>(
    signed: &SignedAggregateAndProofPq<E>,
    ssz_bytes: impl Into<Option<usize>>,
) -> AggregateMetadata {
    decoded_attestation(
        &signed.message.aggregate,
        ssz_bytes.into(),
        signed.message.proof.len(),
    )
}

fn decoded_attestation<E: EthSpec>(
    aggregate: &AttestationPq<E>,
    ssz_bytes: impl Into<Option<usize>>,
    proof_bytes: usize,
) -> AggregateMetadata {
    let bits = &aggregate.aggregation_bits;
    // The consensus convenience getter returns the first set bit even on an invalid
    // multi-committee gossip message. Telemetry must not label that as one committee.
    let mut committees = aggregate
        .committee_bits
        .iter()
        .enumerate()
        .filter_map(|(i, set)| set.then_some(i as u64));
    let first = committees.next();
    let committee_index = if committees.next().is_none() {
        first
    } else {
        None
    };
    AggregateMetadata::decoded(
        aggregate.data.slot.as_u64(),
        committee_index,
        format!("{:?}", aggregate.data.tree_hash_root()),
        bits.num_set_bits(),
        bits.len(),
        (bits.len() <= MAX_RECORDED_AGGREGATION_BITS).then(|| bits.as_ssz_bytes()),
        ssz_bytes.into(),
        proof_bytes,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use types::{AttestationData, Checkpoint, MainnetEthSpec, Slot};

    fn attestation(length: usize) -> AttestationPq<MainnetEthSpec> {
        let mut aggregate = AttestationPq {
            aggregation_bits: ssz::ProgressiveBitList::with_capacity(length),
            committee_bits: Default::default(),
            data: AttestationData {
                slot: Slot::new(7),
                index: 1,
                beacon_block_root: Default::default(),
                source: Checkpoint::default(),
                target: Checkpoint::default(),
            },
        };
        aggregate.committee_bits.set(2, true).unwrap();
        aggregate
    }

    #[test]
    fn preserves_original_payload_vote_and_canonical_signer_bits() {
        let mut aggregate = attestation(10);
        for index in [0, 3, 9] {
            aggregate.aggregation_bits.set(index, true).unwrap();
        }
        let expected = AggregateMetadata::decoded(
            7,
            Some(2),
            format!("{:?}", aggregate.data.tree_hash_root()),
            3,
            10,
            Some(vec![0x09, 0x06]),
            500,
            100,
        );
        assert_eq!(decoded_attestation(&aggregate, 500, 100), expected);
        aggregate.data.index = 0;
        assert_ne!(decoded_attestation(&aggregate, 500, 100), expected);
    }

    #[test]
    fn invalid_committee_selection_is_not_the_first_set_bit() {
        let mut aggregate = attestation(0);
        aggregate.committee_bits.set(3, true).unwrap();
        let expected = AggregateMetadata::decoded(
            7,
            None,
            format!("{:?}", aggregate.data.tree_hash_root()),
            0,
            0,
            Some(vec![1]),
            500,
            100,
        );
        assert_eq!(decoded_attestation(&aggregate, 500, 100), expected);
        aggregate.committee_bits.set(2, false).unwrap();
        aggregate.committee_bits.set(3, false).unwrap();
        assert_eq!(decoded_attestation(&aggregate, 500, 100), expected);
    }

    #[test]
    fn bounds_bitlist_export_instead_of_serializing_an_oversized_list() {
        for length in [8, 2048, 2049] {
            let mut aggregate = attestation(length);
            aggregate.aggregation_bits.set(0, true).unwrap();
            let bytes = (length <= 2048).then(|| {
                let mut bytes = vec![0; length / 8 + 1];
                bytes[0] = 1;
                *bytes.last_mut().unwrap() |= 1 << (length % 8);
                bytes
            });
            let expected = AggregateMetadata::decoded(
                7,
                Some(2),
                format!("{:?}", aggregate.data.tree_hash_root()),
                1,
                length,
                bytes,
                5000,
                100,
            );
            assert_eq!(decoded_attestation(&aggregate, 5000, 100), expected);
        }
    }
}
