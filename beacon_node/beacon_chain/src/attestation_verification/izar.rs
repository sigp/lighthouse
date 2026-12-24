//! Gossip verification of the attestations of the Izar fork (consensus-specs
//! `specs/izar/p2p-interface.md`, `beacon_attestation_{subnet_id}`).
//!
//! From Izar on an attestation is broadcast as a `SingleAttestationIzar`, which carries the XMSS
//! signature of its attester. There are no aggregates: a verified single attestation goes to
//! fork choice and to the `SingleAttestationPool`, from which a proposer builds the
//! attestations of its block.
//!
//! The signature is checked against the key of the attester in the registry of the head
//! state. Another branch can hold another validator at the index of the attester, so block
//! production checks the signature again against the state the block is built on, unless it
//! is the same key.

use super::{Error, VerifiedAttestation, verify_unaggregated_attestation_data};
use crate::{BeaconChain, BeaconChainError, BeaconChainTypes, metrics};
use ssz::ProgressiveBitList;
use ssz_types::BitVector;
use types::{
    Attestation, AttestationIzar, AttestationRef, Domain, EthSpec, Hash256, IndexedAttestation,
    SignedRoot, SingleAttestationIzar, SubnetId, XmssPublicKey, XmssSignatures, xmss_verify,
};

/// A `SingleAttestationIzar` that has been verified for propagation on the gossip network.
#[derive(Clone)]
pub struct VerifiedSingleAttestationIzar<T: BeaconChainTypes> {
    single_attestation: SingleAttestationIzar,
    /// The attestation as a block carries it, with the bit and the signature of the one
    /// attester.
    attestation: Attestation<T::EthSpec>,
    indexed_attestation: IndexedAttestation<T::EthSpec>,
    subnet_id: SubnetId,
    /// The key that the signature was verified against.
    xmss_pubkey: XmssPublicKey,
    /// The signing root that the signature was verified for.
    signing_root: Hash256,
}

impl<T: BeaconChainTypes> VerifiedSingleAttestationIzar<T> {
    /// Returns `Ok(Self)` if `attestation` is valid to be (re)published on the gossip network.
    ///
    /// `subnet_id` is the subnet that the attestation was received on, if any: it must be the
    /// subnet of the attestation's committee.
    pub fn verify(
        attestation: &SingleAttestationIzar,
        subnet_id: Option<SubnetId>,
        chain: &BeaconChain<T>,
    ) -> Result<Self, Error> {
        let data = &attestation.data;
        let attester_index = attestation.attester_index;
        let committee_index = attestation.committee_index;

        // [IGNORE] No other valid attestation was seen for this target epoch and validator.
        // This comes first, as in the spec. A target epoch or an index that the record of the
        // attesters cannot hold was not seen, and fails a check below.
        if chain
            .observed_gossip_attesters
            .read()
            .validator_has_been_observed(data.target.epoch, attester_index as usize)
            .unwrap_or(false)
        {
            return Err(Error::PriorAttestationKnown {
                validator_index: attester_index,
                epoch: data.target.epoch,
            });
        }

        // The slot, the target and the block of the attestation.
        verify_unaggregated_attestation_data(data, chain)?;

        // [IGNORE] The attestation is for the upgrade epoch or later. Before Izar an attestation
        // carries a BLS signature: one with an XMSS signature is signed by nothing the chain
        // accepts.
        if let Some(izar_fork_epoch) = chain.spec.izar_fork_epoch
            && data.target.epoch < izar_fork_epoch
        {
            return Err(Error::PastSlot {
                attestation_slot: data.slot,
                earliest_permissible_slot: izar_fork_epoch
                    .start_slot(T::EthSpec::slots_per_epoch()),
            });
        }
        if !chain
            .spec
            .fork_name_at_slot::<T::EthSpec>(data.slot)
            .izar_enabled()
        {
            return Err(Error::InvalidSignature);
        }

        // [REJECT] The attester is a known validator.
        let head = chain.canonical_head.cached_head();
        let head_state = &head.snapshot.beacon_state;
        if attester_index as usize >= head_state.validators().len() {
            return Err(Error::ValidatorIndexTooHigh(attester_index as usize));
        }

        // The clock disparity may admit a vote from two epochs before our head,
        // beyond the attesting sets the head still holds.
        if data.target.epoch < head_state.previous_epoch() {
            return Err(Error::PastSlot {
                attestation_slot: data.slot,
                earliest_permissible_slot: head_state
                    .previous_epoch()
                    .start_slot(T::EthSpec::slots_per_epoch()),
            });
        }

        // Use the head branch for committee membership, even for a vote on a competing branch.
        // [REJECT] The committee index is in range, and the attester is a member of the
        // committee. Committees are drawn from the attesting set.
        let (committee_opt, committees_per_slot) = chain.with_committee_cache(
            head.head_block_root(),
            data.slot.epoch(T::EthSpec::slots_per_epoch()),
            |cached_shuffling, _| {
                let committee_cache = cached_shuffling.committee_cache.as_ref();
                let committee_opt = committee_cache
                    .get_beacon_committee(data.slot, committee_index)
                    .map(|beacon_committee| beacon_committee.committee.to_vec());

                Ok((committee_opt, committee_cache.committees_per_slot()))
            },
        )?;
        let Some(committee) = committee_opt else {
            return Err(Error::NoCommitteeForSlotAndIndex {
                slot: data.slot,
                index: committee_index,
            });
        };
        let Some(committee_position) = committee
            .iter()
            .position(|&validator_index| validator_index == attester_index as usize)
        else {
            return Err(Error::AttesterNotInCommittee {
                attester_index,
                committee_index,
                slot: data.slot,
            });
        };

        // [REJECT] The attestation is for the correct subnet.
        let expected_subnet_id = SubnetId::compute_subnet::<T::EthSpec>(
            data.slot,
            committee_index,
            committees_per_slot,
            &chain.spec,
        )
        .map_err(BeaconChainError::from)?;
        if let Some(subnet_id) = subnet_id
            && subnet_id != expected_subnet_id
        {
            return Err(Error::InvalidSubnetId {
                received: subnet_id,
                expected: expected_subnet_id,
            });
        }

        // [REJECT] The signature is valid for the key of the attester.
        let xmss_pubkey = head_state
            .get_validator_xmss_pubkey(attester_index as usize)
            .map_err(BeaconChainError::from)?;
        let domain = chain.spec.get_domain(
            data.target.epoch,
            Domain::BeaconAttester,
            &chain.spec.fork_at_epoch(data.target.epoch),
            chain.genesis_validators_root,
        );
        let signing_root = data.signing_root(domain);
        {
            let _signature_verification_timer =
                metrics::start_timer(&metrics::ATTESTATION_PROCESSING_SIGNATURE_TIMES);
            if !xmss_verify(&xmss_pubkey, signing_root, &attestation.signature) {
                return Err(Error::InvalidSignature);
            }
        }

        // Now that the attestation is verified, record its attester. Check again that it was
        // not observed: two attestations of a validator can be verified at the same time.
        if chain
            .observed_gossip_attesters
            .write()
            .observe_validator(data.target.epoch, attester_index as usize)
            .map_err(BeaconChainError::from)?
        {
            return Err(Error::PriorAttestationKnown {
                validator_index: attester_index,
                epoch: data.target.epoch,
            });
        }

        let mut committee_bits: BitVector<<T::EthSpec as EthSpec>::MaxCommitteesPerSlot> =
            BitVector::default();
        committee_bits
            .set(committee_index as usize, true)
            .map_err(|e| Error::Invalid(e.into()))?;
        let mut aggregation_bits = ProgressiveBitList::with_capacity(committee.len());
        aggregation_bits
            .set(committee_position, true)
            .map_err(|e| Error::Invalid(e.into()))?;

        Ok(Self {
            attestation: Attestation::Izar(AttestationIzar {
                aggregation_bits,
                data: data.clone(),
                signature: XmssSignatures::<T::EthSpec>::new(vec![attestation.signature.clone()])?,
                committee_bits,
            }),
            indexed_attestation: attestation.to_indexed()?,
            single_attestation: attestation.clone(),
            subnet_id: expected_subnet_id,
            xmss_pubkey,
            signing_root,
        })
    }

    pub fn single_attestation(&self) -> &SingleAttestationIzar {
        &self.single_attestation
    }

    /// The subnet of the attestation's committee.
    pub fn subnet_id(&self) -> SubnetId {
        self.subnet_id
    }

    /// The XMSS public key that the signature was verified against.
    pub fn xmss_pubkey(&self) -> XmssPublicKey {
        self.xmss_pubkey
    }

    /// The signing root that the signature was verified for.
    pub fn signing_root(&self) -> Hash256 {
        self.signing_root
    }

    pub fn indexed_attestation(&self) -> &IndexedAttestation<T::EthSpec> {
        &self.indexed_attestation
    }
}

impl<T: BeaconChainTypes> VerifiedAttestation<T> for VerifiedSingleAttestationIzar<T> {
    fn attestation(&self) -> AttestationRef<'_, T::EthSpec> {
        self.attestation.to_ref()
    }

    fn indexed_attestation(&self) -> &IndexedAttestation<T::EthSpec> {
        &self.indexed_attestation
    }
}
