mod attester_slashing;
mod proposer_slashing;

pub use attester_slashing::{
    AttesterSlashing, AttesterSlashingBase, AttesterSlashingElectra, AttesterSlashingGloas,
    AttesterSlashingIzar, AttesterSlashingOnDisk, AttesterSlashingRef, AttesterSlashingRefOnDisk,
};
pub use proposer_slashing::{
    ProposerSlashing, ProposerSlashingBase, ProposerSlashingIzar, ProposerSlashingOnDisk,
    ProposerSlashingRef,
};
