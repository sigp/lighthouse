"""Generate the local measurements vectors with consensus-specs@3da78e0f."""

from pathlib import Path
import sys

import snappy
from eth_consensus_specs.heze import minimal as heze
from eth_consensus_specs.izar import minimal as izar
from eth_consensus_specs.test.context import fork_epochs_at_genesis
from eth_consensus_specs.test.helpers.constants import IZAR
from eth_consensus_specs.test.helpers.genesis import create_genesis_state

OUTPUT = Path(__file__).resolve().parent
SWEEP = {
    "CORE_SIZE": 8,
    "CORE_SIZE_MAX": 40,
    "CORE_SIZE_HOLD_EPOCHS": 2,
    "ORBIT_SIZE": 8,
}


def save_case(name, pre, post, config):
    directory = OUTPUT / name
    directory.mkdir(exist_ok=True)
    (directory / "config.yaml").write_text(
        "".join(f"{key}: {value}\n" for key, value in config.items())
    )
    for phase, state in [("pre", pre), ("post", post)]:
        (directory / f"{phase}.ssz_snappy").write_bytes(snappy.compress(state.encode_bytes()))
        print(name, phase, state.hash_tree_root().hex())
    return directory


def generate_reset_case():
    config = {
        **fork_epochs_at_genesis(IZAR),
        **SWEEP,
        "CORE_SIZE_CYCLE_EPOCHS": 16,
        "ATTESTER_SLASHINGS_DISABLED_EPOCH": 0,
    }
    izar.config = izar.config._replace(**config)
    balances = [izar.MIN_ACTIVATION_BALANCE] * 64
    pre = create_genesis_state(izar, balances, izar.MIN_ACTIVATION_BALANCE)
    pre.core_entry_balance = izar.Gwei(17)
    post = pre.copy()
    previous_core, previous_orbit = None, None
    for epoch in range(34):
        if epoch > 0:
            izar.process_slots(post, izar.Slot(epoch * izar.SLOTS_PER_EPOCH))
        current = izar.get_attesting_set(post, izar.Epoch(epoch))
        core, orbit = list(current.core), list(current.orbit)
        assert len(core) == 8 + 8 * (4 * ((epoch // 2) % 16) // 15)
        assert len(orbit) == 8
        assert len(set(core + orbit)) == len(core) + len(orbit)
        assert post.core_entry_balance == 17
        if epoch % 2 == 1:
            assert core == previous_core
        if epoch > 0:
            assert orbit != previous_orbit
        previous_core, previous_orbit = core, orbit
    directory = save_case("epoch_32_reset", pre, post, config)
    (directory / "slots.yaml").write_text(f"{int(post.slot)}\n")


def generate_fork_case(upstream_pre):
    # An upgrade in the second epoch of a hold initializes that epoch's core.
    # The following epoch starts a new level and admits the newly active validator.
    config = {**SWEEP, "CORE_SIZE_CYCLE_EPOCHS": 4}
    izar.config = izar.config._replace(**config)
    pre = heze.BeaconState.decode_bytes(snappy.decompress(upstream_pre.read_bytes()))
    heze.process_slots(pre, heze.Slot(3 * heze.SLOTS_PER_EPOCH))
    late = len(pre.validators) - 1
    pre.validators[late].activation_epoch = heze.Epoch(4)
    post = izar.upgrade_to_izar(pre)
    held = izar.get_attesting_set(post, izar.Epoch(3))
    reranked = izar.get_attesting_set(post, izar.Epoch(4))
    assert len(held.core) == 16 and len(reranked.core) == 24
    assert late not in held.core and late in reranked.core
    assert len(held.orbit) == len(reranked.orbit) == 8
    directory = save_case("mid_hold_fork", pre, post, config)
    (directory / "meta.yaml").write_text("fork: izar\n")


if __name__ == "__main__":
    generate_reset_case()
    generate_fork_case(Path(sys.argv[1]))
