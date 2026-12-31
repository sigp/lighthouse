# Orbit devnet 2 reference vectors

The vectors come from the Python spec at [3da78e0f](https://github.com/ethereum/consensus-specs/commit/3da78e0f1886539ed991758d1f278d6370a19f4d).
They use the minimal preset so the full state remains small. The epoch-zero case
uses the devnet's sixteen two-epoch levels and checks the reset at epoch 32. The
fork case upgrades Heze during a hold and checks that the next epoch can admit a
newly active validator when the next level begins.

To regenerate the vectors, generate the upstream minimal reference case
`test_fork_next_epoch_core_with_larger_activation` in the pinned spec checkout
using `make test fork=izar preset=minimal reftests=true k=test_fork_next_epoch_core_with_larger_activation`.
From that checkout, use its Python environment to run `generate.py` with
`PYTHONPATH=tests/core/pyspec` and pass the upstream case's `pre.ssz_snappy` file
as the argument. The generator prints the four state roots for comparison.
