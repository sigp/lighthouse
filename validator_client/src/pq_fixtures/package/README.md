# Orbit validator package fixture

This fixture uses public BIP-39 test material on synthetic chain 3151908. eth2-val-tools at `e7d0ef1` generated accounts 0 through 7 with leanVM 0.24.0-beta.1, XMSS leaves `0:65535`, and VRF slots `0:1048575`. The keystore, password, and two cache records belong to account 7. The test recreates the indexed cache files by writing the records at the offsets for that account.

eth-beacon-genesis at `94c903f` generated the minimal Orbit genesis with eight validators, using the 80-byte public key records produced by eth2-val-tools.
