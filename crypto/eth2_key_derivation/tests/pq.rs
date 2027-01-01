//! Test cases taken from ERC-8517 at commit 7bfb4399.

#![cfg(test)]

use eth2_key_derivation::PqAccountSeed;

#[test]
fn erc8517_xmss_seeds() {
    for (account_seed, xmss_seed) in [
        (
            "ee1d40066f53bd0d20a88ab57c1280de92664310e9d761cbbdaeca74a4f423ee",
            "ba3b36677abd2e43ea745ce0e5edb213f30ed7d9e57d12af13108bfca66f4143",
        ),
        (
            "608358cb660b25413ae950b20d1b48a247e48b4639cb367d9d7e0864949217ac",
            "c8d90e161986b65ba4006bde8028cdb6d6e4a48fa7d5deaea918a41024d93da4",
        ),
        (
            "470b58a1f4c83393bb23a1624580572e97498ee71db90638020242ba5e32dfb8",
            "52789e0af71ff8a311bb238c676102c07041405c3459462593751183b1914791",
        ),
        (
            "18a45e80de0890e3fd960d7c292d99d1f1e47c2f718ca3519a3882765a58374e",
            "77b9c9d51131b2838a1925b1a96b13a8d4365ab2d7422d2ce09cad8b0164101a",
        ),
        (
            "ee80d82949019113c4bac1dc6179d02ab0dcf2c2a57cf22a7e34af531d97097e",
            "a25e5720b4f13345f1dff03ef8ecb7498fe88160f0789260a253b24464345d24",
        ),
        (
            "43068227ffb4a0eccf2aa741137bcfce1def34d269be0061751daabdf7e4572e",
            "8d256532b45f1ce581becdb15f4f91c2044bc79d2414d8a0326bdc337c4c51cc",
        ),
    ] {
        let bytes = hex::decode(account_seed).unwrap().try_into().unwrap();
        let seed = PqAccountSeed::from_bytes(bytes).xmss_seed();
        assert_eq!(hex::encode(seed), xmss_seed);
    }
}
