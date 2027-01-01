//! Test cases taken from ERC-8517 at commit c431c065.

#![cfg(test)]

use eth2_key_derivation::PqAccountSeed;

#[test]
fn erc8517_xmss_seeds() {
    for (account_seed, xmss_seed) in [
        (
            "78897286a417216b2c8fed7023496767bff03e25ce194c3c8123ab1a93feaed1",
            "aa81fb7ad2abaadad451a643181480e0c96b3edbfd71a09aea5fe5032072227e",
        ),
        (
            "6f2f82f43e691d722ec3b2c3c6acd4e27e171089c32147e5b9287d18be9c34c1",
            "635f163bd9e56ed4bfd6728a222848d9b165dc239f14addaa92f0831549555bb",
        ),
    ] {
        let bytes = hex::decode(account_seed).unwrap().try_into().unwrap();
        let seed = PqAccountSeed::from_bytes(bytes).xmss_seed();
        assert_eq!(hex::encode(seed), xmss_seed);
    }
}
