use super::*;
use crate::case_result::compare_result;
use crate::impl_bls_load_case;
use serde::Deserialize;
use xmss::{XMSS_MESSAGE_BYTES_LEN, XmssPublicKey, XmssSignature};

#[derive(Debug, Clone, Deserialize)]
pub struct XmssVerifyInput {
    pub pubkey: String,
    pub message: String,
    pub signature: String,
}

/// A case of the `xmss/verify` handler: whether a leanXMSS signature verifies against a public
/// key and a 36-byte message.
///
/// The signature is raw bytes, so that a case can carry one of the wrong length, which does
/// not verify.
#[derive(Debug, Clone, Deserialize)]
pub struct XmssVerify {
    pub input: XmssVerifyInput,
    pub output: bool,
}

impl_bls_load_case!(XmssVerify, "data.yaml");

fn decode_hex(string: &str) -> Result<Vec<u8>, Error> {
    hex::decode(string.strip_prefix("0x").unwrap_or(string))
        .map_err(|e| Error::FailedToParseTest(format!("{e:?}")))
}

impl Case for XmssVerify {
    fn is_enabled_for_fork(fork_name: ForkName) -> bool {
        fork_name == ForkName::Pq
    }

    fn result(&self, _case_index: usize, _fork_name: ForkName) -> Result<(), Error> {
        let pubkey = XmssPublicKey::from_bytes(&decode_hex(&self.input.pubkey)?)
            .map_err(|e| Error::FailedToParseTest(format!("{e:?}")))?;
        let message: [u8; XMSS_MESSAGE_BYTES_LEN] = decode_hex(&self.input.message)?
            .try_into()
            .map_err(|_| Error::FailedToParseTest("message is not 36 bytes".into()))?;

        let signature_ok = XmssSignature::from_bytes(&decode_hex(&self.input.signature)?)
            .is_ok_and(|signature| xmss::verify(&pubkey, &message, &signature));

        compare_result::<bool, ()>(&Ok(signature_ok), &Some(self.output))
    }
}
