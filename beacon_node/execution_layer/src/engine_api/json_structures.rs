use super::*;
use alloy_rlp::RlpEncodable;
use serde::{Deserialize, Serialize};
use ssz::{Decode, TryFromIter};
use ssz_types::{FixedVector, ProgressiveVariableList, VariableList, typenum::Unsigned};
use strum::EnumString;
use superstruct::superstruct;
use types::data::{BlobsList, Cell, ColumnIndex};
use types::execution::{
    BlockAccessList, ExecutionRequestsElectra, ExecutionRequestsGloas, ExecutionRequestsHeze,
    ExecutionRequestsIzar, ProgressiveTransactions, RequestType,
};
use types::kzg_ext::KzgCommitments;
use types::{Blob, KzgProof};

#[derive(Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct JsonRequestBody<'a> {
    pub jsonrpc: &'a str,
    pub method: &'a str,
    pub params: serde_json::Value,
    pub id: serde_json::Value,
}

#[derive(Debug, PartialEq, Serialize, Deserialize)]
pub struct JsonError {
    pub code: i64,
    pub message: String,
}

#[derive(Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct JsonResponseBody {
    pub jsonrpc: String,
    #[serde(default)]
    pub error: Option<JsonError>,
    #[serde(default)]
    pub result: serde_json::Value,
    pub id: serde_json::Value,
}

#[derive(Debug, PartialEq, Clone, Serialize, Deserialize)]
#[serde(transparent)]
pub struct TransparentJsonPayloadId(#[serde(with = "serde_utils::bytes_8_hex")] pub PayloadId);

impl From<PayloadId> for TransparentJsonPayloadId {
    fn from(id: PayloadId) -> Self {
        Self(id)
    }
}

impl From<TransparentJsonPayloadId> for PayloadId {
    fn from(wrapper: TransparentJsonPayloadId) -> Self {
        wrapper.0
    }
}

/// On the request, use a transparent wrapper.
pub type JsonPayloadIdRequest = TransparentJsonPayloadId;

/// On the response, expect without the object wrapper (non-transparent).
#[derive(Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct JsonPayloadIdResponse {
    #[serde(with = "serde_utils::bytes_8_hex")]
    pub payload_id: PayloadId,
}

#[superstruct(
    variants(Bellatrix, Capella, Deneb, Electra, Fulu, Gloas, Heze, Izar),
    variant_attributes(
        derive(Debug, PartialEq, Default, Serialize, Deserialize,),
        serde(bound = "E: EthSpec", rename_all = "camelCase"),
    ),
    cast_error(ty = "Error", expr = "Error::IncorrectStateVariant"),
    partial_getter_error(ty = "Error", expr = "Error::IncorrectStateVariant")
)]
#[derive(Debug, PartialEq, Serialize, Deserialize)]
#[serde(bound = "E: EthSpec", rename_all = "camelCase", untagged)]
pub struct JsonExecutionPayload<E: EthSpec> {
    pub parent_hash: ExecutionBlockHash,
    #[serde(with = "serde_utils::address_hex")]
    pub fee_recipient: Address,
    pub state_root: Hash256,
    pub receipts_root: Hash256,
    #[serde(with = "serde_logs_bloom")]
    pub logs_bloom: FixedVector<u8, E::BytesPerLogsBloom>,
    pub prev_randao: Hash256,
    #[serde(with = "serde_utils::u64_hex_be")]
    pub block_number: u64,
    #[serde(with = "serde_utils::u64_hex_be")]
    pub gas_limit: u64,
    #[serde(with = "serde_utils::u64_hex_be")]
    pub gas_used: u64,
    #[serde(with = "serde_utils::u64_hex_be")]
    pub timestamp: u64,
    #[serde(with = "ssz_types::serde_utils::hex_var_list")]
    pub extra_data: VariableList<u8, E::MaxExtraDataBytes>,
    #[serde(with = "serde_utils::u256_hex_be")]
    pub base_fee_per_gas: Uint256,

    pub block_hash: ExecutionBlockHash,
    #[superstruct(
        only(Bellatrix, Capella, Deneb, Electra, Fulu),
        partial_getter(rename = "transactions_bounded")
    )]
    #[serde(with = "ssz_types::serde_utils::list_of_hex_var_list")]
    pub transactions: Transactions<E>,
    #[superstruct(
        only(Gloas, Heze, Izar),
        partial_getter(rename = "transactions_progressive")
    )]
    #[serde(with = "ssz_types::serde_utils::prog_list_of_hex_prog_var_list")]
    pub transactions: ProgressiveTransactions<E>,
    #[superstruct(
        only(Capella, Deneb, Electra, Fulu),
        partial_getter(rename = "withdrawals_bounded")
    )]
    pub withdrawals: VariableList<JsonWithdrawal, E::MaxWithdrawalsPerPayload>,
    #[superstruct(
        only(Gloas, Heze, Izar),
        partial_getter(rename = "withdrawals_progressive")
    )]
    pub withdrawals: ProgressiveVariableList<JsonWithdrawal, E::MaxWithdrawalsPerPayload>,
    #[superstruct(only(Deneb, Electra, Fulu, Gloas, Heze, Izar))]
    #[serde(with = "serde_utils::u64_hex_be")]
    pub blob_gas_used: u64,
    #[superstruct(only(Deneb, Electra, Fulu, Gloas, Heze, Izar))]
    #[serde(with = "serde_utils::u64_hex_be")]
    pub excess_blob_gas: u64,
    #[superstruct(only(Gloas, Heze, Izar))]
    #[serde(with = "ssz_types::serde_utils::hex_prog_var_list")]
    pub block_access_list: BlockAccessList,
    #[superstruct(only(Gloas, Heze, Izar))]
    #[serde(with = "serde_utils::u64_hex_be")]
    pub slot_number: u64,
}

impl<E: EthSpec> From<ExecutionPayloadBellatrix<E>> for JsonExecutionPayloadBellatrix<E> {
    fn from(payload: ExecutionPayloadBellatrix<E>) -> Self {
        JsonExecutionPayloadBellatrix {
            parent_hash: payload.parent_hash,
            fee_recipient: payload.fee_recipient,
            state_root: payload.state_root,
            receipts_root: payload.receipts_root,
            logs_bloom: payload.logs_bloom,
            prev_randao: payload.prev_randao,
            block_number: payload.block_number,
            gas_limit: payload.gas_limit,
            gas_used: payload.gas_used,
            timestamp: payload.timestamp,
            extra_data: payload.extra_data,
            base_fee_per_gas: payload.base_fee_per_gas,
            block_hash: payload.block_hash,
            transactions: payload.transactions,
        }
    }
}
impl<E: EthSpec> TryFrom<ExecutionPayloadCapella<E>> for JsonExecutionPayloadCapella<E> {
    type Error = ssz_types::Error;

    fn try_from(payload: ExecutionPayloadCapella<E>) -> Result<Self, Self::Error> {
        Ok(JsonExecutionPayloadCapella {
            parent_hash: payload.parent_hash,
            fee_recipient: payload.fee_recipient,
            state_root: payload.state_root,
            receipts_root: payload.receipts_root,
            logs_bloom: payload.logs_bloom,
            prev_randao: payload.prev_randao,
            block_number: payload.block_number,
            gas_limit: payload.gas_limit,
            gas_used: payload.gas_used,
            timestamp: payload.timestamp,
            extra_data: payload.extra_data,
            base_fee_per_gas: payload.base_fee_per_gas,
            block_hash: payload.block_hash,
            transactions: payload.transactions,
            withdrawals: withdrawals_to_json(payload.withdrawals)?,
        })
    }
}
impl<E: EthSpec> TryFrom<ExecutionPayloadDeneb<E>> for JsonExecutionPayloadDeneb<E> {
    type Error = ssz_types::Error;

    fn try_from(payload: ExecutionPayloadDeneb<E>) -> Result<Self, Self::Error> {
        Ok(JsonExecutionPayloadDeneb {
            parent_hash: payload.parent_hash,
            fee_recipient: payload.fee_recipient,
            state_root: payload.state_root,
            receipts_root: payload.receipts_root,
            logs_bloom: payload.logs_bloom,
            prev_randao: payload.prev_randao,
            block_number: payload.block_number,
            gas_limit: payload.gas_limit,
            gas_used: payload.gas_used,
            timestamp: payload.timestamp,
            extra_data: payload.extra_data,
            base_fee_per_gas: payload.base_fee_per_gas,
            block_hash: payload.block_hash,
            transactions: payload.transactions,
            withdrawals: withdrawals_to_json(payload.withdrawals)?,
            blob_gas_used: payload.blob_gas_used,
            excess_blob_gas: payload.excess_blob_gas,
        })
    }
}

impl<E: EthSpec> TryFrom<ExecutionPayloadElectra<E>> for JsonExecutionPayloadElectra<E> {
    type Error = ssz_types::Error;

    fn try_from(payload: ExecutionPayloadElectra<E>) -> Result<Self, Self::Error> {
        Ok(JsonExecutionPayloadElectra {
            parent_hash: payload.parent_hash,
            fee_recipient: payload.fee_recipient,
            state_root: payload.state_root,
            receipts_root: payload.receipts_root,
            logs_bloom: payload.logs_bloom,
            prev_randao: payload.prev_randao,
            block_number: payload.block_number,
            gas_limit: payload.gas_limit,
            gas_used: payload.gas_used,
            timestamp: payload.timestamp,
            extra_data: payload.extra_data,
            base_fee_per_gas: payload.base_fee_per_gas,
            block_hash: payload.block_hash,
            transactions: payload.transactions,
            withdrawals: withdrawals_to_json(payload.withdrawals)?,
            blob_gas_used: payload.blob_gas_used,
            excess_blob_gas: payload.excess_blob_gas,
        })
    }
}

impl<E: EthSpec> TryFrom<ExecutionPayloadFulu<E>> for JsonExecutionPayloadFulu<E> {
    type Error = ssz_types::Error;

    fn try_from(payload: ExecutionPayloadFulu<E>) -> Result<Self, Self::Error> {
        Ok(JsonExecutionPayloadFulu {
            parent_hash: payload.parent_hash,
            fee_recipient: payload.fee_recipient,
            state_root: payload.state_root,
            receipts_root: payload.receipts_root,
            logs_bloom: payload.logs_bloom,
            prev_randao: payload.prev_randao,
            block_number: payload.block_number,
            gas_limit: payload.gas_limit,
            gas_used: payload.gas_used,
            timestamp: payload.timestamp,
            extra_data: payload.extra_data,
            base_fee_per_gas: payload.base_fee_per_gas,
            block_hash: payload.block_hash,
            transactions: payload.transactions,
            withdrawals: withdrawals_to_json(payload.withdrawals)?,
            blob_gas_used: payload.blob_gas_used,
            excess_blob_gas: payload.excess_blob_gas,
        })
    }
}

impl<E: EthSpec> TryFrom<ExecutionPayloadGloas<E>> for JsonExecutionPayloadGloas<E> {
    type Error = ssz_types::Error;

    fn try_from(payload: ExecutionPayloadGloas<E>) -> Result<Self, Self::Error> {
        Ok(JsonExecutionPayloadGloas {
            parent_hash: payload.parent_hash,
            fee_recipient: payload.fee_recipient,
            state_root: payload.state_root,
            receipts_root: payload.receipts_root,
            logs_bloom: payload.logs_bloom,
            prev_randao: payload.prev_randao,
            block_number: payload.block_number,
            gas_limit: payload.gas_limit,
            gas_used: payload.gas_used,
            timestamp: payload.timestamp,
            extra_data: payload.extra_data,
            base_fee_per_gas: payload.base_fee_per_gas,
            block_hash: payload.block_hash,
            transactions: payload.transactions,
            withdrawals: ProgressiveVariableList::try_from_iter(
                payload.withdrawals.into_iter().map(Into::into),
            )?,
            blob_gas_used: payload.blob_gas_used,
            excess_blob_gas: payload.excess_blob_gas,
            block_access_list: payload.block_access_list,
            slot_number: payload.slot_number.into(),
        })
    }
}

impl<E: EthSpec> TryFrom<ExecutionPayloadHeze<E>> for JsonExecutionPayloadHeze<E> {
    type Error = ssz_types::Error;

    fn try_from(payload: ExecutionPayloadHeze<E>) -> Result<Self, Self::Error> {
        Ok(JsonExecutionPayloadHeze {
            parent_hash: payload.parent_hash,
            fee_recipient: payload.fee_recipient,
            state_root: payload.state_root,
            receipts_root: payload.receipts_root,
            logs_bloom: payload.logs_bloom,
            prev_randao: payload.prev_randao,
            block_number: payload.block_number,
            gas_limit: payload.gas_limit,
            gas_used: payload.gas_used,
            timestamp: payload.timestamp,
            extra_data: payload.extra_data,
            base_fee_per_gas: payload.base_fee_per_gas,
            block_hash: payload.block_hash,
            transactions: payload.transactions,
            withdrawals: ProgressiveVariableList::try_from_iter(
                payload.withdrawals.into_iter().map(Into::into),
            )?,
            blob_gas_used: payload.blob_gas_used,
            excess_blob_gas: payload.excess_blob_gas,
            block_access_list: payload.block_access_list,
            slot_number: payload.slot_number.into(),
        })
    }
}

impl<E: EthSpec> TryFrom<ExecutionPayloadIzar<E>> for JsonExecutionPayloadIzar<E> {
    type Error = ssz_types::Error;

    fn try_from(payload: ExecutionPayloadIzar<E>) -> Result<Self, Self::Error> {
        Ok(JsonExecutionPayloadIzar {
            parent_hash: payload.parent_hash,
            fee_recipient: payload.fee_recipient,
            state_root: payload.state_root,
            receipts_root: payload.receipts_root,
            logs_bloom: payload.logs_bloom,
            prev_randao: payload.prev_randao,
            block_number: payload.block_number,
            gas_limit: payload.gas_limit,
            gas_used: payload.gas_used,
            timestamp: payload.timestamp,
            extra_data: payload.extra_data,
            base_fee_per_gas: payload.base_fee_per_gas,
            block_hash: payload.block_hash,
            transactions: payload.transactions,
            withdrawals: ProgressiveVariableList::try_from_iter(
                payload.withdrawals.into_iter().map(Into::into),
            )?,
            blob_gas_used: payload.blob_gas_used,
            excess_blob_gas: payload.excess_blob_gas,
            block_access_list: payload.block_access_list,
            slot_number: payload.slot_number.into(),
        })
    }
}

impl<E: EthSpec> TryFrom<ExecutionPayload<E>> for JsonExecutionPayload<E> {
    type Error = ssz_types::Error;

    fn try_from(execution_payload: ExecutionPayload<E>) -> Result<Self, Self::Error> {
        match execution_payload {
            ExecutionPayload::Bellatrix(payload) => {
                Ok(JsonExecutionPayload::Bellatrix(payload.into()))
            }
            ExecutionPayload::Capella(payload) => {
                Ok(JsonExecutionPayload::Capella(payload.try_into()?))
            }
            ExecutionPayload::Deneb(payload) => {
                Ok(JsonExecutionPayload::Deneb(payload.try_into()?))
            }
            ExecutionPayload::Electra(payload) => {
                Ok(JsonExecutionPayload::Electra(payload.try_into()?))
            }
            ExecutionPayload::Fulu(payload) => Ok(JsonExecutionPayload::Fulu(payload.try_into()?)),
            ExecutionPayload::Gloas(payload) => {
                Ok(JsonExecutionPayload::Gloas(payload.try_into()?))
            }
            ExecutionPayload::Heze(payload) => Ok(JsonExecutionPayload::Heze(payload.try_into()?)),
            ExecutionPayload::Izar(payload) => Ok(JsonExecutionPayload::Izar(payload.try_into()?)),
        }
    }
}

impl<E: EthSpec> From<JsonExecutionPayloadBellatrix<E>> for ExecutionPayloadBellatrix<E> {
    fn from(payload: JsonExecutionPayloadBellatrix<E>) -> Self {
        ExecutionPayloadBellatrix {
            parent_hash: payload.parent_hash,
            fee_recipient: payload.fee_recipient,
            state_root: payload.state_root,
            receipts_root: payload.receipts_root,
            logs_bloom: payload.logs_bloom,
            prev_randao: payload.prev_randao,
            block_number: payload.block_number,
            gas_limit: payload.gas_limit,
            gas_used: payload.gas_used,
            timestamp: payload.timestamp,
            extra_data: payload.extra_data,
            base_fee_per_gas: payload.base_fee_per_gas,
            block_hash: payload.block_hash,
            transactions: payload.transactions,
        }
    }
}
impl<E: EthSpec> TryFrom<JsonExecutionPayloadCapella<E>> for ExecutionPayloadCapella<E> {
    type Error = ssz_types::Error;

    fn try_from(payload: JsonExecutionPayloadCapella<E>) -> Result<Self, Self::Error> {
        Ok(ExecutionPayloadCapella {
            parent_hash: payload.parent_hash,
            fee_recipient: payload.fee_recipient,
            state_root: payload.state_root,
            receipts_root: payload.receipts_root,
            logs_bloom: payload.logs_bloom,
            prev_randao: payload.prev_randao,
            block_number: payload.block_number,
            gas_limit: payload.gas_limit,
            gas_used: payload.gas_used,
            timestamp: payload.timestamp,
            extra_data: payload.extra_data,
            base_fee_per_gas: payload.base_fee_per_gas,
            block_hash: payload.block_hash,
            transactions: payload.transactions,
            withdrawals: withdrawals_from_json(payload.withdrawals)?,
        })
    }
}

impl<E: EthSpec> TryFrom<JsonExecutionPayloadDeneb<E>> for ExecutionPayloadDeneb<E> {
    type Error = ssz_types::Error;

    fn try_from(payload: JsonExecutionPayloadDeneb<E>) -> Result<Self, Self::Error> {
        Ok(ExecutionPayloadDeneb {
            parent_hash: payload.parent_hash,
            fee_recipient: payload.fee_recipient,
            state_root: payload.state_root,
            receipts_root: payload.receipts_root,
            logs_bloom: payload.logs_bloom,
            prev_randao: payload.prev_randao,
            block_number: payload.block_number,
            gas_limit: payload.gas_limit,
            gas_used: payload.gas_used,
            timestamp: payload.timestamp,
            extra_data: payload.extra_data,
            base_fee_per_gas: payload.base_fee_per_gas,
            block_hash: payload.block_hash,
            transactions: payload.transactions,
            withdrawals: withdrawals_from_json(payload.withdrawals)?,
            blob_gas_used: payload.blob_gas_used,
            excess_blob_gas: payload.excess_blob_gas,
        })
    }
}

impl<E: EthSpec> TryFrom<JsonExecutionPayloadElectra<E>> for ExecutionPayloadElectra<E> {
    type Error = ssz_types::Error;

    fn try_from(payload: JsonExecutionPayloadElectra<E>) -> Result<Self, Self::Error> {
        Ok(ExecutionPayloadElectra {
            parent_hash: payload.parent_hash,
            fee_recipient: payload.fee_recipient,
            state_root: payload.state_root,
            receipts_root: payload.receipts_root,
            logs_bloom: payload.logs_bloom,
            prev_randao: payload.prev_randao,
            block_number: payload.block_number,
            gas_limit: payload.gas_limit,
            gas_used: payload.gas_used,
            timestamp: payload.timestamp,
            extra_data: payload.extra_data,
            base_fee_per_gas: payload.base_fee_per_gas,
            block_hash: payload.block_hash,
            transactions: payload.transactions,
            withdrawals: withdrawals_from_json(payload.withdrawals)?,
            blob_gas_used: payload.blob_gas_used,
            excess_blob_gas: payload.excess_blob_gas,
        })
    }
}

impl<E: EthSpec> TryFrom<JsonExecutionPayloadFulu<E>> for ExecutionPayloadFulu<E> {
    type Error = ssz_types::Error;

    fn try_from(payload: JsonExecutionPayloadFulu<E>) -> Result<Self, Self::Error> {
        Ok(ExecutionPayloadFulu {
            parent_hash: payload.parent_hash,
            fee_recipient: payload.fee_recipient,
            state_root: payload.state_root,
            receipts_root: payload.receipts_root,
            logs_bloom: payload.logs_bloom,
            prev_randao: payload.prev_randao,
            block_number: payload.block_number,
            gas_limit: payload.gas_limit,
            gas_used: payload.gas_used,
            timestamp: payload.timestamp,
            extra_data: payload.extra_data,
            base_fee_per_gas: payload.base_fee_per_gas,
            block_hash: payload.block_hash,
            transactions: payload.transactions,
            withdrawals: withdrawals_from_json(payload.withdrawals)?,
            blob_gas_used: payload.blob_gas_used,
            excess_blob_gas: payload.excess_blob_gas,
        })
    }
}

impl<E: EthSpec> TryFrom<JsonExecutionPayloadGloas<E>> for ExecutionPayloadGloas<E> {
    type Error = ssz_types::Error;

    fn try_from(payload: JsonExecutionPayloadGloas<E>) -> Result<Self, Self::Error> {
        Ok(ExecutionPayloadGloas {
            parent_hash: payload.parent_hash,
            fee_recipient: payload.fee_recipient,
            state_root: payload.state_root,
            receipts_root: payload.receipts_root,
            logs_bloom: payload.logs_bloom,
            prev_randao: payload.prev_randao,
            block_number: payload.block_number,
            gas_limit: payload.gas_limit,
            gas_used: payload.gas_used,
            timestamp: payload.timestamp,
            extra_data: payload.extra_data,
            base_fee_per_gas: payload.base_fee_per_gas,
            block_hash: payload.block_hash,
            transactions: payload.transactions,
            withdrawals: ProgressiveVariableList::try_from_iter(
                payload.withdrawals.into_iter().map(Into::into),
            )?,
            blob_gas_used: payload.blob_gas_used,
            excess_blob_gas: payload.excess_blob_gas,
            block_access_list: payload.block_access_list,
            slot_number: payload.slot_number.into(),
        })
    }
}

impl<E: EthSpec> TryFrom<JsonExecutionPayloadHeze<E>> for ExecutionPayloadHeze<E> {
    type Error = ssz_types::Error;

    fn try_from(payload: JsonExecutionPayloadHeze<E>) -> Result<Self, Self::Error> {
        Ok(ExecutionPayloadHeze {
            parent_hash: payload.parent_hash,
            fee_recipient: payload.fee_recipient,
            state_root: payload.state_root,
            receipts_root: payload.receipts_root,
            logs_bloom: payload.logs_bloom,
            prev_randao: payload.prev_randao,
            block_number: payload.block_number,
            gas_limit: payload.gas_limit,
            gas_used: payload.gas_used,
            timestamp: payload.timestamp,
            extra_data: payload.extra_data,
            base_fee_per_gas: payload.base_fee_per_gas,
            block_hash: payload.block_hash,
            transactions: payload.transactions,
            withdrawals: ProgressiveVariableList::try_from_iter(
                payload.withdrawals.into_iter().map(Into::into),
            )?,
            blob_gas_used: payload.blob_gas_used,
            excess_blob_gas: payload.excess_blob_gas,
            block_access_list: payload.block_access_list,
            slot_number: payload.slot_number.into(),
        })
    }
}

impl<E: EthSpec> TryFrom<JsonExecutionPayloadIzar<E>> for ExecutionPayloadIzar<E> {
    type Error = ssz_types::Error;

    fn try_from(payload: JsonExecutionPayloadIzar<E>) -> Result<Self, Self::Error> {
        Ok(ExecutionPayloadIzar {
            parent_hash: payload.parent_hash,
            fee_recipient: payload.fee_recipient,
            state_root: payload.state_root,
            receipts_root: payload.receipts_root,
            logs_bloom: payload.logs_bloom,
            prev_randao: payload.prev_randao,
            block_number: payload.block_number,
            gas_limit: payload.gas_limit,
            gas_used: payload.gas_used,
            timestamp: payload.timestamp,
            extra_data: payload.extra_data,
            base_fee_per_gas: payload.base_fee_per_gas,
            block_hash: payload.block_hash,
            transactions: payload.transactions,
            withdrawals: ProgressiveVariableList::try_from_iter(
                payload.withdrawals.into_iter().map(Into::into),
            )?,
            blob_gas_used: payload.blob_gas_used,
            excess_blob_gas: payload.excess_blob_gas,
            block_access_list: payload.block_access_list,
            slot_number: payload.slot_number.into(),
        })
    }
}

impl<E: EthSpec> TryFrom<JsonExecutionPayload<E>> for ExecutionPayload<E> {
    type Error = ssz_types::Error;

    fn try_from(json_execution_payload: JsonExecutionPayload<E>) -> Result<Self, Self::Error> {
        match json_execution_payload {
            JsonExecutionPayload::Bellatrix(payload) => {
                Ok(ExecutionPayload::Bellatrix(payload.into()))
            }
            JsonExecutionPayload::Capella(payload) => {
                Ok(ExecutionPayload::Capella(payload.try_into()?))
            }
            JsonExecutionPayload::Deneb(payload) => {
                Ok(ExecutionPayload::Deneb(payload.try_into()?))
            }
            JsonExecutionPayload::Electra(payload) => {
                Ok(ExecutionPayload::Electra(payload.try_into()?))
            }
            JsonExecutionPayload::Fulu(payload) => Ok(ExecutionPayload::Fulu(payload.try_into()?)),
            JsonExecutionPayload::Gloas(payload) => {
                Ok(ExecutionPayload::Gloas(payload.try_into()?))
            }
            JsonExecutionPayload::Heze(payload) => Ok(ExecutionPayload::Heze(payload.try_into()?)),
            JsonExecutionPayload::Izar(payload) => Ok(ExecutionPayload::Izar(payload.try_into()?)),
        }
    }
}

#[derive(Debug, Clone)]
pub enum RequestsError {
    InvalidHex(hex::FromHexError),
    EmptyRequest(usize),
    InvalidOrdering,
    InvalidPrefix(u8),
    DecodeError(String),
    VariantMismatch,
}

/// Format of `ExecutionRequests` received over the engine api.
///
/// Array of ssz-encoded requests list encoded as hex bytes prefixed
/// with a `RequestType`
#[derive(Debug, Default, Clone, PartialEq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct JsonExecutionRequests(pub Vec<String>);

impl<E: EthSpec> From<ExecutionRequests<E>> for JsonExecutionRequests {
    fn from(requests: ExecutionRequests<E>) -> Self {
        // Each element is a `RequestType`-prefixed, SSZ-encoded request list.
        let result = requests
            .get_execution_requests_list()
            .into_iter()
            .map(|bytes| format!("0x{}", hex::encode(bytes)))
            .collect();
        JsonExecutionRequests(result)
    }
}

/// Parse an EIP-7685 `JsonExecutionRequests` list using the request types for the fork.
///
/// Gloas uses progressive lists and removes the deposit-request count limit.
/// Builder requests are only valid from Gloas onwards, and PQ registration requests from Heze.
fn parse_execution_requests<E: EthSpec>(
    value: JsonExecutionRequests,
    fork_name: ForkName,
) -> Result<ExecutionRequests<E>, RequestsError> {
    fn decode<T: Decode>(bytes: &[u8], kind: RequestType) -> Result<T, RequestsError> {
        T::from_ssz_bytes(bytes).map_err(|e| {
            RequestsError::DecodeError(format!("Failed to decode {kind:?}Request from EL: {e:?}"))
        })
    }

    let mut requests = if fork_name.izar_enabled() {
        ExecutionRequests::Izar(ExecutionRequestsIzar::<E>::default())
    } else if fork_name.heze_enabled() {
        ExecutionRequests::Heze(ExecutionRequestsHeze::<E>::default())
    } else if fork_name.gloas_enabled() {
        ExecutionRequests::Gloas(ExecutionRequestsGloas::<E>::default())
    } else {
        ExecutionRequests::Electra(ExecutionRequestsElectra::<E>::default())
    };
    let mut prev_prefix: Option<RequestType> = None;
    for (i, request) in value.0.into_iter().enumerate() {
        // hex string
        let decoded_bytes = hex::decode(request.strip_prefix("0x").unwrap_or(&request))
            .map_err(RequestsError::InvalidHex)?;

        // The first byte of each element is the `request_type` and the remaining bytes are the `request_data`.
        // Elements with empty `request_data` **MUST** be excluded from the list.
        let Some((prefix_byte, request_bytes)) = decoded_bytes.split_first() else {
            return Err(RequestsError::EmptyRequest(i));
        };
        if request_bytes.is_empty() {
            return Err(RequestsError::EmptyRequest(i));
        }
        // Elements of the list **MUST** be ordered by `request_type` in ascending order
        let current_prefix =
            RequestType::from_u8(*prefix_byte).ok_or(RequestsError::InvalidPrefix(*prefix_byte))?;
        if let Some(prev) = prev_prefix
            && prev.to_u8() >= current_prefix.to_u8()
        {
            return Err(RequestsError::InvalidOrdering);
        }
        prev_prefix = Some(current_prefix);

        match &mut requests {
            ExecutionRequests::Electra(requests) => match current_prefix {
                RequestType::Deposit => {
                    requests.deposits = decode(request_bytes, current_prefix)?;
                }
                RequestType::Withdrawal => {
                    requests.withdrawals = decode(request_bytes, current_prefix)?;
                }
                RequestType::Consolidation => {
                    requests.consolidations = decode(request_bytes, current_prefix)?;
                }
                RequestType::LegacyBuilderDeposit
                | RequestType::BuilderExit
                | RequestType::ValidatorPqRegistration
                | RequestType::BuilderPqRegistration
                | RequestType::ValidatorDeposit
                | RequestType::BuilderDeposit => {
                    return Err(RequestsError::VariantMismatch);
                }
            },
            ExecutionRequests::Gloas(requests) => match current_prefix {
                RequestType::Deposit => {
                    requests.deposits = decode(request_bytes, current_prefix)?;
                }
                RequestType::Withdrawal => {
                    requests.withdrawals = decode(request_bytes, current_prefix)?;
                }
                RequestType::Consolidation => {
                    requests.consolidations = decode(request_bytes, current_prefix)?;
                }
                RequestType::LegacyBuilderDeposit => {
                    requests.builder_deposits = decode(request_bytes, current_prefix)?;
                }
                RequestType::BuilderExit => {
                    requests.builder_exits = decode(request_bytes, current_prefix)?;
                }
                RequestType::ValidatorPqRegistration
                | RequestType::BuilderPqRegistration
                | RequestType::ValidatorDeposit
                | RequestType::BuilderDeposit => {
                    return Err(RequestsError::VariantMismatch);
                }
            },
            ExecutionRequests::Heze(requests) => match current_prefix {
                RequestType::Deposit => {
                    requests.deposits = decode(request_bytes, current_prefix)?;
                }
                RequestType::Withdrawal => {
                    requests.withdrawals = decode(request_bytes, current_prefix)?;
                }
                RequestType::Consolidation => {
                    requests.consolidations = decode(request_bytes, current_prefix)?;
                }
                RequestType::LegacyBuilderDeposit => {
                    requests.builder_deposits = decode(request_bytes, current_prefix)?;
                }
                RequestType::BuilderExit => {
                    requests.builder_exits = decode(request_bytes, current_prefix)?;
                }
                RequestType::ValidatorPqRegistration => {
                    requests.validator_pq_registrations = decode(request_bytes, current_prefix)?;
                }
                RequestType::BuilderPqRegistration => {
                    requests.builder_pq_registrations = decode(request_bytes, current_prefix)?;
                }
                RequestType::ValidatorDeposit | RequestType::BuilderDeposit => {
                    return Err(RequestsError::VariantMismatch);
                }
            },
            ExecutionRequests::Izar(requests) => match current_prefix {
                RequestType::Deposit => {
                    requests.deposits = decode(request_bytes, current_prefix)?;
                }
                RequestType::Withdrawal => {
                    requests.withdrawals = decode(request_bytes, current_prefix)?;
                }
                RequestType::Consolidation => {
                    requests.consolidations = decode(request_bytes, current_prefix)?;
                }
                RequestType::LegacyBuilderDeposit => {
                    requests.legacy_builder_deposits = decode(request_bytes, current_prefix)?;
                }
                RequestType::BuilderExit => {
                    requests.builder_exits = decode(request_bytes, current_prefix)?;
                }
                RequestType::ValidatorPqRegistration => {
                    requests.validator_pq_registrations = decode(request_bytes, current_prefix)?;
                }
                RequestType::BuilderPqRegistration => {
                    requests.builder_pq_registrations = decode(request_bytes, current_prefix)?;
                }
                RequestType::ValidatorDeposit => {
                    requests.validator_deposits = decode(request_bytes, current_prefix)?;
                }
                RequestType::BuilderDeposit => {
                    requests.builder_deposits = decode(request_bytes, current_prefix)?;
                }
            },
        }
    }

    Ok(requests)
}

impl<E: EthSpec> TryFrom<JsonExecutionRequests> for ExecutionRequestsElectra<E> {
    type Error = RequestsError;

    fn try_from(value: JsonExecutionRequests) -> Result<Self, Self::Error> {
        match parse_execution_requests::<E>(value, ForkName::Electra)? {
            ExecutionRequests::Electra(requests) => Ok(requests),
            ExecutionRequests::Gloas(_)
            | ExecutionRequests::Heze(_)
            | ExecutionRequests::Izar(_) => Err(RequestsError::VariantMismatch),
        }
    }
}

impl<E: EthSpec> TryFrom<JsonExecutionRequests> for ExecutionRequestsGloas<E> {
    type Error = RequestsError;

    fn try_from(value: JsonExecutionRequests) -> Result<Self, Self::Error> {
        match parse_execution_requests::<E>(value, ForkName::Gloas)? {
            ExecutionRequests::Gloas(requests) => Ok(requests),
            ExecutionRequests::Electra(_)
            | ExecutionRequests::Heze(_)
            | ExecutionRequests::Izar(_) => Err(RequestsError::VariantMismatch),
        }
    }
}

impl<E: EthSpec> TryFrom<JsonExecutionRequests> for ExecutionRequestsHeze<E> {
    type Error = RequestsError;

    fn try_from(value: JsonExecutionRequests) -> Result<Self, Self::Error> {
        match parse_execution_requests::<E>(value, ForkName::Heze)? {
            ExecutionRequests::Heze(requests) => Ok(requests),
            ExecutionRequests::Electra(_)
            | ExecutionRequests::Gloas(_)
            | ExecutionRequests::Izar(_) => Err(RequestsError::VariantMismatch),
        }
    }
}

impl<E: EthSpec> TryFrom<JsonExecutionRequests> for ExecutionRequestsIzar<E> {
    type Error = RequestsError;

    fn try_from(value: JsonExecutionRequests) -> Result<Self, Self::Error> {
        match parse_execution_requests::<E>(value, ForkName::Izar)? {
            ExecutionRequests::Izar(requests) => Ok(requests),
            ExecutionRequests::Electra(_)
            | ExecutionRequests::Gloas(_)
            | ExecutionRequests::Heze(_) => Err(RequestsError::VariantMismatch),
        }
    }
}

#[superstruct(
    variants(Bellatrix, Capella, Deneb, Electra, Fulu, Gloas, Heze, Izar),
    variant_attributes(
        derive(Debug, PartialEq, Serialize, Deserialize),
        serde(bound = "E: EthSpec", rename_all = "camelCase")
    ),
    cast_error(ty = "Error", expr = "Error::IncorrectStateVariant"),
    partial_getter_error(ty = "Error", expr = "Error::IncorrectStateVariant")
)]
#[derive(Debug, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub struct JsonGetPayloadResponse<E: EthSpec> {
    #[superstruct(
        only(Bellatrix),
        partial_getter(rename = "execution_payload_bellatrix")
    )]
    pub execution_payload: JsonExecutionPayloadBellatrix<E>,
    #[superstruct(only(Capella), partial_getter(rename = "execution_payload_capella"))]
    pub execution_payload: JsonExecutionPayloadCapella<E>,
    #[superstruct(only(Deneb), partial_getter(rename = "execution_payload_deneb"))]
    pub execution_payload: JsonExecutionPayloadDeneb<E>,
    #[superstruct(only(Electra), partial_getter(rename = "execution_payload_electra"))]
    pub execution_payload: JsonExecutionPayloadElectra<E>,
    #[superstruct(only(Fulu), partial_getter(rename = "execution_payload_fulu"))]
    pub execution_payload: JsonExecutionPayloadFulu<E>,
    #[superstruct(only(Gloas), partial_getter(rename = "execution_payload_gloas"))]
    pub execution_payload: JsonExecutionPayloadGloas<E>,
    #[superstruct(only(Heze), partial_getter(rename = "execution_payload_heze"))]
    pub execution_payload: JsonExecutionPayloadHeze<E>,
    #[superstruct(only(Izar), partial_getter(rename = "execution_payload_izar"))]
    pub execution_payload: JsonExecutionPayloadIzar<E>,
    #[serde(with = "serde_utils::u256_hex_be")]
    pub block_value: Uint256,
    #[superstruct(only(Deneb, Electra, Fulu, Gloas, Heze, Izar))]
    pub blobs_bundle: JsonBlobsBundleV1<E>,
    #[superstruct(only(Deneb, Electra, Fulu, Gloas, Heze, Izar))]
    pub should_override_builder: bool,
    #[superstruct(only(Electra, Fulu, Gloas, Heze, Izar))]
    pub execution_requests: JsonExecutionRequests,
}

impl<E: EthSpec> TryFrom<JsonGetPayloadResponse<E>> for GetPayloadResponse<E> {
    type Error = String;
    fn try_from(json_get_payload_response: JsonGetPayloadResponse<E>) -> Result<Self, Self::Error> {
        match json_get_payload_response {
            JsonGetPayloadResponse::Bellatrix(response) => {
                Ok(GetPayloadResponse::Bellatrix(GetPayloadResponseBellatrix {
                    execution_payload: response.execution_payload.into(),
                    block_value: response.block_value,
                }))
            }
            JsonGetPayloadResponse::Capella(response) => {
                Ok(GetPayloadResponse::Capella(GetPayloadResponseCapella {
                    execution_payload: response.execution_payload.try_into().map_err(|e| {
                        format!("Failed to convert json to execution payload: {:?}", e)
                    })?,
                    block_value: response.block_value,
                }))
            }
            JsonGetPayloadResponse::Deneb(response) => {
                Ok(GetPayloadResponse::Deneb(GetPayloadResponseDeneb {
                    execution_payload: response.execution_payload.try_into().map_err(|e| {
                        format!("Failed to convert json to execution payload: {:?}", e)
                    })?,
                    block_value: response.block_value,
                    blobs_bundle: response.blobs_bundle.into(),
                    should_override_builder: response.should_override_builder,
                }))
            }
            JsonGetPayloadResponse::Electra(response) => {
                Ok(GetPayloadResponse::Electra(GetPayloadResponseElectra {
                    execution_payload: response.execution_payload.try_into().map_err(|e| {
                        format!("Failed to convert json to execution payload: {:?}", e)
                    })?,
                    block_value: response.block_value,
                    blobs_bundle: response.blobs_bundle.into(),
                    should_override_builder: response.should_override_builder,
                    requests: response.execution_requests.try_into().map_err(|e| {
                        format!("Failed to convert json to execution requests: {:?}", e)
                    })?,
                }))
            }
            JsonGetPayloadResponse::Fulu(response) => {
                Ok(GetPayloadResponse::Fulu(GetPayloadResponseFulu {
                    execution_payload: response.execution_payload.try_into().map_err(|e| {
                        format!("Failed to convert json to execution payload: {:?}", e)
                    })?,
                    block_value: response.block_value,
                    blobs_bundle: response.blobs_bundle.into(),
                    should_override_builder: response.should_override_builder,
                    requests: response.execution_requests.try_into().map_err(|e| {
                        format!("Failed to convert json to execution requests: {:?}", e)
                    })?,
                }))
            }
            JsonGetPayloadResponse::Gloas(response) => {
                response.into_get_payload_response(ForkName::Gloas)
            }
            JsonGetPayloadResponse::Heze(response) => {
                Ok(GetPayloadResponse::Heze(GetPayloadResponseHeze {
                    execution_payload: response.execution_payload.try_into().map_err(|e| {
                        format!("Failed to convert json to execution payload: {:?}", e)
                    })?,
                    block_value: response.block_value,
                    blobs_bundle: response.blobs_bundle.into(),
                    should_override_builder: response.should_override_builder,
                    requests: parse_execution_requests(response.execution_requests, ForkName::Heze)
                        .map_err(|e| {
                            format!("Failed to convert json to execution requests: {:?}", e)
                        })?,
                }))
            }
            JsonGetPayloadResponse::Izar(response) => {
                Ok(GetPayloadResponse::Izar(GetPayloadResponseIzar {
                    execution_payload: response.execution_payload.try_into().map_err(|e| {
                        format!("Failed to convert json to execution payload: {:?}", e)
                    })?,
                    block_value: response.block_value,
                    blobs_bundle: response.blobs_bundle.into(),
                    should_override_builder: response.should_override_builder,
                    requests: parse_execution_requests(response.execution_requests, ForkName::Izar)
                        .map_err(|e| {
                            format!("Failed to convert json to execution requests: {:?}", e)
                        })?,
                }))
            }
        }
    }
}

impl<E: EthSpec> JsonGetPayloadResponseGloas<E> {
    /// Convert the response, parsing the execution requests with the request types of
    /// `fork_name`.
    pub fn into_get_payload_response(
        self,
        fork_name: ForkName,
    ) -> Result<GetPayloadResponse<E>, String> {
        Ok(GetPayloadResponse::Gloas(GetPayloadResponseGloas {
            execution_payload: self
                .execution_payload
                .try_into()
                .map_err(|e| format!("Failed to convert json to execution payload: {:?}", e))?,
            block_value: self.block_value,
            blobs_bundle: self.blobs_bundle.into(),
            should_override_builder: self.should_override_builder,
            requests: parse_execution_requests(self.execution_requests, fork_name)
                .map_err(|e| format!("Failed to convert json to execution requests: {:?}", e))?,
        }))
    }
}

#[derive(Debug, PartialEq, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct JsonWithdrawal {
    #[serde(with = "serde_utils::u64_hex_be")]
    pub index: u64,
    #[serde(with = "serde_utils::u64_hex_be")]
    pub validator_index: u64,
    #[serde(with = "serde_utils::address_hex")]
    pub address: Address,
    #[serde(with = "serde_utils::u64_hex_be")]
    pub amount: u64,
}

impl From<Withdrawal> for JsonWithdrawal {
    fn from(withdrawal: Withdrawal) -> Self {
        Self {
            index: withdrawal.index,
            validator_index: withdrawal.validator_index,
            address: withdrawal.address,
            amount: withdrawal.amount,
        }
    }
}

impl From<JsonWithdrawal> for Withdrawal {
    fn from(jw: JsonWithdrawal) -> Self {
        Self {
            index: jw.index,
            validator_index: jw.validator_index,
            address: jw.address,
            amount: jw.amount,
        }
    }
}

// Helper functions to convert between `VariableList<Withdrawal>` and `VariableList<JsonWithdrawal>`.
fn withdrawals_to_json<N>(
    list: VariableList<Withdrawal, N>,
) -> Result<VariableList<JsonWithdrawal, N>, ssz_types::Error>
where
    N: Unsigned,
{
    VariableList::try_from_iter(list.into_iter().map(Into::into))
}

fn withdrawals_from_json<N>(
    list: VariableList<JsonWithdrawal, N>,
) -> Result<VariableList<Withdrawal, N>, ssz_types::Error>
where
    N: Unsigned,
{
    VariableList::try_from_iter(list.into_iter().map(Into::into))
}

#[derive(Debug, PartialEq, Clone, RlpEncodable)]
pub struct EncodableJsonWithdrawal<'a> {
    pub index: u64,
    pub validator_index: u64,
    pub address: &'a [u8],
    pub amount: u64,
}

impl<'a> From<&'a JsonWithdrawal> for EncodableJsonWithdrawal<'a> {
    fn from(json_withdrawal: &'a JsonWithdrawal) -> Self {
        Self {
            index: json_withdrawal.index,
            validator_index: json_withdrawal.validator_index,
            address: json_withdrawal.address.as_slice(),
            amount: json_withdrawal.amount,
        }
    }
}

#[superstruct(
    variants(V1, V2, V3, V4),
    variant_attributes(
        derive(Debug, Clone, PartialEq, Serialize, Deserialize),
        serde(rename_all = "camelCase")
    ),
    cast_error(ty = "Error", expr = "Error::IncorrectStateVariant"),
    partial_getter_error(ty = "Error", expr = "Error::IncorrectStateVariant")
)]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub struct JsonPayloadAttributes {
    #[serde(with = "serde_utils::u64_hex_be")]
    pub timestamp: u64,
    pub prev_randao: Hash256,
    #[serde(with = "serde_utils::address_hex")]
    pub suggested_fee_recipient: Address,
    #[superstruct(only(V2, V3, V4))]
    pub withdrawals: Vec<JsonWithdrawal>,
    #[superstruct(only(V3, V4))]
    pub parent_beacon_block_root: Hash256,
    #[superstruct(only(V4))]
    #[serde(with = "serde_utils::u64_hex_be")]
    pub slot_number: u64,
    #[superstruct(only(V4))]
    #[serde(with = "serde_utils::u64_hex_be")]
    pub target_gas_limit: u64,
}

impl From<PayloadAttributes> for JsonPayloadAttributes {
    fn from(payload_attributes: PayloadAttributes) -> Self {
        match payload_attributes {
            PayloadAttributes::V1(pa) => Self::V1(JsonPayloadAttributesV1 {
                timestamp: pa.timestamp,
                prev_randao: pa.prev_randao,
                suggested_fee_recipient: pa.suggested_fee_recipient,
            }),
            PayloadAttributes::V2(pa) => Self::V2(JsonPayloadAttributesV2 {
                timestamp: pa.timestamp,
                prev_randao: pa.prev_randao,
                suggested_fee_recipient: pa.suggested_fee_recipient,
                withdrawals: pa.withdrawals.into_iter().map(Into::into).collect(),
            }),
            PayloadAttributes::V3(pa) => Self::V3(JsonPayloadAttributesV3 {
                timestamp: pa.timestamp,
                prev_randao: pa.prev_randao,
                suggested_fee_recipient: pa.suggested_fee_recipient,
                withdrawals: pa.withdrawals.into_iter().map(Into::into).collect(),
                parent_beacon_block_root: pa.parent_beacon_block_root,
            }),
            PayloadAttributes::V4(pa) => Self::V4(JsonPayloadAttributesV4 {
                timestamp: pa.timestamp,
                prev_randao: pa.prev_randao,
                suggested_fee_recipient: pa.suggested_fee_recipient,
                withdrawals: pa.withdrawals.into_iter().map(Into::into).collect(),
                parent_beacon_block_root: pa.parent_beacon_block_root,
                slot_number: pa.slot_number,
                target_gas_limit: pa.target_gas_limit,
            }),
        }
    }
}

impl From<JsonPayloadAttributes> for PayloadAttributes {
    fn from(json_payload_attributes: JsonPayloadAttributes) -> Self {
        match json_payload_attributes {
            JsonPayloadAttributes::V1(jpa) => Self::V1(PayloadAttributesV1 {
                timestamp: jpa.timestamp,
                prev_randao: jpa.prev_randao,
                suggested_fee_recipient: jpa.suggested_fee_recipient,
            }),
            JsonPayloadAttributes::V2(jpa) => Self::V2(PayloadAttributesV2 {
                timestamp: jpa.timestamp,
                prev_randao: jpa.prev_randao,
                suggested_fee_recipient: jpa.suggested_fee_recipient,
                withdrawals: jpa.withdrawals.into_iter().map(Into::into).collect(),
            }),
            JsonPayloadAttributes::V3(jpa) => Self::V3(PayloadAttributesV3 {
                timestamp: jpa.timestamp,
                prev_randao: jpa.prev_randao,
                suggested_fee_recipient: jpa.suggested_fee_recipient,
                withdrawals: jpa.withdrawals.into_iter().map(Into::into).collect(),
                parent_beacon_block_root: jpa.parent_beacon_block_root,
            }),
            JsonPayloadAttributes::V4(jpa) => Self::V4(PayloadAttributesV4 {
                timestamp: jpa.timestamp,
                prev_randao: jpa.prev_randao,
                suggested_fee_recipient: jpa.suggested_fee_recipient,
                withdrawals: jpa.withdrawals.into_iter().map(Into::into).collect(),
                parent_beacon_block_root: jpa.parent_beacon_block_root,
                slot_number: jpa.slot_number,
                target_gas_limit: jpa.target_gas_limit,
            }),
        }
    }
}

#[derive(Debug, PartialEq, Serialize, Deserialize)]
#[serde(bound = "E: EthSpec", rename_all = "camelCase")]
pub struct JsonBlobsBundleV1<E: EthSpec> {
    pub commitments: KzgCommitments<E>,
    pub proofs: KzgProofs<E>,
    #[serde(with = "ssz_types::serde_utils::list_of_hex_fixed_vec")]
    pub blobs: BlobsList<E>,
}

impl<E: EthSpec> From<BlobsBundle<E>> for JsonBlobsBundleV1<E> {
    fn from(blobs_bundle: BlobsBundle<E>) -> Self {
        Self {
            commitments: blobs_bundle.commitments,
            proofs: blobs_bundle.proofs,
            blobs: blobs_bundle.blobs,
        }
    }
}
impl<E: EthSpec> From<JsonBlobsBundleV1<E>> for BlobsBundle<E> {
    fn from(json_blobs_bundle: JsonBlobsBundleV1<E>) -> Self {
        Self {
            commitments: json_blobs_bundle.commitments,
            proofs: json_blobs_bundle.proofs,
            blobs: json_blobs_bundle.blobs,
        }
    }
}

#[superstruct(
    variants(V1, V2),
    variant_attributes(
        derive(Debug, Clone, PartialEq, Serialize, Deserialize),
        serde(bound = "E: EthSpec", rename_all = "camelCase")
    )
)]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BlobAndProof<E: EthSpec> {
    #[serde(with = "ssz_types::serde_utils::hex_fixed_vec")]
    pub blob: Blob<E>,
    /// KZG proof for the blob (Deneb)
    #[superstruct(only(V1))]
    pub proof: KzgProof,
    /// KZG cell proofs for the extended blob (PeerDAS)
    #[superstruct(only(V2))]
    pub proofs: KzgProofs<E>,
}

/// A BlobAndProofV3 is just a BlobAndProofV2 that may also be `null` if unknown by the EL.
pub type BlobAndProofV3<E> = Option<BlobAndProofV2<E>>;

/// CELLS_PER_EXT_BLOB per EIP-7594; the `custodyColumns` and `indices_bitarray`
/// EIP-8070 parameters are 128-bit bitarrays (=16 bytes).
pub const CUSTODY_COLUMNS_BITARRAY_BYTES: usize = 16;

/// EIP-8070 - bitarray of length `CELLS_PER_EXT_BLOB` (=128). Bit `i` of
/// byte `i / 8` (LSB-first within each byte) indicates column `i`. Used as
/// the `indices_bitarray` parameter of `engine_getBlobsV4` and the
/// `custodyColumns` parameter of `engine_forkchoiceUpdatedV4` and later.
///  The TryFrom impl safeguards against invalid input.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct CustodyColumnsBitArray(
    #[serde(with = "serde_utils::fixed_bytes_hex::bytes_16_hex")]
    [u8; CUSTODY_COLUMNS_BITARRAY_BYTES],
);

impl CustodyColumnsBitArray {
    pub fn iter_set_bits(&self) -> impl Iterator<Item = ColumnIndex> + '_ {
        (0..CUSTODY_COLUMNS_BITARRAY_BYTES * 8).filter_map(move |i| {
            let byte = self.0[i / 8];
            ((byte >> (i % 8)) & 1 == 1).then_some(i as ColumnIndex)
        })
    }
}

#[derive(Debug, Clone, Copy)]
pub struct ColumnIndexTooHighError(pub ColumnIndex);

impl TryFrom<&[ColumnIndex]> for CustodyColumnsBitArray {
    type Error = ColumnIndexTooHighError;

    fn try_from(indices: &[ColumnIndex]) -> Result<Self, ColumnIndexTooHighError> {
        let mut buf = [0u8; CUSTODY_COLUMNS_BITARRAY_BYTES];
        for i in indices {
            let byte_idx = *i as usize / 8;
            let bit_idx = i % 8;
            if byte_idx < CUSTODY_COLUMNS_BITARRAY_BYTES {
                buf[byte_idx] |= 1u8 << bit_idx;
            } else {
                return Err(ColumnIndexTooHighError(*i));
            }
        }
        Ok(Self(buf))
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(bound = "E: EthSpec", transparent)]
pub struct JsonCell<E: EthSpec>(
    #[serde(with = "ssz_types::serde_utils::hex_fixed_vec")] pub Cell<E>,
);

/// `blob_cells` is the partial column matrix slice for one blob, indexed
/// positionally over the bits set in the request's `indices_bitarray`
/// (lowest set bit first). An entry is `null` when the EL doesn't have
/// that cell. `proofs[i]` is the KZG cell proof for `blob_cells[i]` and
/// is only meaningful when the matching cell is `Some`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(bound = "E: EthSpec")]
pub struct BlobCellsAndProofsV1<E: EthSpec> {
    pub blob_cells: Vec<Option<JsonCell<E>>>,
    pub proofs: Vec<Option<KzgProof>>,
}

pub type GetBlobsV4List<E> = Vec<Option<BlobCellsAndProofsV1<E>>>;

#[derive(Debug, PartialEq, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct JsonForkchoiceStateV1 {
    pub head_block_hash: ExecutionBlockHash,

    pub safe_block_hash: ExecutionBlockHash,

    pub finalized_block_hash: ExecutionBlockHash,
}

impl From<ForkchoiceState> for JsonForkchoiceStateV1 {
    fn from(f: ForkchoiceState) -> Self {
        // Use this verbose deconstruction pattern to ensure no field is left unused.
        let ForkchoiceState {
            head_block_hash,
            safe_block_hash,
            finalized_block_hash,
        } = f;

        Self {
            head_block_hash,
            safe_block_hash,
            finalized_block_hash,
        }
    }
}

impl From<JsonForkchoiceStateV1> for ForkchoiceState {
    fn from(j: JsonForkchoiceStateV1) -> Self {
        // Use this verbose deconstruction pattern to ensure no field is left unused.
        let JsonForkchoiceStateV1 {
            head_block_hash,
            safe_block_hash,
            finalized_block_hash,
        } = j;

        Self {
            head_block_hash,
            safe_block_hash,
            finalized_block_hash,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize, EnumString)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
#[strum(serialize_all = "SCREAMING_SNAKE_CASE")]
pub enum JsonPayloadStatusV1Status {
    Valid,
    Invalid,
    Syncing,
    Accepted,
    InvalidBlockHash,
}

#[derive(Debug, PartialEq, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct JsonPayloadStatusV1 {
    pub status: JsonPayloadStatusV1Status,
    pub latest_valid_hash: Option<ExecutionBlockHash>,
    pub validation_error: Option<String>,
}

impl From<PayloadStatusV1Status> for JsonPayloadStatusV1Status {
    fn from(e: PayloadStatusV1Status) -> Self {
        match e {
            PayloadStatusV1Status::Valid => JsonPayloadStatusV1Status::Valid,
            PayloadStatusV1Status::Invalid => JsonPayloadStatusV1Status::Invalid,
            PayloadStatusV1Status::Syncing => JsonPayloadStatusV1Status::Syncing,
            PayloadStatusV1Status::Accepted => JsonPayloadStatusV1Status::Accepted,
            PayloadStatusV1Status::InvalidBlockHash => JsonPayloadStatusV1Status::InvalidBlockHash,
        }
    }
}
impl From<JsonPayloadStatusV1Status> for PayloadStatusV1Status {
    fn from(j: JsonPayloadStatusV1Status) -> Self {
        match j {
            JsonPayloadStatusV1Status::Valid => PayloadStatusV1Status::Valid,
            JsonPayloadStatusV1Status::Invalid => PayloadStatusV1Status::Invalid,
            JsonPayloadStatusV1Status::Syncing => PayloadStatusV1Status::Syncing,
            JsonPayloadStatusV1Status::Accepted => PayloadStatusV1Status::Accepted,
            JsonPayloadStatusV1Status::InvalidBlockHash => PayloadStatusV1Status::InvalidBlockHash,
        }
    }
}

impl From<PayloadStatusV1> for JsonPayloadStatusV1 {
    fn from(p: PayloadStatusV1) -> Self {
        // Use this verbose deconstruction pattern to ensure no field is left unused.
        let PayloadStatusV1 {
            status,
            latest_valid_hash,
            validation_error,
        } = p;

        Self {
            status: status.into(),
            latest_valid_hash,
            validation_error,
        }
    }
}

impl From<JsonPayloadStatusV1> for PayloadStatusV1 {
    fn from(j: JsonPayloadStatusV1) -> Self {
        // Use this verbose deconstruction pattern to ensure no field is left unused.
        let JsonPayloadStatusV1 {
            status,
            latest_valid_hash,
            validation_error,
        } = j;

        Self {
            status: status.into(),
            latest_valid_hash,
            validation_error,
        }
    }
}

#[derive(Debug, PartialEq, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct JsonForkchoiceUpdatedV1Response {
    pub payload_status: JsonPayloadStatusV1,
    pub payload_id: Option<TransparentJsonPayloadId>,
}

impl From<JsonForkchoiceUpdatedV1Response> for ForkchoiceUpdatedResponse {
    fn from(j: JsonForkchoiceUpdatedV1Response) -> Self {
        // Use this verbose deconstruction pattern to ensure no field is left unused.
        let JsonForkchoiceUpdatedV1Response {
            payload_status: status,
            payload_id,
        } = j;

        Self {
            payload_status: status.into(),
            payload_id: payload_id.map(Into::into),
        }
    }
}

impl From<ForkchoiceUpdatedResponse> for JsonForkchoiceUpdatedV1Response {
    fn from(f: ForkchoiceUpdatedResponse) -> Self {
        // Use this verbose deconstruction pattern to ensure no field is left unused.
        let ForkchoiceUpdatedResponse {
            payload_status: status,
            payload_id,
        } = f;

        Self {
            payload_status: status.into(),
            payload_id: payload_id.map(Into::into),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(transparent)]
pub struct JsonBlockAccessList(
    #[serde(with = "ssz_types::serde_utils::hex_prog_var_list")] pub BlockAccessList,
);

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(bound = "E: EthSpec")]
pub struct JsonExecutionPayloadBodyV1<E: EthSpec> {
    #[serde(with = "ssz_types::serde_utils::list_of_hex_var_list")]
    pub transactions: Transactions<E>,
    pub withdrawals: Option<VariableList<JsonWithdrawal, E::MaxWithdrawalsPerPayload>>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(bound = "E: EthSpec", rename_all = "camelCase")]
pub struct JsonExecutionPayloadBodyV2<E: EthSpec> {
    #[serde(with = "ssz_types::serde_utils::prog_list_of_hex_prog_var_list")]
    pub transactions: ProgressiveTransactions<E>,
    pub withdrawals: Option<ProgressiveVariableList<JsonWithdrawal, E::MaxWithdrawalsPerPayload>>,
    #[serde(default)]
    pub block_access_list: Option<JsonBlockAccessList>,
}

impl<E: EthSpec> TryFrom<JsonExecutionPayloadBodyV2<E>> for ExecutionPayloadBodyV2<E> {
    type Error = ssz_types::Error;

    fn try_from(value: JsonExecutionPayloadBodyV2<E>) -> Result<Self, Self::Error> {
        Ok(Self {
            transactions: value.transactions,
            withdrawals: value
                .withdrawals
                .map(|withdrawals| {
                    ProgressiveVariableList::try_from_iter(withdrawals.into_iter().map(Into::into))
                })
                .transpose()?,
            block_access_list: value.block_access_list.map(|list| list.0),
        })
    }
}

impl<E: EthSpec> TryFrom<ExecutionPayloadBodyV2<E>> for JsonExecutionPayloadBodyV2<E> {
    type Error = ssz_types::Error;

    fn try_from(value: ExecutionPayloadBodyV2<E>) -> Result<Self, Self::Error> {
        Ok(Self {
            transactions: value.transactions,
            withdrawals: value
                .withdrawals
                .map(|withdrawals| {
                    ProgressiveVariableList::try_from_iter(withdrawals.into_iter().map(Into::into))
                })
                .transpose()?,
            block_access_list: value.block_access_list.map(JsonBlockAccessList),
        })
    }
}

impl<E: EthSpec> TryFrom<JsonExecutionPayloadBodyV1<E>> for ExecutionPayloadBodyV1<E> {
    type Error = ssz_types::Error;

    fn try_from(value: JsonExecutionPayloadBodyV1<E>) -> Result<Self, Self::Error> {
        Ok(Self {
            transactions: value.transactions,
            withdrawals: value.withdrawals.map(withdrawals_from_json).transpose()?,
        })
    }
}

impl<E: EthSpec> TryFrom<ExecutionPayloadBodyV1<E>> for JsonExecutionPayloadBodyV1<E> {
    type Error = ssz_types::Error;

    fn try_from(value: ExecutionPayloadBodyV1<E>) -> Result<Self, Self::Error> {
        Ok(Self {
            transactions: value.transactions,
            withdrawals: value.withdrawals.map(withdrawals_to_json).transpose()?,
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TransitionConfigurationV1 {
    #[serde(with = "serde_utils::u256_hex_be")]
    pub terminal_total_difficulty: Uint256,

    pub terminal_block_hash: ExecutionBlockHash,
    #[serde(with = "serde_utils::u64_hex_be")]
    pub terminal_block_number: u64,
}

/// Serializes the `logs_bloom` field of an `ExecutionPayload`.
pub mod serde_logs_bloom {
    use super::*;
    use serde::{Deserializer, Serializer};
    use serde_utils::hex::PrefixedHexVisitor;

    pub fn serialize<S, U>(bytes: &FixedVector<u8, U>, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
        U: Unsigned,
    {
        let mut hex_string: String = "0x".to_string();
        hex_string.push_str(&hex::encode(&bytes[..]));

        serializer.serialize_str(&hex_string)
    }

    pub fn deserialize<'de, D, U>(deserializer: D) -> Result<FixedVector<u8, U>, D::Error>
    where
        D: Deserializer<'de>,
        U: Unsigned,
    {
        let vec = deserializer.deserialize_string(PrefixedHexVisitor)?;

        FixedVector::new(vec)
            .map_err(|e| serde::de::Error::custom(format!("invalid logs bloom: {:?}", e)))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct JsonClientVersionV1 {
    pub code: String,
    // This `default` is required until Geth v1.13.x is no longer supported on mainnet.
    // See: https://github.com/ethereum/go-ethereum/pull/29351
    #[serde(default)]
    pub name: String,
    pub version: String,
    pub commit: String,
}

impl From<ClientVersionV1> for JsonClientVersionV1 {
    fn from(client_version: ClientVersionV1) -> Self {
        Self {
            code: client_version.code.to_string(),
            name: client_version.name,
            version: client_version.version,
            commit: client_version.commit.to_string(),
        }
    }
}

impl TryFrom<JsonClientVersionV1> for ClientVersionV1 {
    type Error = String;

    fn try_from(json: JsonClientVersionV1) -> Result<Self, Self::Error> {
        Ok(Self {
            code: json.code.try_into()?,
            name: json.name,
            version: json.version,
            commit: json.commit.try_into()?,
        })
    }
}

#[cfg(test)]
mod tests {
    use bls::{PublicKeyBytes, SignatureBytes};
    use ssz::Encode;
    use types::{
        BuilderDepositRequest, BuilderExitRequest, BuilderPqRegistrationRequest, Bytes40, Bytes80,
        ConsolidationRequest, DepositRequest, RequestType, Spec, ValidatorPqRegistrationRequest,
        WithdrawalRequest,
    };

    use super::*;

    fn create_request_string<T: Encode>(prefix: u8, request_bytes: &T) -> String {
        format!(
            "0x{:02x}{}",
            prefix,
            hex::encode(request_bytes.as_ssz_bytes())
        )
    }

    fn singleton_list<T: Clone, N: Unsigned>(x: &T) -> VariableList<T, N> {
        VariableList::try_from(vec![x.clone()]).unwrap()
    }

    fn singleton_progressive_list<T: Clone, N: Unsigned>(x: &T) -> ProgressiveVariableList<T, N> {
        ProgressiveVariableList::new(vec![x.clone()]).unwrap()
    }

    #[test]
    fn deposit_request_limits_by_fork() {
        let deposit = DepositRequest {
            pubkey: PublicKeyBytes::empty(),
            withdrawal_credentials: Hash256::ZERO,
            amount: 32,
            signature: SignatureBytes::empty(),
            index: 0,
        };
        let max = Spec::max_deposit_requests_per_payload();
        for count in [max, max + 1] {
            let deposits = vec![deposit.clone(); count];
            let json = JsonExecutionRequests(vec![create_request_string(
                RequestType::Deposit.to_u8(),
                &deposits,
            )]);

            let electra = ExecutionRequestsElectra::<Spec>::try_from(json.clone());
            if count == max {
                assert_eq!(electra.unwrap().deposits.to_vec(), deposits);
            } else {
                assert!(matches!(electra, Err(RequestsError::DecodeError(_))));
            }
            let gloas = ExecutionRequestsGloas::<Spec>::try_from(json.clone()).unwrap();
            assert_eq!(gloas.deposits.to_vec(), deposits);

            for fork in [ForkName::Fulu, ForkName::Heze, ForkName::Izar] {
                let parsed = parse_execution_requests::<Spec>(json.clone(), fork);
                match fork {
                    ForkName::Fulu if count > max => {
                        assert!(matches!(parsed, Err(RequestsError::DecodeError(_))));
                    }
                    ForkName::Fulu => assert!(matches!(
                        parsed.unwrap(),
                        ExecutionRequests::Electra(requests) if requests.deposits.to_vec() == deposits
                    )),
                    ForkName::Izar => assert!(matches!(
                        parsed.unwrap(),
                        ExecutionRequests::Izar(requests) if requests.deposits.to_vec() == deposits
                    )),
                    _ => assert!(matches!(
                        parsed.unwrap(),
                        ExecutionRequests::Heze(requests) if requests.deposits.to_vec() == deposits
                    )),
                }
            }
        }
    }

    /// Tests all error conditions except ssz decoding errors
    ///
    /// ***
    /// Elements of the list MUST be ordered by request_type in ascending order.
    /// Elements with empty request_data MUST be excluded from the list.
    /// If any element is out of order, has a length of 1-byte or shorter,
    /// or more than one element has the same type byte, client software MUST return -32602: Invalid params error.
    /// ***
    #[test]
    fn test_invalid_execution_requests() {
        let deposit_request = DepositRequest {
            pubkey: PublicKeyBytes::empty(),
            withdrawal_credentials: Hash256::random(),
            amount: 32,
            signature: SignatureBytes::empty(),
            index: 0,
        };

        let consolidation_request = ConsolidationRequest {
            source_address: Address::random(),
            source_pubkey: PublicKeyBytes::empty(),
            target_pubkey: PublicKeyBytes::empty(),
        };

        let withdrawal_request = WithdrawalRequest {
            amount: 32,
            source_address: Address::random(),
            validator_pubkey: PublicKeyBytes::empty(),
        };

        // First check a valid request with all requests
        assert_eq!(
            ExecutionRequestsElectra::<Spec>::try_from(JsonExecutionRequests(vec![
                create_request_string(RequestType::Deposit.to_u8(), &deposit_request),
                create_request_string(RequestType::Withdrawal.to_u8(), &withdrawal_request),
                create_request_string(RequestType::Consolidation.to_u8(), &consolidation_request),
            ]))
            .unwrap(),
            ExecutionRequestsElectra {
                deposits: singleton_list(&deposit_request),
                withdrawals: singleton_list(&withdrawal_request),
                consolidations: singleton_list(&consolidation_request),
            }
        );

        // Single requests
        assert_eq!(
            ExecutionRequestsElectra::<Spec>::try_from(JsonExecutionRequests(vec![
                create_request_string(RequestType::Deposit.to_u8(), &deposit_request),
            ]))
            .unwrap(),
            ExecutionRequestsElectra {
                deposits: singleton_list(&deposit_request),
                withdrawals: Default::default(),
                consolidations: Default::default(),
            }
        );

        assert_eq!(
            ExecutionRequestsElectra::<Spec>::try_from(JsonExecutionRequests(vec![
                create_request_string(RequestType::Withdrawal.to_u8(), &withdrawal_request),
            ]))
            .unwrap(),
            ExecutionRequestsElectra {
                deposits: Default::default(),
                withdrawals: singleton_list(&withdrawal_request),
                consolidations: Default::default(),
            }
        );

        assert_eq!(
            ExecutionRequestsElectra::<Spec>::try_from(JsonExecutionRequests(vec![
                create_request_string(RequestType::Consolidation.to_u8(), &consolidation_request),
            ]))
            .unwrap(),
            ExecutionRequestsElectra {
                deposits: Default::default(),
                withdrawals: Default::default(),
                consolidations: singleton_list(&consolidation_request),
            }
        );

        // Out of order
        assert!(matches!(
            ExecutionRequestsElectra::<Spec>::try_from(JsonExecutionRequests(vec![
                create_request_string(RequestType::Withdrawal.to_u8(), &withdrawal_request),
                create_request_string(RequestType::Deposit.to_u8(), &deposit_request),
            ]))
            .unwrap_err(),
            RequestsError::InvalidOrdering
        ));

        assert!(matches!(
            ExecutionRequestsElectra::<Spec>::try_from(JsonExecutionRequests(vec![
                create_request_string(RequestType::Consolidation.to_u8(), &consolidation_request),
                create_request_string(RequestType::Withdrawal.to_u8(), &withdrawal_request),
            ]))
            .unwrap_err(),
            RequestsError::InvalidOrdering
        ));

        assert!(matches!(
            ExecutionRequestsElectra::<Spec>::try_from(JsonExecutionRequests(vec![
                create_request_string(RequestType::Consolidation.to_u8(), &consolidation_request),
                create_request_string(RequestType::Deposit.to_u8(), &deposit_request),
            ]))
            .unwrap_err(),
            RequestsError::InvalidOrdering
        ));

        // Multiple requests of same type
        assert!(matches!(
            ExecutionRequestsElectra::<Spec>::try_from(JsonExecutionRequests(vec![
                create_request_string(RequestType::Deposit.to_u8(), &deposit_request),
                create_request_string(RequestType::Deposit.to_u8(), &deposit_request),
            ]))
            .unwrap_err(),
            RequestsError::InvalidOrdering
        ));

        // Invalid prefix
        assert!(matches!(
            ExecutionRequestsElectra::<Spec>::try_from(JsonExecutionRequests(vec![
                create_request_string(42, &deposit_request),
            ]))
            .unwrap_err(),
            RequestsError::InvalidPrefix(42)
        ));

        // Prefix followed by no data
        assert!(matches!(
            ExecutionRequestsElectra::<Spec>::try_from(JsonExecutionRequests(vec![
                create_request_string(RequestType::Deposit.to_u8(), &deposit_request),
                create_request_string(
                    RequestType::Consolidation.to_u8(),
                    &Vec::<ConsolidationRequest>::new()
                ),
            ]))
            .unwrap_err(),
            RequestsError::EmptyRequest(1)
        ));
        // Empty request
        assert!(matches!(
            ExecutionRequestsElectra::<Spec>::try_from(JsonExecutionRequests(vec![
                create_request_string(RequestType::Deposit.to_u8(), &deposit_request),
                "0x".to_string()
            ]))
            .unwrap_err(),
            RequestsError::EmptyRequest(1)
        ));

        // Builder requests are not valid  pre-gloas.
        let builder_deposit_request = BuilderDepositRequest {
            pubkey: PublicKeyBytes::empty(),
            withdrawal_credentials: Hash256::random(),
            amount: 32,
            signature: SignatureBytes::empty(),
        };
        assert!(matches!(
            ExecutionRequestsElectra::<Spec>::try_from(JsonExecutionRequests(vec![
                create_request_string(
                    RequestType::LegacyBuilderDeposit.to_u8(),
                    &builder_deposit_request
                ),
            ]))
            .unwrap_err(),
            RequestsError::VariantMismatch
        ));
    }

    #[test]
    fn test_gloas_execution_requests() {
        let deposit_request = DepositRequest {
            pubkey: PublicKeyBytes::empty(),
            withdrawal_credentials: Hash256::random(),
            amount: 32,
            signature: SignatureBytes::empty(),
            index: 0,
        };

        let withdrawal_request = WithdrawalRequest {
            amount: 32,
            source_address: Address::random(),
            validator_pubkey: PublicKeyBytes::empty(),
        };

        let consolidation_request = ConsolidationRequest {
            source_address: Address::random(),
            source_pubkey: PublicKeyBytes::empty(),
            target_pubkey: PublicKeyBytes::empty(),
        };

        let builder_deposit_request = BuilderDepositRequest {
            pubkey: PublicKeyBytes::empty(),
            withdrawal_credentials: Hash256::random(),
            amount: 32,
            signature: SignatureBytes::empty(),
        };

        let builder_exit_request = BuilderExitRequest {
            source_address: Address::random(),
            pubkey: PublicKeyBytes::empty(),
        };

        // Unlike validator deposits, all other Gloas request lists remain bounded.
        fn check_limit<T: Encode + Clone>(kind: RequestType, request: T, max: usize) {
            for count in [max, max + 1] {
                let json = JsonExecutionRequests(vec![create_request_string(
                    kind.to_u8(),
                    &vec![request.clone(); count],
                )]);
                let result = ExecutionRequestsGloas::<Spec>::try_from(json);
                if count == max {
                    assert!(result.is_ok(), "{kind:?}: {result:?}");
                } else {
                    assert!(matches!(result, Err(RequestsError::DecodeError(_))));
                }
            }
        }
        check_limit(
            RequestType::Withdrawal,
            withdrawal_request.clone(),
            Spec::max_withdrawal_requests_per_payload(),
        );
        check_limit(
            RequestType::Consolidation,
            consolidation_request.clone(),
            Spec::max_consolidation_requests_per_payload(),
        );
        check_limit(
            RequestType::LegacyBuilderDeposit,
            builder_deposit_request.clone(),
            Spec::max_builder_deposit_requests_per_payload(),
        );
        check_limit(
            RequestType::BuilderExit,
            builder_exit_request.clone(),
            Spec::max_builder_exit_requests_per_payload(),
        );

        // Valid request with all five request types, in ascending prefix order.
        assert_eq!(
            ExecutionRequestsGloas::<Spec>::try_from(JsonExecutionRequests(vec![
                create_request_string(RequestType::Deposit.to_u8(), &deposit_request),
                create_request_string(RequestType::Withdrawal.to_u8(), &withdrawal_request),
                create_request_string(RequestType::Consolidation.to_u8(), &consolidation_request),
                create_request_string(
                    RequestType::LegacyBuilderDeposit.to_u8(),
                    &builder_deposit_request
                ),
                create_request_string(RequestType::BuilderExit.to_u8(), &builder_exit_request),
            ]))
            .unwrap(),
            ExecutionRequestsGloas {
                deposits: singleton_progressive_list(&deposit_request),
                withdrawals: singleton_progressive_list(&withdrawal_request),
                consolidations: singleton_progressive_list(&consolidation_request),
                builder_deposits: singleton_progressive_list(&builder_deposit_request),
                builder_exits: singleton_progressive_list(&builder_exit_request),
            }
        );

        // A builder-less list is a valid Gloas value (builder lists are simply empty).
        assert_eq!(
            ExecutionRequestsGloas::<Spec>::try_from(JsonExecutionRequests(vec![
                create_request_string(RequestType::Deposit.to_u8(), &deposit_request),
            ]))
            .unwrap(),
            ExecutionRequestsGloas {
                deposits: singleton_progressive_list(&deposit_request),
                withdrawals: Default::default(),
                consolidations: Default::default(),
                builder_deposits: Default::default(),
                builder_exits: Default::default(),
            }
        );

        // Only builder requests.
        assert_eq!(
            ExecutionRequestsGloas::<Spec>::try_from(JsonExecutionRequests(vec![
                create_request_string(
                    RequestType::LegacyBuilderDeposit.to_u8(),
                    &builder_deposit_request
                ),
                create_request_string(RequestType::BuilderExit.to_u8(), &builder_exit_request),
            ]))
            .unwrap(),
            ExecutionRequestsGloas {
                deposits: Default::default(),
                withdrawals: Default::default(),
                consolidations: Default::default(),
                builder_deposits: singleton_progressive_list(&builder_deposit_request),
                builder_exits: singleton_progressive_list(&builder_exit_request),
            }
        );

        // Out of order: builder exit must come after a builder deposit.
        assert!(matches!(
            ExecutionRequestsGloas::<Spec>::try_from(JsonExecutionRequests(vec![
                create_request_string(RequestType::BuilderExit.to_u8(), &builder_exit_request),
                create_request_string(
                    RequestType::LegacyBuilderDeposit.to_u8(),
                    &builder_deposit_request
                ),
            ]))
            .unwrap_err(),
            RequestsError::InvalidOrdering
        ));

        // Duplicate builder request type.
        assert!(matches!(
            ExecutionRequestsGloas::<Spec>::try_from(JsonExecutionRequests(vec![
                create_request_string(
                    RequestType::LegacyBuilderDeposit.to_u8(),
                    &builder_deposit_request
                ),
                create_request_string(
                    RequestType::LegacyBuilderDeposit.to_u8(),
                    &builder_deposit_request
                ),
            ]))
            .unwrap_err(),
            RequestsError::InvalidOrdering
        ));

        // Empty builder request data.
        assert!(matches!(
            ExecutionRequestsGloas::<Spec>::try_from(JsonExecutionRequests(vec![
                create_request_string(
                    RequestType::LegacyBuilderDeposit.to_u8(),
                    &Vec::<BuilderDepositRequest>::new()
                ),
            ]))
            .unwrap_err(),
            RequestsError::EmptyRequest(0)
        ));
    }

    #[test]
    fn test_heze_execution_requests() {
        let deposit_request = DepositRequest {
            pubkey: PublicKeyBytes::empty(),
            withdrawal_credentials: Hash256::random(),
            amount: 32,
            signature: SignatureBytes::empty(),
            index: 0,
        };
        let builder_exit_request = BuilderExitRequest {
            source_address: Address::random(),
            pubkey: PublicKeyBytes::empty(),
        };
        let validator_pq_registration_request = ValidatorPqRegistrationRequest {
            source_address: Address::random(),
            validator_pubkey: PublicKeyBytes::empty(),
            pq_data: Bytes80::random(),
            sweep_threshold: 0,
        };
        let builder_pq_registration_request = BuilderPqRegistrationRequest {
            source_address: Address::random(),
            builder_pubkey: PublicKeyBytes::empty(),
            pq_data: Bytes40::random(),
        };

        fn check_limit<T: Encode + Clone>(kind: RequestType, request: T, max: usize) {
            for count in [max, max + 1] {
                let json = JsonExecutionRequests(vec![create_request_string(
                    kind.to_u8(),
                    &vec![request.clone(); count],
                )]);
                let result = ExecutionRequestsHeze::<Spec>::try_from(json);
                if count == max {
                    assert!(result.is_ok(), "{kind:?}: {result:?}");
                } else {
                    assert!(matches!(result, Err(RequestsError::DecodeError(_))));
                }
            }
        }

        check_limit(
            RequestType::ValidatorPqRegistration,
            validator_pq_registration_request.clone(),
            Spec::max_validator_pq_registration_requests_per_payload(),
        );
        check_limit(
            RequestType::BuilderPqRegistration,
            builder_pq_registration_request.clone(),
            Spec::max_builder_pq_registration_requests_per_payload(),
        );

        let json = JsonExecutionRequests(vec![
            create_request_string(RequestType::Deposit.to_u8(), &deposit_request),
            create_request_string(RequestType::BuilderExit.to_u8(), &builder_exit_request),
            create_request_string(
                RequestType::ValidatorPqRegistration.to_u8(),
                &validator_pq_registration_request,
            ),
            create_request_string(
                RequestType::BuilderPqRegistration.to_u8(),
                &builder_pq_registration_request,
            ),
        ]);
        let requests = ExecutionRequestsHeze::<Spec>::try_from(json.clone()).unwrap();
        assert_eq!(
            requests,
            ExecutionRequestsHeze {
                deposits: singleton_progressive_list(&deposit_request),
                builder_exits: singleton_progressive_list(&builder_exit_request),
                validator_pq_registrations: singleton_progressive_list(
                    &validator_pq_registration_request
                ),
                builder_pq_registrations: singleton_progressive_list(
                    &builder_pq_registration_request
                ),
                ..Default::default()
            }
        );

        // Round trip through the engine API encoding.
        assert_eq!(
            JsonExecutionRequests::from(ExecutionRequests::Heze(requests)),
            json
        );

        // PQ registration requests are not valid before Heze.
        for request in [
            create_request_string(
                RequestType::ValidatorPqRegistration.to_u8(),
                &validator_pq_registration_request,
            ),
            create_request_string(
                RequestType::BuilderPqRegistration.to_u8(),
                &builder_pq_registration_request,
            ),
        ] {
            assert!(matches!(
                ExecutionRequestsGloas::<Spec>::try_from(JsonExecutionRequests(vec![
                    request.clone()
                ]))
                .unwrap_err(),
                RequestsError::VariantMismatch
            ));
            assert!(matches!(
                ExecutionRequestsElectra::<Spec>::try_from(JsonExecutionRequests(vec![request]))
                    .unwrap_err(),
                RequestsError::VariantMismatch
            ));
        }
    }

    #[test]
    fn test_izar_execution_requests() {
        use tree_hash::TreeHash;
        use types::{ForkVersionDecode, MainnetEthSpec, MinimalEthSpec};

        fn check<E: EthSpec>() {
            let amount = 32_000_000_000_u64.to_le_bytes();
            let maximum = 512_000_000_000_u64.to_le_bytes();
            let mut legacy_record = vec![0_u8; 184];
            legacy_record[80..88].copy_from_slice(&amount);
            let mut validator_record = vec![0x11; 40];
            validator_record.extend([0x22; 40]);
            validator_record.extend([0x33; 20]);
            validator_record.extend(maximum);
            validator_record.extend(amount);
            let mut builder_record = vec![0x11; 40];
            builder_record.extend([0x33; 20]);
            builder_record.extend(amount);

            let mixed = JsonExecutionRequests(vec![
                format!("0x03{}", hex::encode(&legacy_record)),
                format!("0x07{}", hex::encode(validator_record.repeat(2))),
                format!("0x08{}", hex::encode(&builder_record)),
            ]);
            let decoded = ExecutionRequestsIzar::<E>::try_from(mixed.clone()).unwrap();
            assert_eq!(decoded.legacy_builder_deposits.len(), 1);
            assert_eq!(decoded.validator_deposits.len(), 2);
            assert_eq!(decoded.builder_deposits.len(), 1);
            assert_eq!(decoded.validator_deposits[0].pubkey.as_bytes(), &[0x11; 40]);
            assert_eq!(
                decoded.validator_deposits[0].vrf_root,
                Bytes40::repeat_byte(0x22)
            );
            assert_eq!(
                decoded.validator_deposits[0].max_effective_balance,
                u64::from_le_bytes(maximum)
            );
            assert_eq!(
                decoded.builder_deposits[0].execution_address,
                Address::repeat_byte(0x33)
            );
            assert_eq!(
                hex::encode(decoded.tree_hash_root()),
                "51e27d4283a5339c4f86ce71639587515bb43d2e4f142fc618042fdf4366d1eb"
            );
            let decoded = ExecutionRequests::Izar(decoded);
            let expected_ssz = [36_u32, 36, 36, 36, 220, 220, 220, 220, 452]
                .into_iter()
                .flat_map(u32::to_le_bytes)
                .chain(legacy_record)
                .chain(validator_record.repeat(2))
                .chain(builder_record)
                .collect::<Vec<_>>();
            assert_eq!(decoded.as_ssz_bytes(), expected_ssz);
            assert_eq!(
                ExecutionRequests::<E>::from_ssz_bytes_by_fork(&expected_ssz, ForkName::Izar)
                    .unwrap(),
                decoded
            );
            assert_eq!(JsonExecutionRequests::from(decoded), mixed);

            let empty = JsonExecutionRequests::default();
            let empty_izar = ExecutionRequestsIzar::<E>::try_from(empty.clone()).unwrap();
            assert_eq!(
                hex::encode(empty_izar.tree_hash_root()),
                "ab2025c5114a8062982fcb771df57ebd27ff240d14acaf543e6e5f356d1053c1"
            );
            assert_eq!(
                JsonExecutionRequests::from(ExecutionRequests::Izar(empty_izar)),
                empty
            );
            let empty_heze = ExecutionRequestsHeze::<E>::try_from(empty).unwrap();
            assert_eq!(
                hex::encode(empty_heze.tree_hash_root()),
                "0b80410cfa53bcf5287d3c0fe0a5aed81982300c242b365a7bb2ee5af2a5c661"
            );
            assert!(matches!(
                ExecutionRequestsHeze::<E>::try_from(mixed.clone()),
                Err(RequestsError::VariantMismatch)
            ));

            let mut reversed = mixed.clone();
            reversed.0.reverse();
            for malformed in [reversed, JsonExecutionRequests(vec![mixed.0[1].clone(); 2])] {
                assert!(matches!(
                    ExecutionRequestsIzar::<E>::try_from(malformed),
                    Err(RequestsError::InvalidOrdering)
                ));
            }
            assert!(matches!(
                ExecutionRequestsIzar::<E>::try_from(JsonExecutionRequests(vec![
                    "0x08".to_owned()
                ])),
                Err(RequestsError::EmptyRequest(0))
            ));
            assert!(matches!(
                ExecutionRequestsIzar::<E>::try_from(JsonExecutionRequests(vec![
                    "0x0900".to_owned()
                ])),
                Err(RequestsError::InvalidPrefix(9))
            ));

            for (prefix, size, limit) in [
                (
                    3,
                    184,
                    E::MaxLegacyBuilderDepositRequestsPerPayload::to_usize(),
                ),
                (7, 116, E::MaxValidatorDepositRequestsPerPayload::to_usize()),
                (8, 68, E::MaxBuilderDepositRequestsPerPayload::to_usize()),
            ] {
                let requests = |count| {
                    JsonExecutionRequests(vec![format!(
                        "0x{prefix:02x}{}",
                        "00".repeat(size * count)
                    )])
                };
                assert!(ExecutionRequestsIzar::<E>::try_from(requests(limit)).is_ok());
                assert!(matches!(
                    ExecutionRequestsIzar::<E>::try_from(requests(limit + 1)),
                    Err(RequestsError::DecodeError(_))
                ));
            }
        }

        check::<MainnetEthSpec>();
        check::<MinimalEthSpec>();
    }

    #[test]
    fn payload_body_block_access_list_round_trip() {
        use serde_json::json;

        // Present `blockAccessList` -> `Some`.
        let with_bal = json!({
            "transactions": [],
            "withdrawals": null,
            "blockAccessList": "0x010203",
        });
        let body: JsonExecutionPayloadBodyV2<Spec> =
            serde_json::from_value(with_bal.clone()).unwrap();
        let internal: ExecutionPayloadBodyV2<Spec> = body.clone().try_into().unwrap();
        assert_eq!(
            internal.block_access_list,
            Some(ProgressiveVariableList::new(vec![1, 2, 3]).unwrap())
        );
        assert_eq!(serde_json::to_value(&body).unwrap(), with_bal);

        // Explicit `null` -> `None`, retained as `null` on re-serialize.
        let null_bal = json!({
            "transactions": [],
            "withdrawals": null,
            "blockAccessList": null,
        });
        let body: JsonExecutionPayloadBodyV2<Spec> =
            serde_json::from_value(null_bal.clone()).unwrap();
        let internal: ExecutionPayloadBodyV2<Spec> = body.clone().try_into().unwrap();
        assert_eq!(internal.block_access_list, None);
        assert_eq!(serde_json::to_value(&body).unwrap(), null_bal);

        // An omitted field is accepted as `None`, then serialized in its canonical `null` form.
        let body: JsonExecutionPayloadBodyV2<Spec> =
            serde_json::from_value(json!({ "transactions": [], "withdrawals": null })).unwrap();
        assert!(body.block_access_list.is_none());
        assert_eq!(
            serde_json::to_value(&body).unwrap(),
            json!({
                "transactions": [],
                "withdrawals": null,
                "blockAccessList": null,
            })
        );
    }

    #[test]
    fn custody_columns_bitarray_from_indices_round_trip() {
        // Set bits 0, 7, 8, 64, 127. These touch every byte boundary case.
        let indices: Vec<ColumnIndex> = vec![0, 7, 8, 64, 127];
        let bitarray = CustodyColumnsBitArray::try_from(indices.as_slice()).unwrap();

        // Check raw bytes:
        // bit 0 -> byte 0 bit 0 (0x01) | bit 7 -> byte 0 bit 7 (0x80) => byte 0 = 0x81
        // bit 8 -> byte 1 bit 0 (0x01)                                => byte 1 = 0x01
        // bit 64 -> byte 8 bit 0 (0x01)                               => byte 8 = 0x01
        // bit 127 -> byte 15 bit 7 (0x80)                             => byte 15 = 0x80
        assert_eq!(bitarray.0[0], 0x81);
        assert_eq!(bitarray.0[1], 0x01);
        assert_eq!(bitarray.0[8], 0x01);
        assert_eq!(bitarray.0[15], 0x80);

        // iter_set_bits round-trip
        let round_tripped: Vec<ColumnIndex> = bitarray.iter_set_bits().collect();
        assert_eq!(round_tripped, indices);

        // Out-of-range indices cause an error.
        let too_high = CustodyColumnsBitArray::try_from([42, 128, 200].as_slice()).unwrap_err();
        assert_eq!(too_high.0, 128);

        // Empty input is zero.
        let empty = CustodyColumnsBitArray::try_from([].as_slice()).unwrap();
        assert_eq!(empty.0, [0u8; 16]);
    }

    #[test]
    fn custody_columns_bitarray_hex_serde() {
        // Set just bit 0 -> first byte 0x01, rest zeros.
        let bitarray = CustodyColumnsBitArray::try_from([0].as_slice()).unwrap();
        let json = serde_json::to_string(&bitarray).unwrap();
        assert_eq!(json, "\"0x01000000000000000000000000000000\"");
        let parsed: CustodyColumnsBitArray = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed, bitarray);

        // Null-equivalent (zero bitarray) still serializes as hex (not null).
        let zero = CustodyColumnsBitArray::try_from([].as_slice()).unwrap();
        let zero_json = serde_json::to_string(&zero).unwrap();
        assert_eq!(zero_json, "\"0x00000000000000000000000000000000\"");
    }
}
