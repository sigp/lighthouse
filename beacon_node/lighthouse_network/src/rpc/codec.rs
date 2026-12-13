use crate::rpc::RequestType;
use crate::rpc::methods::*;
use crate::rpc::protocol::{
    ERROR_TYPE_MAX, ERROR_TYPE_MIN, Encoding, ProtocolId, RPCError, SupportedProtocol,
};
use libp2p::bytes::BufMut;
use libp2p::bytes::BytesMut;
use snap::read::FrameDecoder;
use snap::write::FrameEncoder;
use ssz::{Decode, Encode};
use ssz_types::{RuntimeVariableList, VariableList};
use std::io::Cursor;
use std::io::ErrorKind;
use std::io::{Read, Write};
use std::marker::PhantomData;
use std::sync::Arc;
use tokio_util::codec::{Decoder, Encoder};
use types::SignedExecutionPayloadEnvelope;
use types::{
    BlobSidecar, ChainSpec, DataColumnSidecar, DataColumnsByRootIdentifier, EthSpec, ForkContext,
    ForkName, ForkVersionDecode, Hash256, LightClientBootstrap, LightClientFinalityUpdate,
    LightClientOptimisticUpdate, LightClientUpdate, SignedBeaconBlock, SignedBeaconBlockBase,
};
use unsigned_varint::codec::Uvi;

const CONTEXT_BYTES_LEN: usize = 4;

/* Inbound Codec */

pub struct SSZSnappyInboundCodec<E: EthSpec> {
    protocol: ProtocolId,
    inner: Uvi<usize>,
    len: Option<usize>,
    /// Maximum bytes that can be sent in one req/resp chunked responses.
    max_packet_size: usize,
    fork_context: Arc<ForkContext>,
    phantom: PhantomData<E>,
}

impl<E: EthSpec> SSZSnappyInboundCodec<E> {
    pub fn new(
        protocol: ProtocolId,
        max_packet_size: usize,
        fork_context: Arc<ForkContext>,
    ) -> Self {
        let uvi_codec = Uvi::default();
        // this encoding only applies to ssz_snappy.
        debug_assert_eq!(protocol.encoding, Encoding::SSZSnappy);

        SSZSnappyInboundCodec {
            inner: uvi_codec,
            protocol,
            len: None,
            phantom: PhantomData,
            fork_context,
            max_packet_size,
        }
    }

    /// Encodes RPC Responses sent to peers.
    fn encode_response(
        &mut self,
        item: RpcResponse<E>,
        dst: &mut BytesMut,
    ) -> Result<(), RPCError> {
        let bytes = match &item {
            RpcResponse::Success(resp) => match &resp {
                RpcSuccessResponse::Status(res) => match self.protocol.versioned_protocol {
                    SupportedProtocol::StatusV1 => res.status_v1().as_ssz_bytes(),
                    SupportedProtocol::StatusV2 => res.status_v2().as_ssz_bytes(),
                    _ => {
                        unreachable!("We only send status responses on negotiating status protocol")
                    }
                },
                RpcSuccessResponse::BlocksByRange(res) => res.as_ssz_bytes(),
                RpcSuccessResponse::BlocksByRoot(res) => res.as_ssz_bytes(),
                RpcSuccessResponse::BlocksByHead(res) => res.as_ssz_bytes(),
                RpcSuccessResponse::PayloadEnvelopesByRange(res) => res.as_ssz_bytes(),
                RpcSuccessResponse::PayloadEnvelopesByRoot(res) => res.as_ssz_bytes(),
                RpcSuccessResponse::BlobsByRange(res) => res.as_ssz_bytes(),
                RpcSuccessResponse::BlobsByRoot(res) => res.as_ssz_bytes(),
                RpcSuccessResponse::DataColumnsByRoot(res) => res.as_ssz_bytes(),
                RpcSuccessResponse::DataColumnsByRange(res) => res.as_ssz_bytes(),
                RpcSuccessResponse::LightClientBootstrap(res) => res.as_ssz_bytes(),
                RpcSuccessResponse::LightClientOptimisticUpdate(res) => res.as_ssz_bytes(),
                RpcSuccessResponse::LightClientFinalityUpdate(res) => res.as_ssz_bytes(),
                RpcSuccessResponse::LightClientUpdatesByRange(res) => res.as_ssz_bytes(),
                RpcSuccessResponse::Pong(res) => res.data.as_ssz_bytes(),
                RpcSuccessResponse::MetaData(res) =>
                // Encode the correct version of the MetaData response based on the negotiated version.
                {
                    match self.protocol.versioned_protocol {
                        SupportedProtocol::MetaDataV1 => res.metadata_v1().as_ssz_bytes(),
                        SupportedProtocol::MetaDataV2 => res.metadata_v2().as_ssz_bytes(),
                        SupportedProtocol::MetaDataV3 => {
                            res.metadata_v3(&self.fork_context.spec).as_ssz_bytes()
                        }
                        SupportedProtocol::MetaDataV4 => {
                            res.metadata_v4(&self.fork_context.spec).as_ssz_bytes()
                        }
                        _ => unreachable!(
                            "We only send metadata responses on negotiating metadata requests"
                        ),
                    }
                }
            },
            RpcResponse::Error(_, err) => err.as_ssz_bytes(),
            RpcResponse::StreamTermination(_) => {
                unreachable!("Code error - attempting to encode a stream termination")
            }
        };
        // SSZ encoded bytes should be within `max_packet_size`
        if bytes.len() > self.max_packet_size {
            return Err(RPCError::InternalError(
                "attempting to encode data > max_packet_size",
            ));
        }

        // Add context bytes if required
        if let Some(ref context_bytes) = context_bytes(&self.protocol, &self.fork_context, &item) {
            dst.extend_from_slice(context_bytes);
        }

        // Inserts the length prefix of the uncompressed bytes into dst
        // encoded as a unsigned varint
        self.inner
            .encode(bytes.len(), dst)
            .map_err(RPCError::from)?;

        let mut writer = FrameEncoder::new(Vec::new());
        writer.write_all(&bytes).map_err(RPCError::from)?;
        writer.flush().map_err(RPCError::from)?;

        // Write compressed bytes to `dst`
        dst.extend_from_slice(writer.get_ref());
        Ok(())
    }
}

// Encoder for inbound streams: Encodes RPC Responses sent to peers.
impl<E: EthSpec> Encoder<RpcResponse<E>> for SSZSnappyInboundCodec<E> {
    type Error = RPCError;

    fn encode(&mut self, item: RpcResponse<E>, dst: &mut BytesMut) -> Result<(), Self::Error> {
        dst.clear();
        dst.reserve(1);
        dst.put_u8(
            item.as_u8()
                .expect("Should never encode a stream termination"),
        );
        self.encode_response(item, dst)
    }
}

// Decoder for inbound streams: Decodes RPC requests from peers
impl<E: EthSpec> Decoder for SSZSnappyInboundCodec<E> {
    type Item = RequestType<E>;
    type Error = RPCError;

    fn decode(&mut self, src: &mut BytesMut) -> Result<Option<Self::Item>, Self::Error> {
        if self.protocol.versioned_protocol == SupportedProtocol::MetaDataV1 {
            return Ok(Some(RequestType::MetaData(MetadataRequest::new_v1())));
        }
        if self.protocol.versioned_protocol == SupportedProtocol::MetaDataV2 {
            return Ok(Some(RequestType::MetaData(MetadataRequest::new_v2())));
        }
        if self.protocol.versioned_protocol == SupportedProtocol::MetaDataV3 {
            return Ok(Some(RequestType::MetaData(MetadataRequest::new_v3())));
        }
        if self.protocol.versioned_protocol == SupportedProtocol::MetaDataV4 {
            return Ok(Some(RequestType::MetaData(MetadataRequest::new_v4())));
        }
        let Some(length) = handle_length(&mut self.inner, &mut self.len, src)? else {
            return Ok(None);
        };

        // Should not attempt to decode rpc chunks with `length > max_packet_size` or not within bounds of
        // packet size for ssz container corresponding to `self.protocol`.
        let ssz_limits = self
            .protocol
            .rpc_request_limits::<E>(&self.fork_context.spec);
        if ssz_limits.is_out_of_bounds(length, self.max_packet_size) {
            return Err(RPCError::InvalidData(format!(
                "RPC request length for protocol {:?} is out of bounds, length {}",
                self.protocol.versioned_protocol, length
            )));
        }
        // Calculate worst case compression length for given uncompressed length
        let max_compressed_len = snap::raw::max_compress_len(length) as u64;

        // Create a limit reader as a wrapper that reads only upto `max_compressed_len` from `src`.
        let limit_reader = Cursor::new(src.as_ref()).take(max_compressed_len);
        let mut reader = FrameDecoder::new(limit_reader);
        let mut decoded_buffer = vec![0; length];

        match reader.read_exact(&mut decoded_buffer) {
            Ok(()) => {
                // `n` is how many bytes the reader read in the compressed stream
                let n = reader.get_ref().get_ref().position();
                self.len = None;
                let _read_bytes = src.split_to(n as usize);
                handle_rpc_request(
                    self.protocol.versioned_protocol,
                    &decoded_buffer,
                    self.fork_context.current_fork_name(),
                    &self.fork_context.spec,
                )
            }
            Err(e) => handle_error(e, reader.get_ref().get_ref().position(), max_compressed_len),
        }
    }
}

/* Outbound Codec: Codec for initiating RPC requests */
pub struct SSZSnappyOutboundCodec<E: EthSpec> {
    inner: Uvi<usize>,
    len: Option<usize>,
    protocol: ProtocolId,
    /// Maximum bytes that can be sent in one req/resp chunked responses.
    max_packet_size: usize,
    /// The fork name corresponding to the received context bytes.
    fork_name: Option<ForkName>,
    fork_context: Arc<ForkContext>,
    /// Keeps track of the current response code for a chunk.
    current_response_code: Option<u8>,
    phantom: PhantomData<E>,
}

impl<E: EthSpec> SSZSnappyOutboundCodec<E> {
    pub fn new(
        protocol: ProtocolId,
        max_packet_size: usize,
        fork_context: Arc<ForkContext>,
    ) -> Self {
        let uvi_codec = Uvi::default();
        // this encoding only applies to ssz_snappy.
        debug_assert_eq!(protocol.encoding, Encoding::SSZSnappy);

        SSZSnappyOutboundCodec {
            inner: uvi_codec,
            protocol,
            max_packet_size,
            len: None,
            fork_name: None,
            fork_context,
            phantom: PhantomData,
            current_response_code: None,
        }
    }

    // Decode an Rpc response.
    fn decode_response(
        &mut self,
        src: &mut BytesMut,
    ) -> Result<Option<RpcSuccessResponse<E>>, RPCError> {
        // Read the context bytes if required
        if self.protocol.has_context_bytes() && self.fork_name.is_none() {
            if src.len() >= CONTEXT_BYTES_LEN {
                let context_bytes = src.split_to(CONTEXT_BYTES_LEN);
                let mut result = [0; CONTEXT_BYTES_LEN];
                result.copy_from_slice(context_bytes.as_ref());
                self.fork_name = Some(context_bytes_to_fork_name(
                    result,
                    self.fork_context.clone(),
                )?);
            } else {
                return Ok(None);
            }
        }
        let Some(length) = handle_length(&mut self.inner, &mut self.len, src)? else {
            return Ok(None);
        };

        // Should not attempt to decode rpc chunks with `length > max_packet_size` or not within bounds of
        // packet size for ssz container corresponding to `self.protocol`.
        let ssz_limits = self.protocol.rpc_response_limits::<E>(&self.fork_context);
        if ssz_limits.is_out_of_bounds(length, self.max_packet_size) {
            return Err(RPCError::InvalidData(format!(
                "RPC response length is out of bounds, length {}, max {}, min {}",
                length, ssz_limits.max, ssz_limits.min
            )));
        }
        // Calculate worst case compression length for given uncompressed length
        let max_compressed_len = snap::raw::max_compress_len(length) as u64;
        // Create a limit reader as a wrapper that reads only upto `max_compressed_len` from `src`.
        let limit_reader = Cursor::new(src.as_ref()).take(max_compressed_len);
        let mut reader = FrameDecoder::new(limit_reader);

        let mut decoded_buffer = vec![0; length];

        match reader.read_exact(&mut decoded_buffer) {
            Ok(()) => {
                // `n` is how many bytes the reader read in the compressed stream
                let n = reader.get_ref().get_ref().position();
                self.len = None;
                let _read_bytes = src.split_to(n as usize);
                // Safe to `take` from `self.fork_name` as we have all the bytes we need to
                // decode an ssz object at this point.
                let fork_name = self.fork_name.take();
                handle_rpc_response(self.protocol.versioned_protocol, &decoded_buffer, fork_name)
            }
            Err(e) => handle_error(e, reader.get_ref().get_ref().position(), max_compressed_len),
        }
    }

    fn decode_error(&mut self, src: &mut BytesMut) -> Result<Option<ErrorType>, RPCError> {
        let Some(length) = handle_length(&mut self.inner, &mut self.len, src)? else {
            return Ok(None);
        };

        // Should not attempt to decode rpc chunks with `length > max_packet_size` or not within bounds of
        // packet size for ssz container corresponding to `ErrorType`.
        if length > self.max_packet_size || length > *ERROR_TYPE_MAX || length < *ERROR_TYPE_MIN {
            return Err(RPCError::InvalidData(format!(
                "RPC Error length is out of bounds, length {}",
                length
            )));
        }

        // Calculate worst case compression length for given uncompressed length
        let max_compressed_len = snap::raw::max_compress_len(length) as u64;
        // Create a limit reader as a wrapper that reads only upto `max_compressed_len` from `src`.
        let limit_reader = Cursor::new(src.as_ref()).take(max_compressed_len);
        let mut reader = FrameDecoder::new(limit_reader);
        let mut decoded_buffer = vec![0; length];
        match reader.read_exact(&mut decoded_buffer) {
            Ok(()) => {
                // `n` is how many bytes the reader read in the compressed stream
                let n = reader.get_ref().get_ref().position();
                self.len = None;
                let _read_bytes = src.split_to(n as usize);
                Ok(Some(ErrorType(VariableList::from_ssz_bytes(
                    &decoded_buffer,
                )?)))
            }
            Err(e) => handle_error(e, reader.get_ref().get_ref().position(), max_compressed_len),
        }
    }
}

// Encoder for outbound streams: Encodes RPC Requests to peers
impl<E: EthSpec> Encoder<RequestType<E>> for SSZSnappyOutboundCodec<E> {
    type Error = RPCError;

    fn encode(&mut self, item: RequestType<E>, dst: &mut BytesMut) -> Result<(), Self::Error> {
        let bytes = match item {
            RequestType::Status(req) => {
                // Send the status message based on the negotiated protocol
                match self.protocol.versioned_protocol {
                    SupportedProtocol::StatusV1 => req.status_v1().as_ssz_bytes(),
                    SupportedProtocol::StatusV2 => req.status_v2().as_ssz_bytes(),
                    _ => {
                        unreachable!("We only send status requests on negotiating status protocol")
                    }
                }
            }
            RequestType::Goodbye(req) => req.as_ssz_bytes(),
            RequestType::BlocksByRange(r) => match r {
                OldBlocksByRangeRequest::V1(req) => req.as_ssz_bytes(),
                OldBlocksByRangeRequest::V2(req) => req.as_ssz_bytes(),
            },
            RequestType::BlocksByRoot(r) => match r {
                BlocksByRootRequest::V1(req) => req.block_roots.as_ssz_bytes(),
                BlocksByRootRequest::V2(req) => req.block_roots.as_ssz_bytes(),
            },
            RequestType::BlocksByHead(req) => req.as_ssz_bytes(),
            RequestType::PayloadEnvelopesByRange(req) => req.as_ssz_bytes(),
            RequestType::PayloadEnvelopesByRoot(req) => req.beacon_block_roots.as_ssz_bytes(),
            RequestType::BlobsByRange(req) => req.as_ssz_bytes(),
            RequestType::BlobsByRoot(req) => req.blob_ids.as_ssz_bytes(),
            RequestType::DataColumnsByRange(req) => req.as_ssz_bytes(),
            RequestType::DataColumnsByRoot(req) => req.data_column_ids.as_ssz_bytes(),
            RequestType::Ping(req) => req.as_ssz_bytes(),
            RequestType::LightClientBootstrap(req) => req.as_ssz_bytes(),
            RequestType::LightClientUpdatesByRange(req) => req.as_ssz_bytes(),
            // no metadata to encode
            RequestType::MetaData(_)
            | RequestType::LightClientOptimisticUpdate
            | RequestType::LightClientFinalityUpdate => return Ok(()),
        };

        // SSZ encoded bytes should be within `max_packet_size`
        if bytes.len() > self.max_packet_size {
            return Err(RPCError::InternalError(
                "attempting to encode data > max_packet_size",
            ));
        }

        // Inserts the length prefix of the uncompressed bytes into dst
        // encoded as a unsigned varint
        self.inner
            .encode(bytes.len(), dst)
            .map_err(RPCError::from)?;

        let mut writer = FrameEncoder::new(Vec::new());
        writer.write_all(&bytes).map_err(RPCError::from)?;
        writer.flush().map_err(RPCError::from)?;

        // Write compressed bytes to `dst`
        dst.extend_from_slice(writer.get_ref());
        Ok(())
    }
}

// Decoder for outbound streams: Decodes RPC responses from peers.
//
// The majority of the decoding has now been pushed upstream due to the changing specification.
// We prefer to decode blocks and attestations with extra knowledge about the chain to perform
// faster verification checks before decoding entire blocks/attestations.
impl<E: EthSpec> Decoder for SSZSnappyOutboundCodec<E> {
    type Item = RpcResponse<E>;
    type Error = RPCError;

    fn decode(&mut self, src: &mut BytesMut) -> Result<Option<Self::Item>, Self::Error> {
        // if we have only received the response code, wait for more bytes
        if src.len() <= 1 {
            return Ok(None);
        }
        // using the response code determine which kind of payload needs to be decoded.
        let response_code = self.current_response_code.unwrap_or_else(|| {
            let resp_code = src.split_to(1)[0];
            self.current_response_code = Some(resp_code);
            resp_code
        });

        let inner_result = {
            if RpcResponse::<E>::is_response(response_code) {
                // decode an actual response and mutates the buffer if enough bytes have been read
                // returning the result.
                self.decode_response(src)
                    .map(|r| r.map(RpcResponse::Success))
            } else {
                // decode an error
                self.decode_error(src)
                    .map(|r| r.map(|resp| RpcResponse::from_error(response_code, resp)))
            }
        };
        // if the inner decoder was capable of decoding a chunk, we need to reset the current
        // response code for the next chunk
        if let Ok(Some(_)) = inner_result {
            self.current_response_code = None;
        }
        // return the result
        inner_result
    }
}

/// Handle errors that we get from decoding an RPC message from the stream.
/// `num_bytes_read` is the number of bytes the snappy decoder has read from the underlying stream.
/// `max_compressed_len` is the maximum compressed size for a given uncompressed size.
fn handle_error<T>(
    err: std::io::Error,
    num_bytes: u64,
    max_compressed_len: u64,
) -> Result<Option<T>, RPCError> {
    match err.kind() {
        ErrorKind::UnexpectedEof => {
            // If snappy has read `max_compressed_len` from underlying stream and still can't fill buffer, we have a malicious message.
            // Report as `InvalidData` so that malicious peer gets banned.
            if num_bytes >= max_compressed_len {
                Err(RPCError::InvalidData(format!(
                    "Received malicious snappy message, num_bytes {}, max_compressed_len {}",
                    num_bytes, max_compressed_len
                )))
            } else {
                // Haven't received enough bytes to decode yet, wait for more
                Ok(None)
            }
        }
        // All snappy errors from the snap crate bubble up as `Other` kind errors
        // that imply invalid response
        ErrorKind::Other => Err(RPCError::InvalidData(err.to_string())),
        _ => Err(RPCError::from(err)),
    }
}

/// Returns `Some(context_bytes)` for encoding RPC responses that require context bytes.
/// Returns `None` when context bytes are not required.
fn context_bytes<E: EthSpec>(
    protocol: &ProtocolId,
    fork_context: &ForkContext,
    resp: &RpcResponse<E>,
) -> Option<[u8; CONTEXT_BYTES_LEN]> {
    // Add the context bytes if required
    if protocol.has_context_bytes()
        && let RpcResponse::Success(rpc_variant) = resp
    {
        return rpc_variant
            .slot()
            .map(|slot| fork_context.context_bytes(slot.epoch(E::slots_per_epoch())));
    }
    None
}

/// Decodes the length-prefix from the bytes as an unsigned protobuf varint.
///
/// Returns `Ok(Some(length))` by decoding the bytes if required.
/// Returns `Ok(None)` if more bytes are needed to decode the length-prefix.
/// Returns an `RPCError` for a decoding error.
fn handle_length(
    uvi_codec: &mut Uvi<usize>,
    len: &mut Option<usize>,
    bytes: &mut BytesMut,
) -> Result<Option<usize>, RPCError> {
    if let Some(length) = len {
        Ok(Some(*length))
    } else {
        // Decode the length of the uncompressed bytes from an unsigned varint
        // Note: length-prefix of > 10 bytes(uint64) would be a decoding error
        match uvi_codec.decode(bytes).map_err(RPCError::from)? {
            Some(length) => {
                *len = Some(length);
                Ok(Some(length))
            }
            None => Ok(None), // need more bytes to decode length
        }
    }
}

/// Decodes an `InboundRequest` from the byte stream.
/// `decoded_buffer` should be an ssz-encoded bytestream with
// length = length-prefix received in the beginning of the stream.
fn handle_rpc_request<E: EthSpec>(
    versioned_protocol: SupportedProtocol,
    decoded_buffer: &[u8],
    current_fork: ForkName,
    spec: &ChainSpec,
) -> Result<Option<RequestType<E>>, RPCError> {
    match versioned_protocol {
        SupportedProtocol::StatusV1 => Ok(Some(RequestType::Status(StatusMessage::V1(
            StatusMessageV1::from_ssz_bytes(decoded_buffer)?,
        )))),
        SupportedProtocol::StatusV2 => Ok(Some(RequestType::Status(StatusMessage::V2(
            StatusMessageV2::from_ssz_bytes(decoded_buffer)?,
        )))),
        SupportedProtocol::GoodbyeV1 => Ok(Some(RequestType::Goodbye(
            GoodbyeReason::from_ssz_bytes(decoded_buffer)?,
        ))),
        SupportedProtocol::BlocksByRangeV2 => Ok(Some(RequestType::BlocksByRange(
            OldBlocksByRangeRequest::V2(OldBlocksByRangeRequestV2::from_ssz_bytes(decoded_buffer)?),
        ))),
        SupportedProtocol::BlocksByRangeV1 => Ok(Some(RequestType::BlocksByRange(
            OldBlocksByRangeRequest::V1(OldBlocksByRangeRequestV1::from_ssz_bytes(decoded_buffer)?),
        ))),
        SupportedProtocol::BlocksByRootV2 => Ok(Some(RequestType::BlocksByRoot(
            BlocksByRootRequest::V2(BlocksByRootRequestV2 {
                block_roots: RuntimeVariableList::from_ssz_bytes(
                    decoded_buffer,
                    spec.max_request_blocks(current_fork),
                )?,
            }),
        ))),
        SupportedProtocol::BlocksByRootV1 => Ok(Some(RequestType::BlocksByRoot(
            BlocksByRootRequest::V1(BlocksByRootRequestV1 {
                block_roots: RuntimeVariableList::from_ssz_bytes(
                    decoded_buffer,
                    spec.max_request_blocks(current_fork),
                )?,
            }),
        ))),
        SupportedProtocol::BlocksByHeadV1 => Ok(Some(RequestType::BlocksByHead(
            BlocksByHeadRequest::from_ssz_bytes(decoded_buffer)?,
        ))),
        SupportedProtocol::PayloadEnvelopesByRangeV1 => {
            Ok(Some(RequestType::PayloadEnvelopesByRange(
                PayloadEnvelopesByRangeRequest::from_ssz_bytes(decoded_buffer)?,
            )))
        }
        SupportedProtocol::PayloadEnvelopesByRootV1 => Ok(Some(
            RequestType::PayloadEnvelopesByRoot(PayloadEnvelopesByRootRequest {
                beacon_block_roots: RuntimeVariableList::from_ssz_bytes(
                    decoded_buffer,
                    spec.max_request_payloads(),
                )?,
            }),
        )),
        SupportedProtocol::BlobsByRangeV1 => Ok(Some(RequestType::BlobsByRange(
            BlobsByRangeRequest::from_ssz_bytes(decoded_buffer)?,
        ))),
        SupportedProtocol::BlobsByRootV1 => {
            Ok(Some(RequestType::BlobsByRoot(BlobsByRootRequest {
                blob_ids: RuntimeVariableList::from_ssz_bytes(
                    decoded_buffer,
                    spec.max_request_blob_sidecars(current_fork),
                )?,
            })))
        }
        SupportedProtocol::DataColumnsByRangeV1 => Ok(Some(RequestType::DataColumnsByRange(
            DataColumnsByRangeRequest::from_ssz_bytes(decoded_buffer)?,
        ))),
        SupportedProtocol::DataColumnsByRootV1 => Ok(Some(RequestType::DataColumnsByRoot(
            DataColumnsByRootRequest {
                data_column_ids:
                    <RuntimeVariableList<DataColumnsByRootIdentifier<E>>>::from_ssz_bytes(
                        decoded_buffer,
                        spec.max_request_blocks(current_fork),
                    )?,
            },
        ))),
        SupportedProtocol::PingV1 => Ok(Some(RequestType::Ping(Ping {
            data: u64::from_ssz_bytes(decoded_buffer)?,
        }))),
        SupportedProtocol::LightClientBootstrapV1 => Ok(Some(RequestType::LightClientBootstrap(
            LightClientBootstrapRequest {
                root: Hash256::from_ssz_bytes(decoded_buffer)?,
            },
        ))),
        SupportedProtocol::LightClientOptimisticUpdateV1 => {
            Ok(Some(RequestType::LightClientOptimisticUpdate))
        }
        SupportedProtocol::LightClientFinalityUpdateV1 => {
            Ok(Some(RequestType::LightClientFinalityUpdate))
        }
        SupportedProtocol::LightClientUpdatesByRangeV1 => {
            Ok(Some(RequestType::LightClientUpdatesByRange(
                LightClientUpdatesByRangeRequest::from_ssz_bytes(decoded_buffer)?,
            )))
        }
        // MetaData requests return early from InboundUpgrade and do not reach the decoder.
        // Handle this case just for completeness.
        SupportedProtocol::MetaDataV4 => {
            if !decoded_buffer.is_empty() {
                Err(RPCError::InternalError(
                    "Metadata requests shouldn't reach decoder",
                ))
            } else {
                Ok(Some(RequestType::MetaData(MetadataRequest::new_v4())))
            }
        }
        SupportedProtocol::MetaDataV3 => {
            if !decoded_buffer.is_empty() {
                Err(RPCError::InternalError(
                    "Metadata requests shouldn't reach decoder",
                ))
            } else {
                Ok(Some(RequestType::MetaData(MetadataRequest::new_v3())))
            }
        }
        SupportedProtocol::MetaDataV2 => {
            if !decoded_buffer.is_empty() {
                Err(RPCError::InternalError(
                    "Metadata requests shouldn't reach decoder",
                ))
            } else {
                Ok(Some(RequestType::MetaData(MetadataRequest::new_v2())))
            }
        }
        SupportedProtocol::MetaDataV1 => {
            if !decoded_buffer.is_empty() {
                Err(RPCError::InvalidData("Metadata request".to_string()))
            } else {
                Ok(Some(RequestType::MetaData(MetadataRequest::new_v1())))
            }
        }
    }
}

/// Decodes a `RPCResponse` from the byte stream.
/// `decoded_buffer` should be an ssz-encoded bytestream with
/// length = length-prefix received in the beginning of the stream.
///
/// For BlocksByRange/BlocksByRoot reponses, decodes the appropriate response
/// according to the received `ForkName`.
fn handle_rpc_response<E: EthSpec>(
    versioned_protocol: SupportedProtocol,
    decoded_buffer: &[u8],
    fork_name: Option<ForkName>,
) -> Result<Option<RpcSuccessResponse<E>>, RPCError> {
    match versioned_protocol {
        SupportedProtocol::StatusV1 => Ok(Some(RpcSuccessResponse::Status(StatusMessage::V1(
            StatusMessageV1::from_ssz_bytes(decoded_buffer)?,
        )))),
        SupportedProtocol::StatusV2 => Ok(Some(RpcSuccessResponse::Status(StatusMessage::V2(
            StatusMessageV2::from_ssz_bytes(decoded_buffer)?,
        )))),
        // This case should be unreachable as `Goodbye` has no response.
        SupportedProtocol::GoodbyeV1 => Err(RPCError::InvalidData(
            "Goodbye RPC message has no valid response".to_string(),
        )),
        SupportedProtocol::BlocksByRangeV1 => {
            Ok(Some(RpcSuccessResponse::BlocksByRange(Arc::new(
                SignedBeaconBlock::Base(SignedBeaconBlockBase::from_ssz_bytes(decoded_buffer)?),
            ))))
        }
        SupportedProtocol::BlocksByRootV1 => Ok(Some(RpcSuccessResponse::BlocksByRoot(Arc::new(
            SignedBeaconBlock::Base(SignedBeaconBlockBase::from_ssz_bytes(decoded_buffer)?),
        )))),
        SupportedProtocol::PayloadEnvelopesByRangeV1 => match fork_name {
            Some(fork_name) => {
                if fork_name.gloas_enabled() {
                    Ok(Some(RpcSuccessResponse::PayloadEnvelopesByRange(Arc::new(
                        SignedExecutionPayloadEnvelope::from_ssz_bytes_by_fork(
                            decoded_buffer,
                            fork_name,
                        )?,
                    ))))
                } else {
                    Err(RPCError::ErrorResponse(
                        RpcErrorResponse::InvalidRequest,
                        "Invalid fork name for payload envelopes by range".to_string(),
                    ))
                }
            }
            None => Err(RPCError::ErrorResponse(
                RpcErrorResponse::InvalidRequest,
                format!(
                    "No context bytes provided for {:?} response",
                    versioned_protocol
                ),
            )),
        },
        SupportedProtocol::PayloadEnvelopesByRootV1 => match fork_name {
            Some(fork_name) => {
                if fork_name.gloas_enabled() {
                    Ok(Some(RpcSuccessResponse::PayloadEnvelopesByRoot(Arc::new(
                        SignedExecutionPayloadEnvelope::from_ssz_bytes_by_fork(
                            decoded_buffer,
                            fork_name,
                        )?,
                    ))))
                } else {
                    Err(RPCError::ErrorResponse(
                        RpcErrorResponse::InvalidRequest,
                        "Invalid fork name for payload envelopes by root".to_string(),
                    ))
                }
            }
            None => Err(RPCError::ErrorResponse(
                RpcErrorResponse::InvalidRequest,
                format!(
                    "No context bytes provided for {:?} response",
                    versioned_protocol
                ),
            )),
        },
        SupportedProtocol::BlobsByRangeV1 => match fork_name {
            Some(fork_name) => {
                if fork_name.deneb_enabled() {
                    Ok(Some(RpcSuccessResponse::BlobsByRange(Arc::new(
                        BlobSidecar::from_ssz_bytes(decoded_buffer)?,
                    ))))
                } else {
                    Err(RPCError::ErrorResponse(
                        RpcErrorResponse::InvalidRequest,
                        "Invalid fork name for blobs by range".to_string(),
                    ))
                }
            }
            None => Err(RPCError::ErrorResponse(
                RpcErrorResponse::InvalidRequest,
                format!(
                    "No context bytes provided for {:?} response",
                    versioned_protocol
                ),
            )),
        },
        SupportedProtocol::BlobsByRootV1 => match fork_name {
            Some(fork_name) => {
                if fork_name.deneb_enabled() {
                    Ok(Some(RpcSuccessResponse::BlobsByRoot(Arc::new(
                        BlobSidecar::from_ssz_bytes(decoded_buffer)?,
                    ))))
                } else {
                    Err(RPCError::ErrorResponse(
                        RpcErrorResponse::InvalidRequest,
                        "Invalid fork name for blobs by root".to_string(),
                    ))
                }
            }
            None => Err(RPCError::ErrorResponse(
                RpcErrorResponse::InvalidRequest,
                format!(
                    "No context bytes provided for {:?} response",
                    versioned_protocol
                ),
            )),
        },
        SupportedProtocol::DataColumnsByRootV1 => match fork_name {
            Some(fork_name) => {
                if fork_name.fulu_enabled() {
                    Ok(Some(RpcSuccessResponse::DataColumnsByRoot(Arc::new(
                        DataColumnSidecar::from_ssz_bytes_for_fork(decoded_buffer, fork_name)?,
                    ))))
                } else {
                    Err(RPCError::ErrorResponse(
                        RpcErrorResponse::InvalidRequest,
                        "Invalid fork name for data columns by root".to_string(),
                    ))
                }
            }
            None => Err(RPCError::ErrorResponse(
                RpcErrorResponse::InvalidRequest,
                format!(
                    "No context bytes provided for {:?} response",
                    versioned_protocol
                ),
            )),
        },
        SupportedProtocol::DataColumnsByRangeV1 => match fork_name {
            Some(fork_name) => {
                if fork_name.fulu_enabled() {
                    Ok(Some(RpcSuccessResponse::DataColumnsByRange(Arc::new(
                        DataColumnSidecar::from_ssz_bytes_for_fork(decoded_buffer, fork_name)?,
                    ))))
                } else {
                    Err(RPCError::ErrorResponse(
                        RpcErrorResponse::InvalidRequest,
                        "Invalid fork name for data columns by range".to_string(),
                    ))
                }
            }
            None => Err(RPCError::ErrorResponse(
                RpcErrorResponse::InvalidRequest,
                format!(
                    "No context bytes provided for {:?} response",
                    versioned_protocol
                ),
            )),
        },
        SupportedProtocol::PingV1 => Ok(Some(RpcSuccessResponse::Pong(Ping {
            data: u64::from_ssz_bytes(decoded_buffer)?,
        }))),
        SupportedProtocol::MetaDataV1 => Ok(Some(RpcSuccessResponse::MetaData(Arc::new(
            MetaData::V1(MetaDataV1::from_ssz_bytes(decoded_buffer)?),
        )))),
        SupportedProtocol::LightClientBootstrapV1 => match fork_name {
            Some(fork_name) => Ok(Some(RpcSuccessResponse::LightClientBootstrap(Arc::new(
                LightClientBootstrap::from_ssz_bytes(decoded_buffer, fork_name)?,
            )))),
            None => Err(RPCError::ErrorResponse(
                RpcErrorResponse::InvalidRequest,
                format!(
                    "No context bytes provided for {:?} response",
                    versioned_protocol
                ),
            )),
        },
        SupportedProtocol::LightClientOptimisticUpdateV1 => match fork_name {
            Some(fork_name) => Ok(Some(RpcSuccessResponse::LightClientOptimisticUpdate(
                Arc::new(LightClientOptimisticUpdate::from_ssz_bytes(
                    decoded_buffer,
                    fork_name,
                )?),
            ))),
            None => Err(RPCError::ErrorResponse(
                RpcErrorResponse::InvalidRequest,
                format!(
                    "No context bytes provided for {:?} response",
                    versioned_protocol
                ),
            )),
        },
        SupportedProtocol::LightClientFinalityUpdateV1 => match fork_name {
            Some(fork_name) => Ok(Some(RpcSuccessResponse::LightClientFinalityUpdate(
                Arc::new(LightClientFinalityUpdate::from_ssz_bytes(
                    decoded_buffer,
                    fork_name,
                )?),
            ))),
            None => Err(RPCError::ErrorResponse(
                RpcErrorResponse::InvalidRequest,
                format!(
                    "No context bytes provided for {:?} response",
                    versioned_protocol
                ),
            )),
        },
        SupportedProtocol::LightClientUpdatesByRangeV1 => match fork_name {
            Some(fork_name) => Ok(Some(RpcSuccessResponse::LightClientUpdatesByRange(
                Arc::new(LightClientUpdate::from_ssz_bytes(
                    decoded_buffer,
                    &fork_name,
                )?),
            ))),
            None => Err(RPCError::ErrorResponse(
                RpcErrorResponse::InvalidRequest,
                format!(
                    "No context bytes provided for {:?} response",
                    versioned_protocol
                ),
            )),
        },
        // MetaData V2/V3/V4 responses have no context bytes, so behave similarly to V1 responses
        // [New in Pq] A V4 response has no `syncnets` field. It is kept as a V3 `MetaData`
        // with no bit of `syncnets` set.
        SupportedProtocol::MetaDataV4 => Ok(Some(RpcSuccessResponse::MetaData(Arc::new(
            MetaDataV4::from_ssz_bytes(decoded_buffer)?.into(),
        )))),
        SupportedProtocol::MetaDataV3 => Ok(Some(RpcSuccessResponse::MetaData(Arc::new(
            MetaData::V3(MetaDataV3::from_ssz_bytes(decoded_buffer)?),
        )))),
        SupportedProtocol::MetaDataV2 => Ok(Some(RpcSuccessResponse::MetaData(Arc::new(
            MetaData::V2(MetaDataV2::from_ssz_bytes(decoded_buffer)?),
        )))),
        SupportedProtocol::BlocksByRangeV2 => match fork_name {
            Some(fork_name) => Ok(Some(RpcSuccessResponse::BlocksByRange(Arc::new(
                SignedBeaconBlock::from_ssz_bytes_by_fork(decoded_buffer, fork_name)?,
            )))),
            None => Err(RPCError::ErrorResponse(
                RpcErrorResponse::InvalidRequest,
                format!(
                    "No context bytes provided for {:?} response",
                    versioned_protocol
                ),
            )),
        },
        SupportedProtocol::BlocksByRootV2 => match fork_name {
            Some(fork_name) => Ok(Some(RpcSuccessResponse::BlocksByRoot(Arc::new(
                SignedBeaconBlock::from_ssz_bytes_by_fork(decoded_buffer, fork_name)?,
            )))),
            None => Err(RPCError::ErrorResponse(
                RpcErrorResponse::InvalidRequest,
                format!(
                    "No context bytes provided for {:?} response",
                    versioned_protocol
                ),
            )),
        },
        SupportedProtocol::BlocksByHeadV1 => match fork_name {
            Some(fork_name) => Ok(Some(RpcSuccessResponse::BlocksByHead(Arc::new(
                SignedBeaconBlock::from_ssz_bytes_by_fork(decoded_buffer, fork_name)?,
            )))),
            None => Err(RPCError::ErrorResponse(
                RpcErrorResponse::InvalidRequest,
                format!(
                    "No context bytes provided for {:?} response",
                    versioned_protocol
                ),
            )),
        },
    }
}

/// Takes the context bytes and a fork_context and returns the corresponding fork_name.
fn context_bytes_to_fork_name(
    context_bytes: [u8; CONTEXT_BYTES_LEN],
    fork_context: Arc<ForkContext>,
) -> Result<ForkName, RPCError> {
    fork_context
        .get_fork_from_context_bytes(context_bytes)
        .cloned()
        .ok_or_else(|| {
            let encoded = hex::encode(context_bytes);
            RPCError::ErrorResponse(
                RpcErrorResponse::InvalidRequest,
                format!(
                    "Context bytes {} do not correspond to a valid fork",
                    encoded
                ),
            )
        })
}
#[cfg(test)]
mod tests {

    use super::*;
    use crate::rpc::protocol::*;
    use crate::types::{EnrAttestationBitfield, EnrSyncCommitteeBitfield};
    use bls::Signature;
    use fixed_bytes::FixedBytesExtended;
    use ssz::ProgressiveBitList;
    use ssz_types::{BitVector, ProgressiveVariableList, typenum::Unsigned};
    use types::{
        AttestationData, AttestationPq, AttesterSlashingPq, BeaconBlock, BeaconBlockAltair,
        BeaconBlockBase, BeaconBlockBellatrix, BeaconBlockHeader, DataColumnsByRootIdentifier,
        EmptyBlock, Epoch, ExecutionPayloadEnvelopeGloas, ExecutionPayloadEnvelopePq, FullPayload,
        IndexedAttestationPq, KzgCommitment, KzgProof, MainnetEthSpec, ProposerSlashingPq,
        SignedBeaconBlockHeader, SignedBeaconBlockHeaderPq, SignedExecutionPayloadEnvelopeGloas,
        SignedExecutionPayloadEnvelopePq, Slot, Spec, XmssSignature,
        consts::pq::XMSS_SIGNATURE_SIZE,
        data::{BlobIdentifier, Cell},
    };
    use types::{BlobSidecar, DataColumnSidecarFulu};

    fn spec_with_all_forks_enabled() -> ChainSpec {
        let mut chain_spec = Spec::default_spec();
        chain_spec.altair_fork_epoch = Some(Epoch::new(1));
        chain_spec.bellatrix_fork_epoch = Some(Epoch::new(2));
        chain_spec.capella_fork_epoch = Some(Epoch::new(3));
        chain_spec.deneb_fork_epoch = Some(Epoch::new(4));
        chain_spec.electra_fork_epoch = Some(Epoch::new(5));
        chain_spec.fulu_fork_epoch = Some(Epoch::new(6));
        chain_spec.gloas_fork_epoch = Some(Epoch::new(7));
        chain_spec.heze_fork_epoch = Some(Epoch::new(8));
        chain_spec.pq_fork_epoch = Some(Epoch::new(9));

        // check that we have all forks covered
        assert!(chain_spec.fork_epoch(ForkName::latest()).is_some());
        chain_spec
    }

    fn fork_context(fork_name: ForkName, spec: &ChainSpec) -> ForkContext {
        let current_epoch = spec.fork_epoch(fork_name);
        let current_slot = current_epoch.unwrap().start_slot(Spec::slots_per_epoch());
        ForkContext::new::<Spec>(current_slot, Hash256::zero(), spec)
    }

    /// Smallest sized block across all current forks. Useful for testing
    /// min length check conditions.
    fn empty_base_block(spec: &ChainSpec) -> SignedBeaconBlock<Spec> {
        let empty_block = BeaconBlock::Base(BeaconBlockBase::<Spec>::empty(spec));
        SignedBeaconBlock::from_block(empty_block, Signature::empty()).unwrap()
    }

    fn altair_block(spec: &ChainSpec) -> SignedBeaconBlock<Spec> {
        // The context bytes are now derived from the block epoch, so we need to have the slot set
        // here.
        let full_block = BeaconBlock::Altair(BeaconBlockAltair::<Spec>::full(spec));
        SignedBeaconBlock::from_block(full_block, Signature::empty()).unwrap()
    }

    fn empty_blob_sidecar(spec: &ChainSpec) -> Arc<BlobSidecar<Spec>> {
        // The context bytes are now derived from the block epoch, so we need to have the slot set
        // here.
        let mut blob_sidecar = BlobSidecar::<Spec>::empty();
        blob_sidecar.signed_block_header.message.slot = spec
            .deneb_fork_epoch
            .expect("deneb fork epoch must be set")
            .start_slot(Spec::slots_per_epoch());
        Arc::new(blob_sidecar)
    }

    fn empty_data_column_sidecar(spec: &ChainSpec) -> Arc<DataColumnSidecar<Spec>> {
        // The context bytes are now derived from the block epoch, so we need to have the slot set
        // here.
        let data_column_sidecar = DataColumnSidecar::Fulu(DataColumnSidecarFulu {
            index: 0,
            column: VariableList::new(vec![Cell::<Spec>::default()]).unwrap(),
            kzg_commitments: VariableList::new(vec![KzgCommitment::empty_for_testing()]).unwrap(),
            kzg_proofs: VariableList::new(vec![KzgProof::empty()]).unwrap(),
            signed_block_header: SignedBeaconBlockHeader {
                message: BeaconBlockHeader {
                    slot: spec
                        .fulu_fork_epoch
                        .expect("fulu fork epoch must be set")
                        .start_slot(Spec::slots_per_epoch()),
                    ..BeaconBlockHeader::empty()
                },
                signature: Signature::empty(),
            },
            kzg_commitments_inclusion_proof: Default::default(),
        });
        Arc::new(data_column_sidecar)
    }

    /// Bellatrix block with length < max_rpc_size.
    fn bellatrix_block_small(spec: &ChainSpec) -> SignedBeaconBlock<Spec> {
        // The context bytes are now derived from the block epoch, so we need to have the slot set
        // here.
        let mut block: BeaconBlockBellatrix<_, FullPayload<Spec>> =
            BeaconBlockBellatrix::empty(spec);

        let tx = VariableList::try_from(vec![0; 1024]).unwrap();
        let txs =
            VariableList::try_from(std::iter::repeat_n(tx, 5000).collect::<Vec<_>>()).unwrap();

        block.body.execution_payload.execution_payload.transactions = txs;

        let block = BeaconBlock::Bellatrix(block);
        assert!(block.ssz_bytes_len() <= spec.max_payload_size as usize);
        SignedBeaconBlock::from_block(block, Signature::empty()).unwrap()
    }

    /// Bellatrix block with length > MAX_RPC_SIZE.
    /// The max limit for a Bellatrix block is in the order of ~16GiB which wouldn't fit in memory.
    /// Hence, we generate a Bellatrix block just greater than `MAX_RPC_SIZE` to test rejection on the rpc layer.
    fn bellatrix_block_large(spec: &ChainSpec) -> SignedBeaconBlock<Spec> {
        // The context bytes are now derived from the block epoch, so we need to have the slot set
        // here.
        let mut block: BeaconBlockBellatrix<_, FullPayload<Spec>> =
            BeaconBlockBellatrix::empty(spec);

        // 11,000 × 1KB ≈ 11MB, just above the 10MB max_payload_size.
        // Previously used 100,000 txs (~100MB) which made this test take >60s.
        let tx = VariableList::try_from(vec![0; 1024]).unwrap();
        let txs =
            VariableList::try_from(std::iter::repeat_n(tx, 11000).collect::<Vec<_>>()).unwrap();

        block.body.execution_payload.execution_payload.transactions = txs;

        let block = BeaconBlock::Bellatrix(block);
        assert!(block.ssz_bytes_len() > spec.max_payload_size as usize);
        SignedBeaconBlock::from_block(block, Signature::empty()).unwrap()
    }

    fn status_message_v1() -> StatusMessage {
        StatusMessage::V1(StatusMessageV1 {
            fork_digest: [0; 4],
            finalized_root: Hash256::zero(),
            finalized_epoch: Epoch::new(1),
            head_root: Hash256::zero(),
            head_slot: Slot::new(1),
        })
    }

    fn status_message_v2() -> StatusMessage {
        StatusMessage::V2(StatusMessageV2 {
            fork_digest: [0; 4],
            finalized_root: Hash256::zero(),
            finalized_epoch: Epoch::new(1),
            head_root: Hash256::zero(),
            head_slot: Slot::new(1),
            earliest_available_slot: Slot::new(0),
        })
    }

    fn bbrange_request_v1() -> OldBlocksByRangeRequest {
        OldBlocksByRangeRequest::new_v1(0, 10, 1)
    }

    fn bbrange_request_v2() -> OldBlocksByRangeRequest {
        OldBlocksByRangeRequest::new(0, 10, 1)
    }

    fn blbrange_request() -> BlobsByRangeRequest {
        BlobsByRangeRequest {
            start_slot: 0,
            count: 10,
        }
    }

    fn dcbrange_request() -> DataColumnsByRangeRequest {
        DataColumnsByRangeRequest {
            start_slot: 0,
            count: 10,
            columns: vec![1, 2, 3],
        }
    }

    fn dcbroot_request(fork_name: ForkName, spec: &ChainSpec) -> DataColumnsByRootRequest<Spec> {
        DataColumnsByRootRequest {
            data_column_ids: RuntimeVariableList::new(
                vec![DataColumnsByRootIdentifier {
                    block_root: Hash256::zero(),
                    columns: VariableList::try_from(vec![0, 1, 2]).unwrap(),
                }],
                spec.max_request_blocks(fork_name),
            )
            .unwrap(),
        }
    }

    fn bbroot_request_v1(fork_name: ForkName, spec: &ChainSpec) -> BlocksByRootRequest {
        BlocksByRootRequest::new_v1(vec![Hash256::zero()], &fork_context(fork_name, spec)).unwrap()
    }

    fn bbroot_request_v2(fork_name: ForkName, spec: &ChainSpec) -> BlocksByRootRequest {
        BlocksByRootRequest::new(vec![Hash256::zero()], &fork_context(fork_name, spec)).unwrap()
    }

    fn blbroot_request(fork_name: ForkName, spec: &ChainSpec) -> BlobsByRootRequest {
        BlobsByRootRequest::new(
            vec![BlobIdentifier {
                block_root: Hash256::zero(),
                index: 0,
            }],
            &fork_context(fork_name, spec),
        )
        .unwrap()
    }

    fn ping_message() -> Ping {
        Ping { data: 1 }
    }

    fn metadata() -> Arc<MetaData<Spec>> {
        MetaData::V1(MetaDataV1 {
            seq_number: 1,
            attnets: EnrAttestationBitfield::<Spec>::default(),
        })
        .into()
    }

    fn metadata_v2() -> Arc<MetaData<Spec>> {
        MetaData::V2(MetaDataV2 {
            seq_number: 1,
            attnets: EnrAttestationBitfield::<Spec>::default(),
            syncnets: EnrSyncCommitteeBitfield::<Spec>::default(),
        })
        .into()
    }

    fn metadata_v3() -> Arc<MetaData<Spec>> {
        MetaData::V3(MetaDataV3 {
            seq_number: 1,
            attnets: EnrAttestationBitfield::<Spec>::default(),
            syncnets: EnrSyncCommitteeBitfield::<Spec>::default(),
            custody_group_count: 1,
        })
        .into()
    }

    /// Encodes the given protocol response as bytes.
    fn encode_response(
        protocol: SupportedProtocol,
        message: RpcResponse<Spec>,
        fork_name: ForkName,
        spec: &ChainSpec,
    ) -> Result<BytesMut, RPCError> {
        let snappy_protocol_id = ProtocolId::new(protocol, Encoding::SSZSnappy);
        let fork_context = Arc::new(fork_context(fork_name, spec));
        let max_packet_size = spec.max_payload_size as usize;

        let mut buf = BytesMut::new();
        let mut snappy_inbound_codec =
            SSZSnappyInboundCodec::<Spec>::new(snappy_protocol_id, max_packet_size, fork_context);

        snappy_inbound_codec.encode_response(message, &mut buf)?;
        Ok(buf)
    }

    fn encode_without_length_checks(
        bytes: Vec<u8>,
        fork_name: ForkName,
        spec: &ChainSpec,
    ) -> Result<BytesMut, RPCError> {
        let fork_context = fork_context(fork_name, spec);
        let mut dst = BytesMut::new();

        // Add context bytes if required
        dst.extend_from_slice(&fork_context.context_bytes(fork_context.current_fork_epoch()));

        let mut uvi_codec: Uvi<usize> = Uvi::default();

        // Inserts the length prefix of the uncompressed bytes into dst
        // encoded as a unsigned varint
        uvi_codec
            .encode(bytes.len(), &mut dst)
            .map_err(RPCError::from)?;

        let mut writer = FrameEncoder::new(Vec::new());
        writer.write_all(&bytes).map_err(RPCError::from)?;
        writer.flush().map_err(RPCError::from)?;

        // Write compressed bytes to `dst`
        dst.extend_from_slice(writer.get_ref());

        Ok(dst)
    }

    /// Attempts to decode the given protocol bytes as an rpc response
    fn decode_response(
        protocol: SupportedProtocol,
        message: &mut BytesMut,
        fork_name: ForkName,
        spec: &ChainSpec,
    ) -> Result<Option<RpcSuccessResponse<Spec>>, RPCError> {
        let snappy_protocol_id = ProtocolId::new(protocol, Encoding::SSZSnappy);
        let fork_context = Arc::new(fork_context(fork_name, spec));
        let max_packet_size = spec.max_payload_size as usize;
        let mut snappy_outbound_codec =
            SSZSnappyOutboundCodec::<Spec>::new(snappy_protocol_id, max_packet_size, fork_context);
        // decode message just as snappy message
        snappy_outbound_codec.decode_response(message)
    }

    /// Encodes the provided protocol message as bytes and tries to decode the encoding bytes.
    fn encode_then_decode_response(
        protocol: SupportedProtocol,
        message: RpcResponse<Spec>,
        fork_name: ForkName,
        spec: &ChainSpec,
    ) -> Result<Option<RpcSuccessResponse<Spec>>, RPCError> {
        let mut encoded = encode_response(protocol, message, fork_name, spec)?;
        decode_response(protocol, &mut encoded, fork_name, spec)
    }

    /// Verifies that requests we send are encoded in a way that we would correctly decode too.
    fn encode_then_decode_request(req: RequestType<Spec>, fork_name: ForkName, spec: &ChainSpec) {
        let fork_context = Arc::new(fork_context(fork_name, spec));
        let max_packet_size = spec.max_payload_size as usize;
        let protocol = ProtocolId::new(req.versioned_protocol(), Encoding::SSZSnappy);
        // Encode a request we send
        let mut buf = BytesMut::new();
        let mut outbound_codec = SSZSnappyOutboundCodec::<Spec>::new(
            protocol.clone(),
            max_packet_size,
            fork_context.clone(),
        );
        outbound_codec.encode(req.clone(), &mut buf).unwrap();

        let mut inbound_codec =
            SSZSnappyInboundCodec::<Spec>::new(protocol.clone(), max_packet_size, fork_context);

        let decoded = inbound_codec.decode(&mut buf).unwrap().unwrap_or_else(|| {
            panic!(
                "Should correctly decode the request {} over protocol {:?} and fork {}",
                req, protocol, fork_name
            )
        });
        match req {
            RequestType::Status(status) => {
                assert_eq!(decoded, RequestType::Status(status))
            }
            RequestType::Goodbye(goodbye) => {
                assert_eq!(decoded, RequestType::Goodbye(goodbye))
            }
            RequestType::BlocksByRange(bbrange) => {
                assert_eq!(decoded, RequestType::BlocksByRange(bbrange))
            }
            RequestType::BlocksByRoot(bbroot) => {
                assert_eq!(decoded, RequestType::BlocksByRoot(bbroot))
            }
            RequestType::BlocksByHead(bbhead) => {
                assert_eq!(decoded, RequestType::BlocksByHead(bbhead))
            }
            RequestType::BlobsByRange(blbrange) => {
                assert_eq!(decoded, RequestType::BlobsByRange(blbrange))
            }
            RequestType::PayloadEnvelopesByRange(perange) => {
                assert_eq!(decoded, RequestType::PayloadEnvelopesByRange(perange))
            }
            RequestType::PayloadEnvelopesByRoot(peroot) => {
                assert_eq!(decoded, RequestType::PayloadEnvelopesByRoot(peroot))
            }
            RequestType::BlobsByRoot(bbroot) => {
                assert_eq!(decoded, RequestType::BlobsByRoot(bbroot))
            }
            RequestType::DataColumnsByRoot(dcbroot) => {
                assert_eq!(decoded, RequestType::DataColumnsByRoot(dcbroot))
            }
            RequestType::DataColumnsByRange(dcbrange) => {
                assert_eq!(decoded, RequestType::DataColumnsByRange(dcbrange))
            }
            RequestType::Ping(ping) => {
                assert_eq!(decoded, RequestType::Ping(ping))
            }
            RequestType::MetaData(metadata) => {
                assert_eq!(decoded, RequestType::MetaData(metadata))
            }
            RequestType::LightClientBootstrap(light_client_bootstrap_request) => {
                assert_eq!(
                    decoded,
                    RequestType::LightClientBootstrap(light_client_bootstrap_request)
                )
            }
            RequestType::LightClientOptimisticUpdate | RequestType::LightClientFinalityUpdate => {}
            RequestType::LightClientUpdatesByRange(light_client_updates_by_range) => {
                assert_eq!(
                    decoded,
                    RequestType::LightClientUpdatesByRange(light_client_updates_by_range)
                )
            }
        }
    }

    // Test RPCResponse encoding/decoding for V1 messages
    #[test]
    fn test_encode_then_decode_v1() {
        let chain_spec = spec_with_all_forks_enabled();

        assert_eq!(
            encode_then_decode_response(
                SupportedProtocol::StatusV1,
                RpcResponse::Success(RpcSuccessResponse::Status(status_message_v1())),
                ForkName::Base,
                &chain_spec,
            ),
            Ok(Some(RpcSuccessResponse::Status(status_message_v1())))
        );

        // A StatusV2 still encodes as a StatusV1 since version is Version::V1
        assert_eq!(
            encode_then_decode_response(
                SupportedProtocol::StatusV1,
                RpcResponse::Success(RpcSuccessResponse::Status(status_message_v2())),
                ForkName::Gloas,
                &chain_spec,
            ),
            Ok(Some(RpcSuccessResponse::Status(status_message_v1())))
        );

        assert_eq!(
            encode_then_decode_response(
                SupportedProtocol::PingV1,
                RpcResponse::Success(RpcSuccessResponse::Pong(ping_message())),
                ForkName::Base,
                &chain_spec,
            ),
            Ok(Some(RpcSuccessResponse::Pong(ping_message())))
        );

        assert_eq!(
            encode_then_decode_response(
                SupportedProtocol::BlocksByRangeV1,
                RpcResponse::Success(RpcSuccessResponse::BlocksByRange(Arc::new(
                    empty_base_block(&chain_spec)
                ))),
                ForkName::Base,
                &chain_spec,
            ),
            Ok(Some(RpcSuccessResponse::BlocksByRange(Arc::new(
                empty_base_block(&chain_spec)
            ))))
        );

        assert!(
            matches!(
                encode_then_decode_response(
                    SupportedProtocol::BlocksByRangeV1,
                    RpcResponse::Success(RpcSuccessResponse::BlocksByRange(Arc::new(
                        altair_block(&chain_spec)
                    ))),
                    ForkName::Altair,
                    &chain_spec,
                )
                .unwrap_err(),
                RPCError::SSZDecodeError(_)
            ),
            "altair block cannot be decoded with blocks by range V1 version"
        );

        assert_eq!(
            encode_then_decode_response(
                SupportedProtocol::BlocksByRootV1,
                RpcResponse::Success(RpcSuccessResponse::BlocksByRoot(Arc::new(
                    empty_base_block(&chain_spec)
                ))),
                ForkName::Base,
                &chain_spec,
            ),
            Ok(Some(RpcSuccessResponse::BlocksByRoot(Arc::new(
                empty_base_block(&chain_spec)
            ))))
        );

        assert!(
            matches!(
                encode_then_decode_response(
                    SupportedProtocol::BlocksByRootV1,
                    RpcResponse::Success(RpcSuccessResponse::BlocksByRoot(Arc::new(altair_block(
                        &chain_spec
                    )))),
                    ForkName::Altair,
                    &chain_spec,
                )
                .unwrap_err(),
                RPCError::SSZDecodeError(_)
            ),
            "altair block cannot be decoded with blocks by range V1 version"
        );

        assert_eq!(
            encode_then_decode_response(
                SupportedProtocol::MetaDataV1,
                RpcResponse::Success(RpcSuccessResponse::MetaData(metadata())),
                ForkName::Base,
                &chain_spec,
            ),
            Ok(Some(RpcSuccessResponse::MetaData(metadata()))),
        );

        // A MetaDataV2 still encodes as a MetaDataV1 since version is Version::V1
        assert_eq!(
            encode_then_decode_response(
                SupportedProtocol::MetaDataV1,
                RpcResponse::Success(RpcSuccessResponse::MetaData(metadata_v2())),
                ForkName::Base,
                &chain_spec,
            ),
            Ok(Some(RpcSuccessResponse::MetaData(metadata()))),
        );

        // A MetaDataV3 still encodes as a MetaDataV2 since version is Version::V2
        assert_eq!(
            encode_then_decode_response(
                SupportedProtocol::MetaDataV2,
                RpcResponse::Success(RpcSuccessResponse::MetaData(metadata_v3())),
                ForkName::Base,
                &chain_spec,
            ),
            Ok(Some(RpcSuccessResponse::MetaData(metadata_v2()))),
        );

        assert_eq!(
            encode_then_decode_response(
                SupportedProtocol::BlobsByRangeV1,
                RpcResponse::Success(RpcSuccessResponse::BlobsByRange(empty_blob_sidecar(
                    &chain_spec
                ))),
                ForkName::Deneb,
                &chain_spec
            ),
            Ok(Some(RpcSuccessResponse::BlobsByRange(empty_blob_sidecar(
                &chain_spec
            )))),
        );

        assert_eq!(
            encode_then_decode_response(
                SupportedProtocol::BlobsByRangeV1,
                RpcResponse::Success(RpcSuccessResponse::BlobsByRange(empty_blob_sidecar(
                    &chain_spec
                ))),
                ForkName::Electra,
                &chain_spec
            ),
            Ok(Some(RpcSuccessResponse::BlobsByRange(empty_blob_sidecar(
                &chain_spec
            )))),
        );

        assert_eq!(
            encode_then_decode_response(
                SupportedProtocol::BlobsByRangeV1,
                RpcResponse::Success(RpcSuccessResponse::BlobsByRange(empty_blob_sidecar(
                    &chain_spec
                ))),
                ForkName::Fulu,
                &chain_spec
            ),
            Ok(Some(RpcSuccessResponse::BlobsByRange(empty_blob_sidecar(
                &chain_spec
            )))),
        );

        assert_eq!(
            encode_then_decode_response(
                SupportedProtocol::BlobsByRootV1,
                RpcResponse::Success(RpcSuccessResponse::BlobsByRoot(empty_blob_sidecar(
                    &chain_spec
                ))),
                ForkName::Deneb,
                &chain_spec
            ),
            Ok(Some(RpcSuccessResponse::BlobsByRoot(empty_blob_sidecar(
                &chain_spec
            )))),
        );

        assert_eq!(
            encode_then_decode_response(
                SupportedProtocol::BlobsByRootV1,
                RpcResponse::Success(RpcSuccessResponse::BlobsByRoot(empty_blob_sidecar(
                    &chain_spec
                ))),
                ForkName::Electra,
                &chain_spec
            ),
            Ok(Some(RpcSuccessResponse::BlobsByRoot(empty_blob_sidecar(
                &chain_spec
            )))),
        );

        assert_eq!(
            encode_then_decode_response(
                SupportedProtocol::BlobsByRootV1,
                RpcResponse::Success(RpcSuccessResponse::BlobsByRoot(empty_blob_sidecar(
                    &chain_spec
                ))),
                ForkName::Fulu,
                &chain_spec
            ),
            Ok(Some(RpcSuccessResponse::BlobsByRoot(empty_blob_sidecar(
                &chain_spec
            )))),
        );

        assert_eq!(
            encode_then_decode_response(
                SupportedProtocol::DataColumnsByRangeV1,
                RpcResponse::Success(RpcSuccessResponse::DataColumnsByRange(
                    empty_data_column_sidecar(&chain_spec)
                )),
                ForkName::Deneb,
                &chain_spec
            ),
            Ok(Some(RpcSuccessResponse::DataColumnsByRange(
                empty_data_column_sidecar(&chain_spec)
            ))),
        );

        assert_eq!(
            encode_then_decode_response(
                SupportedProtocol::DataColumnsByRangeV1,
                RpcResponse::Success(RpcSuccessResponse::DataColumnsByRange(
                    empty_data_column_sidecar(&chain_spec)
                )),
                ForkName::Electra,
                &chain_spec
            ),
            Ok(Some(RpcSuccessResponse::DataColumnsByRange(
                empty_data_column_sidecar(&chain_spec)
            ))),
        );

        assert_eq!(
            encode_then_decode_response(
                SupportedProtocol::DataColumnsByRangeV1,
                RpcResponse::Success(RpcSuccessResponse::DataColumnsByRange(
                    empty_data_column_sidecar(&chain_spec)
                )),
                ForkName::Fulu,
                &chain_spec
            ),
            Ok(Some(RpcSuccessResponse::DataColumnsByRange(
                empty_data_column_sidecar(&chain_spec)
            ))),
        );

        assert_eq!(
            encode_then_decode_response(
                SupportedProtocol::DataColumnsByRootV1,
                RpcResponse::Success(RpcSuccessResponse::DataColumnsByRoot(
                    empty_data_column_sidecar(&chain_spec)
                )),
                ForkName::Deneb,
                &chain_spec
            ),
            Ok(Some(RpcSuccessResponse::DataColumnsByRoot(
                empty_data_column_sidecar(&chain_spec)
            ))),
        );

        assert_eq!(
            encode_then_decode_response(
                SupportedProtocol::DataColumnsByRootV1,
                RpcResponse::Success(RpcSuccessResponse::DataColumnsByRoot(
                    empty_data_column_sidecar(&chain_spec)
                )),
                ForkName::Electra,
                &chain_spec
            ),
            Ok(Some(RpcSuccessResponse::DataColumnsByRoot(
                empty_data_column_sidecar(&chain_spec)
            ))),
        );

        assert_eq!(
            encode_then_decode_response(
                SupportedProtocol::DataColumnsByRootV1,
                RpcResponse::Success(RpcSuccessResponse::DataColumnsByRoot(
                    empty_data_column_sidecar(&chain_spec)
                )),
                ForkName::Fulu,
                &chain_spec
            ),
            Ok(Some(RpcSuccessResponse::DataColumnsByRoot(
                empty_data_column_sidecar(&chain_spec)
            ))),
        );
    }

    // Test RPCResponse encoding/decoding for V1 messages
    #[test]
    fn test_encode_then_decode_v2() {
        let chain_spec = spec_with_all_forks_enabled();

        assert_eq!(
            encode_then_decode_response(
                SupportedProtocol::BlocksByRangeV2,
                RpcResponse::Success(RpcSuccessResponse::BlocksByRange(Arc::new(
                    empty_base_block(&chain_spec)
                ))),
                ForkName::Base,
                &chain_spec,
            ),
            Ok(Some(RpcSuccessResponse::BlocksByRange(Arc::new(
                empty_base_block(&chain_spec)
            ))))
        );

        // Decode the smallest possible base block when current fork is altair
        // This is useful for checking that we allow for blocks smaller than
        // the current_fork's rpc limit
        assert_eq!(
            encode_then_decode_response(
                SupportedProtocol::BlocksByRangeV2,
                RpcResponse::Success(RpcSuccessResponse::BlocksByRange(Arc::new(
                    empty_base_block(&chain_spec)
                ))),
                ForkName::Altair,
                &chain_spec,
            ),
            Ok(Some(RpcSuccessResponse::BlocksByRange(Arc::new(
                empty_base_block(&chain_spec)
            ))))
        );

        assert_eq!(
            encode_then_decode_response(
                SupportedProtocol::BlocksByRangeV2,
                RpcResponse::Success(RpcSuccessResponse::BlocksByRange(Arc::new(altair_block(
                    &chain_spec
                )))),
                ForkName::Altair,
                &chain_spec,
            ),
            Ok(Some(RpcSuccessResponse::BlocksByRange(Arc::new(
                altair_block(&chain_spec)
            ))))
        );

        let bellatrix_block_small = bellatrix_block_small(&chain_spec);
        let bellatrix_block_large = bellatrix_block_large(&chain_spec);

        assert_eq!(
            encode_then_decode_response(
                SupportedProtocol::BlocksByRangeV2,
                RpcResponse::Success(RpcSuccessResponse::BlocksByRange(Arc::new(
                    bellatrix_block_small.clone()
                ))),
                ForkName::Bellatrix,
                &chain_spec,
            ),
            Ok(Some(RpcSuccessResponse::BlocksByRange(Arc::new(
                bellatrix_block_small.clone()
            ))))
        );

        let mut encoded = encode_without_length_checks(
            bellatrix_block_large.as_ssz_bytes(),
            ForkName::Bellatrix,
            &chain_spec,
        )
        .unwrap();

        assert!(
            matches!(
                decode_response(
                    SupportedProtocol::BlocksByRangeV2,
                    &mut encoded,
                    ForkName::Bellatrix,
                    &chain_spec,
                )
                .unwrap_err(),
                RPCError::InvalidData(_)
            ),
            "Decoding a block larger than max_rpc_size should fail"
        );

        assert_eq!(
            encode_then_decode_response(
                SupportedProtocol::BlocksByRootV2,
                RpcResponse::Success(RpcSuccessResponse::BlocksByRoot(Arc::new(
                    empty_base_block(&chain_spec)
                ))),
                ForkName::Base,
                &chain_spec,
            ),
            Ok(Some(RpcSuccessResponse::BlocksByRoot(Arc::new(
                empty_base_block(&chain_spec)
            )))),
        );

        // Decode the smallest possible base block when current fork is altair
        // This is useful for checking that we allow for blocks smaller than
        // the current_fork's rpc limit
        assert_eq!(
            encode_then_decode_response(
                SupportedProtocol::BlocksByRootV2,
                RpcResponse::Success(RpcSuccessResponse::BlocksByRoot(Arc::new(
                    empty_base_block(&chain_spec)
                ))),
                ForkName::Altair,
                &chain_spec,
            ),
            Ok(Some(RpcSuccessResponse::BlocksByRoot(Arc::new(
                empty_base_block(&chain_spec)
            ))))
        );

        assert_eq!(
            encode_then_decode_response(
                SupportedProtocol::BlocksByRootV2,
                RpcResponse::Success(RpcSuccessResponse::BlocksByRoot(Arc::new(altair_block(
                    &chain_spec
                )))),
                ForkName::Altair,
                &chain_spec,
            ),
            Ok(Some(RpcSuccessResponse::BlocksByRoot(Arc::new(
                altair_block(&chain_spec)
            ))))
        );

        assert_eq!(
            encode_then_decode_response(
                SupportedProtocol::BlocksByRootV2,
                RpcResponse::Success(RpcSuccessResponse::BlocksByRoot(Arc::new(
                    bellatrix_block_small.clone()
                ))),
                ForkName::Bellatrix,
                &chain_spec,
            ),
            Ok(Some(RpcSuccessResponse::BlocksByRoot(Arc::new(
                bellatrix_block_small
            ))))
        );

        let mut encoded = encode_without_length_checks(
            bellatrix_block_large.as_ssz_bytes(),
            ForkName::Bellatrix,
            &chain_spec,
        )
        .unwrap();

        assert!(
            matches!(
                decode_response(
                    SupportedProtocol::BlocksByRootV2,
                    &mut encoded,
                    ForkName::Bellatrix,
                    &chain_spec,
                )
                .unwrap_err(),
                RPCError::InvalidData(_)
            ),
            "Decoding a block larger than max_rpc_size should fail"
        );

        // A MetaDataV1 still encodes as a MetaDataV2 since version is Version::V2
        assert_eq!(
            encode_then_decode_response(
                SupportedProtocol::MetaDataV2,
                RpcResponse::Success(RpcSuccessResponse::MetaData(metadata())),
                ForkName::Base,
                &chain_spec,
            ),
            Ok(Some(RpcSuccessResponse::MetaData(metadata_v2())))
        );

        assert_eq!(
            encode_then_decode_response(
                SupportedProtocol::MetaDataV2,
                RpcResponse::Success(RpcSuccessResponse::MetaData(metadata_v2())),
                ForkName::Altair,
                &chain_spec,
            ),
            Ok(Some(RpcSuccessResponse::MetaData(metadata_v2())))
        );

        // A StatusV1 still encodes as a StatusV2 since version is Version::V2
        assert_eq!(
            encode_then_decode_response(
                SupportedProtocol::StatusV2,
                RpcResponse::Success(RpcSuccessResponse::Status(status_message_v1())),
                ForkName::Fulu,
                &chain_spec,
            ),
            Ok(Some(RpcSuccessResponse::Status(status_message_v2())))
        );

        assert_eq!(
            encode_then_decode_response(
                SupportedProtocol::StatusV2,
                RpcResponse::Success(RpcSuccessResponse::Status(status_message_v2())),
                ForkName::Fulu,
                &chain_spec,
            ),
            Ok(Some(RpcSuccessResponse::Status(status_message_v2())))
        );
    }

    // Each block response must preserve the fork variant selected by the context bytes,
    // including variants with identical SSZ encodings.
    #[test]
    fn test_block_responses_decode_all_forks() {
        for fork in ForkName::list_all() {
            let chain_spec = fork.make_genesis_spec(Spec::default_spec());
            let block = Arc::new(match BeaconBlock::empty(&chain_spec) {
                block @ BeaconBlock::Pq(_) => {
                    SignedBeaconBlock::from_block_pq(block, XmssSignature::empty()).unwrap()
                }
                block => SignedBeaconBlock::from_block(block, Signature::empty()).unwrap(),
            });
            assert_eq!(block.fork_name_unchecked(), fork);
            for (protocol, response) in [
                (
                    SupportedProtocol::BlocksByRangeV2,
                    RpcSuccessResponse::BlocksByRange(block.clone()),
                ),
                (
                    SupportedProtocol::BlocksByRootV2,
                    RpcSuccessResponse::BlocksByRoot(block.clone()),
                ),
                (
                    SupportedProtocol::BlocksByHeadV1,
                    RpcSuccessResponse::BlocksByHead(block),
                ),
            ] {
                assert_eq!(
                    encode_then_decode_response(
                        protocol,
                        RpcResponse::Success(response.clone()),
                        fork,
                        &chain_spec,
                    ),
                    Ok(Some(response)),
                    "{protocol:?} must round-trip a {fork} block"
                );
            }
        }
    }

    // [New in Pq] `GetMetaData v4` answers with the `MetaData` without the `syncnets` field,
    // which is kept with no bit of `syncnets` set.
    #[test]
    fn test_metadata_v4() {
        let chain_spec = ForkName::Pq.make_genesis_spec(Spec::default_spec());
        let mut attnets = EnrAttestationBitfield::<Spec>::default();
        attnets.set(0, true).unwrap();
        let mut syncnets = EnrSyncCommitteeBitfield::<Spec>::default();
        syncnets.set(1, true).unwrap();
        let metadata = Arc::new(MetaData::V3(MetaDataV3 {
            seq_number: 7,
            attnets: attnets.clone(),
            syncnets,
            custody_group_count: 5,
        }));
        let without_syncnets = Arc::new(MetaData::V3(MetaDataV3 {
            seq_number: 7,
            attnets: attnets.clone(),
            syncnets: EnrSyncCommitteeBitfield::<Spec>::default(),
            custody_group_count: 5,
        }));

        let wire = metadata.metadata_v4(&chain_spec);
        assert_eq!(
            wire.as_ssz_bytes().len(),
            metadata.as_ssz_bytes().len()
                - EnrSyncCommitteeBitfield::<Spec>::default()
                    .as_ssz_bytes()
                    .len()
        );
        assert_eq!(MetaData::from(wire), *without_syncnets);

        assert_eq!(
            encode_then_decode_response(
                SupportedProtocol::MetaDataV4,
                RpcResponse::Success(RpcSuccessResponse::MetaData(metadata.clone())),
                ForkName::Pq,
                &chain_spec,
            ),
            Ok(Some(RpcSuccessResponse::MetaData(without_syncnets))),
        );
        // The earlier versions are still served, with the `syncnets` field.
        assert_eq!(
            encode_then_decode_response(
                SupportedProtocol::MetaDataV3,
                RpcResponse::Success(RpcSuccessResponse::MetaData(metadata.clone())),
                ForkName::Pq,
                &chain_spec,
            ),
            Ok(Some(RpcSuccessResponse::MetaData(metadata))),
        );

        let request = RequestType::<Spec>::MetaData(MetadataRequest::new_v4());
        assert_eq!(request.versioned_protocol(), SupportedProtocol::MetaDataV4);
        assert_eq!(
            request
                .supported_protocols()
                .first()
                .map(|protocol| protocol.versioned_protocol),
            Some(SupportedProtocol::MetaDataV4)
        );
    }

    // A Pq block with as many attestation signatures as a block may carry, and full slashing
    // lists, is within the limits of a block response and round-trips.
    #[test]
    fn test_pq_block_with_max_attestation_signatures() {
        let chain_spec = ForkName::Pq.make_genesis_spec(Spec::default_spec());
        let max_payload_size = chain_spec.max_payload_size as usize;

        let BeaconBlock::Pq(mut block) = BeaconBlock::<Spec>::empty(&chain_spec) else {
            panic!("the genesis fork is Pq");
        };

        // The mainnet `MAX_ATTESTATION_SIGNATURES_PER_BLOCK` signatures, spread over the
        // attestations.
        let max_signatures =
            MainnetEthSpec::default_spec().max_attestation_signatures_per_block as usize;
        assert_eq!(max_signatures, 1024);
        let max_attestations = <Spec as EthSpec>::MaxAttestationsPq::to_usize();
        let signatures_per_attestation = max_signatures / max_attestations;
        let mut aggregation_bits = ProgressiveBitList::with_capacity(signatures_per_attestation);
        for position in 0..signatures_per_attestation {
            aggregation_bits.set(position, true).unwrap();
        }
        let attestation = AttestationPq::<Spec> {
            aggregation_bits,
            data: AttestationData::default(),
            signature: ProgressiveVariableList::new(vec![
                XmssSignature::from(
                    [0xaa; XMSS_SIGNATURE_SIZE]
                );
                signatures_per_attestation
            ])
            .unwrap(),
            committee_bits: BitVector::default(),
        };
        block.body.attestations =
            ProgressiveVariableList::new(vec![attestation; max_attestations]).unwrap();
        assert_eq!(
            block
                .body
                .attestations
                .iter()
                .map(|attestation| attestation.signatures().len())
                .sum::<usize>(),
            max_signatures
        );

        let signed_header = SignedBeaconBlockHeaderPq {
            message: BeaconBlockHeader::empty(),
            signature: XmssSignature::empty(),
        };
        block.body.proposer_slashings = ProgressiveVariableList::new(vec![
            ProposerSlashingPq {
                signed_header_1: signed_header.clone(),
                signed_header_2: signed_header,
            };
            <Spec as EthSpec>::MaxProposerSlashings::to_usize()
        ])
        .unwrap();
        let indexed_attestation = IndexedAttestationPq::<Spec> {
            attesting_indices: ProgressiveVariableList::new(vec![0]).unwrap(),
            data: AttestationData::default(),
            signature: ProgressiveVariableList::new(vec![XmssSignature::from(
                [0xbb; XMSS_SIGNATURE_SIZE],
            )])
            .unwrap(),
        };
        block.body.attester_slashings = ProgressiveVariableList::new(vec![
            AttesterSlashingPq {
                attestation_1: indexed_attestation.clone(),
                attestation_2: indexed_attestation,
            };
            <Spec as EthSpec>::MaxAttesterSlashingsPq::to_usize()
        ])
        .unwrap();

        let block = Arc::new(
            SignedBeaconBlock::from_block_pq(BeaconBlock::Pq(block), XmssSignature::empty())
                .unwrap(),
        );
        let block_len = block.as_ssz_bytes().len();
        assert!(block_len > max_signatures * XMSS_SIGNATURE_SIZE);
        assert!(block_len <= max_payload_size);

        // The limits of the fork do not bound a block below the general limit of a payload.
        let limits = rpc_block_limits_by_fork(ForkName::Pq);
        assert!(!limits.is_out_of_bounds(block_len, max_payload_size));
        assert!(!limits.is_out_of_bounds(max_payload_size, max_payload_size));

        for (protocol, response) in [
            (
                SupportedProtocol::BlocksByRangeV2,
                RpcSuccessResponse::BlocksByRange(block.clone()),
            ),
            (
                SupportedProtocol::BlocksByRootV2,
                RpcSuccessResponse::BlocksByRoot(block.clone()),
            ),
        ] {
            assert_eq!(
                encode_then_decode_response(
                    protocol,
                    RpcResponse::Success(response.clone()),
                    ForkName::Pq,
                    &chain_spec,
                ),
                Ok(Some(response)),
                "{protocol:?} must round-trip a full Pq block"
            );
        }
    }

    // Each payload envelope response must be the envelope variant that the context bytes select.
    #[test]
    fn test_payload_envelope_responses_decode_by_fork() {
        let gloas_envelope = Arc::new(SignedExecutionPayloadEnvelope::<Spec>::Gloas(
            SignedExecutionPayloadEnvelopeGloas {
                message: ExecutionPayloadEnvelopeGloas::empty(),
                signature: Signature::empty(),
            },
        ));
        let pq_envelope = Arc::new(SignedExecutionPayloadEnvelope::<Spec>::Pq(
            SignedExecutionPayloadEnvelopePq {
                message: ExecutionPayloadEnvelopePq::empty(),
                signature: XmssSignature::empty(),
            },
        ));

        for (fork, envelope, other_envelope) in [
            (ForkName::Gloas, &gloas_envelope, &pq_envelope),
            (ForkName::Heze, &gloas_envelope, &pq_envelope),
            (ForkName::Pq, &pq_envelope, &gloas_envelope),
        ] {
            let chain_spec = fork.make_genesis_spec(Spec::default_spec());
            for (protocol, response, other_response) in [
                (
                    SupportedProtocol::PayloadEnvelopesByRangeV1,
                    RpcSuccessResponse::PayloadEnvelopesByRange(envelope.clone()),
                    RpcSuccessResponse::PayloadEnvelopesByRange(other_envelope.clone()),
                ),
                (
                    SupportedProtocol::PayloadEnvelopesByRootV1,
                    RpcSuccessResponse::PayloadEnvelopesByRoot(envelope.clone()),
                    RpcSuccessResponse::PayloadEnvelopesByRoot(other_envelope.clone()),
                ),
            ] {
                assert_eq!(
                    encode_then_decode_response(
                        protocol,
                        RpcResponse::Success(response.clone()),
                        fork,
                        &chain_spec,
                    ),
                    Ok(Some(response)),
                    "{protocol:?} must round-trip a {fork} envelope"
                );
                assert!(
                    encode_then_decode_response(
                        protocol,
                        RpcResponse::Success(other_response),
                        fork,
                        &chain_spec,
                    )
                    .is_err(),
                    "{protocol:?} must not decode the envelope variant of another fork at {fork}"
                );
            }
        }
    }

    // The limits of a payload envelope response cover the envelopes of all forks so far.
    #[test]
    fn test_payload_envelope_limits_by_fork() {
        // The limits are those of the mainnet preset, whatever the preset of the tests.
        let gloas_min = SignedExecutionPayloadEnvelopeGloas::<MainnetEthSpec>::min_size();
        let gloas_max = SignedExecutionPayloadEnvelopeGloas::<MainnetEthSpec>::max_size();
        let pq_min = SignedExecutionPayloadEnvelopePq::<MainnetEthSpec>::min_size();
        let pq_max = SignedExecutionPayloadEnvelopePq::<MainnetEthSpec>::max_size();
        assert!(gloas_min < pq_min);
        assert!(gloas_max < pq_max);

        for fork in [ForkName::Gloas, ForkName::Heze] {
            let limits = rpc_payload_limits(fork);
            assert!(!limits.is_out_of_bounds(gloas_min, usize::MAX));
            assert!(!limits.is_out_of_bounds(gloas_max, usize::MAX));
            assert!(limits.is_out_of_bounds(gloas_min - 1, usize::MAX));
            assert!(limits.is_out_of_bounds(gloas_max + 1, usize::MAX));
        }

        let limits = rpc_payload_limits(ForkName::Pq);
        assert!(!limits.is_out_of_bounds(gloas_min, usize::MAX));
        assert!(!limits.is_out_of_bounds(pq_max, usize::MAX));
        assert!(limits.is_out_of_bounds(gloas_min - 1, usize::MAX));
        assert!(limits.is_out_of_bounds(pq_max + 1, usize::MAX));
    }

    // Test RPCResponse encoding/decoding for V2 messages
    #[test]
    fn test_context_bytes_v2() {
        let chain_spec = spec_with_all_forks_enabled();
        let fork_context = fork_context(ForkName::Altair, &chain_spec);

        // Removing context bytes for v2 messages should error
        let mut encoded_bytes = encode_response(
            SupportedProtocol::BlocksByRangeV2,
            RpcResponse::Success(RpcSuccessResponse::BlocksByRange(Arc::new(
                empty_base_block(&chain_spec),
            ))),
            ForkName::Base,
            &chain_spec,
        )
        .unwrap();

        let _ = encoded_bytes.split_to(4);

        assert!(matches!(
            decode_response(
                SupportedProtocol::BlocksByRangeV2,
                &mut encoded_bytes,
                ForkName::Base,
                &chain_spec,
            )
            .unwrap_err(),
            RPCError::ErrorResponse(RpcErrorResponse::InvalidRequest, _),
        ));

        let mut encoded_bytes = encode_response(
            SupportedProtocol::BlocksByRootV2,
            RpcResponse::Success(RpcSuccessResponse::BlocksByRoot(Arc::new(
                empty_base_block(&chain_spec),
            ))),
            ForkName::Base,
            &chain_spec,
        )
        .unwrap();

        let _ = encoded_bytes.split_to(4);

        assert!(matches!(
            decode_response(
                SupportedProtocol::BlocksByRangeV2,
                &mut encoded_bytes,
                ForkName::Base,
                &chain_spec,
            )
            .unwrap_err(),
            RPCError::ErrorResponse(RpcErrorResponse::InvalidRequest, _),
        ));

        // Trying to decode a base block with altair context bytes should give ssz decoding error
        let mut encoded_bytes = encode_response(
            SupportedProtocol::BlocksByRangeV2,
            RpcResponse::Success(RpcSuccessResponse::BlocksByRange(Arc::new(
                empty_base_block(&chain_spec),
            ))),
            ForkName::Altair,
            &chain_spec,
        )
        .unwrap();

        let mut wrong_fork_bytes = BytesMut::new();
        let altair_epoch = chain_spec.altair_fork_epoch.unwrap();
        wrong_fork_bytes.extend_from_slice(&fork_context.context_bytes(altair_epoch));
        wrong_fork_bytes.extend_from_slice(&encoded_bytes.split_off(4));

        assert!(matches!(
            decode_response(
                SupportedProtocol::BlocksByRangeV2,
                &mut wrong_fork_bytes,
                ForkName::Altair,
                &chain_spec,
            )
            .unwrap_err(),
            RPCError::SSZDecodeError(_),
        ));

        // Trying to decode an altair block with base context bytes should give ssz decoding error
        let mut encoded_bytes = encode_response(
            SupportedProtocol::BlocksByRootV2,
            RpcResponse::Success(RpcSuccessResponse::BlocksByRoot(Arc::new(altair_block(
                &chain_spec,
            )))),
            ForkName::Altair,
            &chain_spec,
        )
        .unwrap();

        let mut wrong_fork_bytes = BytesMut::new();
        wrong_fork_bytes.extend_from_slice(
            &fork_context.context_bytes(chain_spec.genesis_slot.epoch(Spec::slots_per_epoch())),
        );
        wrong_fork_bytes.extend_from_slice(&encoded_bytes.split_off(4));

        assert!(matches!(
            decode_response(
                SupportedProtocol::BlocksByRangeV2,
                &mut wrong_fork_bytes,
                ForkName::Altair,
                &chain_spec,
            )
            .unwrap_err(),
            RPCError::SSZDecodeError(_),
        ));

        // Adding context bytes to Protocols that don't require it should return an error
        let mut encoded_bytes = BytesMut::new();
        encoded_bytes.extend_from_slice(&fork_context.context_bytes(altair_epoch));
        encoded_bytes.extend_from_slice(
            &encode_response(
                SupportedProtocol::MetaDataV2,
                RpcResponse::Success(RpcSuccessResponse::MetaData(metadata())),
                ForkName::Altair,
                &chain_spec,
            )
            .unwrap(),
        );

        assert!(
            decode_response(
                SupportedProtocol::MetaDataV2,
                &mut encoded_bytes,
                ForkName::Altair,
                &chain_spec,
            )
            .is_err()
        );

        // Sending context bytes which do not correspond to any fork should return an error
        let mut encoded_bytes = encode_response(
            SupportedProtocol::BlocksByRootV2,
            RpcResponse::Success(RpcSuccessResponse::BlocksByRoot(Arc::new(
                empty_base_block(&chain_spec),
            ))),
            ForkName::Altair,
            &chain_spec,
        )
        .unwrap();

        let mut wrong_fork_bytes = BytesMut::new();
        wrong_fork_bytes.extend_from_slice(&[42, 42, 42, 42]);
        wrong_fork_bytes.extend_from_slice(&encoded_bytes.split_off(4));

        assert!(matches!(
            decode_response(
                SupportedProtocol::BlocksByRangeV2,
                &mut wrong_fork_bytes,
                ForkName::Altair,
                &chain_spec,
            )
            .unwrap_err(),
            RPCError::ErrorResponse(RpcErrorResponse::InvalidRequest, _),
        ));

        // Sending bytes less than context bytes length should wait for more bytes by returning `Ok(None)`
        let mut encoded_bytes = encode_response(
            SupportedProtocol::BlocksByRootV2,
            RpcResponse::Success(RpcSuccessResponse::BlocksByRoot(Arc::new(
                empty_base_block(&chain_spec),
            ))),
            ForkName::Altair,
            &chain_spec,
        )
        .unwrap();

        let mut part = encoded_bytes.split_to(3);

        assert_eq!(
            decode_response(
                SupportedProtocol::BlocksByRangeV2,
                &mut part,
                ForkName::Altair,
                &chain_spec,
            ),
            Ok(None)
        )
    }

    #[test]
    fn test_encode_then_decode_request() {
        let chain_spec = spec_with_all_forks_enabled();

        let requests: &[RequestType<Spec>] = &[
            RequestType::Ping(ping_message()),
            RequestType::Status(status_message_v1()),
            RequestType::Status(status_message_v2()),
            RequestType::Goodbye(GoodbyeReason::Fault),
            RequestType::BlocksByRange(bbrange_request_v1()),
            RequestType::BlocksByRange(bbrange_request_v2()),
            RequestType::MetaData(MetadataRequest::new_v1()),
            RequestType::BlobsByRange(blbrange_request()),
            RequestType::DataColumnsByRange(dcbrange_request()),
            RequestType::MetaData(MetadataRequest::new_v2()),
            RequestType::BlocksByHead(BlocksByHeadRequest {
                beacon_root: Hash256::zero(),
                count: 32,
            }),
        ];
        for req in requests.iter() {
            for fork_name in ForkName::list_all() {
                encode_then_decode_request(req.clone(), fork_name, &chain_spec);
            }
        }

        // Request types that have different length limits depending on the fork
        // Handled separately to have consistent `ForkName` across request and responses
        let fork_dependent_requests = |fork_name| {
            [
                RequestType::BlobsByRoot(blbroot_request(fork_name, &chain_spec)),
                RequestType::BlocksByRoot(bbroot_request_v1(fork_name, &chain_spec)),
                RequestType::BlocksByRoot(bbroot_request_v2(fork_name, &chain_spec)),
                RequestType::DataColumnsByRoot(dcbroot_request(fork_name, &chain_spec)),
            ]
        };
        for fork_name in ForkName::list_all() {
            let requests = fork_dependent_requests(fork_name);
            for req in requests {
                encode_then_decode_request(req.clone(), fork_name, &chain_spec);
            }
        }
    }

    /// Test a malicious snappy encoding for a V1 `Status` message where the attacker
    /// sends a valid message filled with a stream of useless padding before the actual message.
    #[test]
    fn test_decode_malicious_v1_message() {
        // 10 byte snappy stream identifier
        let stream_identifier: &'static [u8] = b"\xFF\x06\x00\x00sNaPpY";

        assert_eq!(stream_identifier.len(), 10);

        // byte 0(0xFE) is padding chunk type identifier for snappy messages
        // byte 1,2,3 are chunk length (little endian)
        let malicious_padding: &'static [u8] = b"\xFE\x00\x00\x00";

        // Status message is 84 bytes uncompressed. `max_compressed_len` is 32 + 84 + 84/6 = 130.
        let status_message_bytes = StatusMessageV1 {
            fork_digest: [0; 4],
            finalized_root: Hash256::zero(),
            finalized_epoch: Epoch::new(1),
            head_root: Hash256::zero(),
            head_slot: Slot::new(1),
        }
        .as_ssz_bytes();

        assert_eq!(status_message_bytes.len(), 84);
        assert_eq!(snap::raw::max_compress_len(status_message_bytes.len()), 130);

        let mut uvi_codec: Uvi<usize> = Uvi::default();
        let mut dst = BytesMut::with_capacity(1024);

        // Insert length-prefix
        uvi_codec
            .encode(status_message_bytes.len(), &mut dst)
            .unwrap();

        // Insert snappy stream identifier
        dst.extend_from_slice(stream_identifier);

        // Insert malicious padding of 80 bytes.
        for _ in 0..20 {
            dst.extend_from_slice(malicious_padding);
        }

        // Insert payload (42 bytes compressed)
        let mut writer = FrameEncoder::new(Vec::new());
        writer.write_all(&status_message_bytes).unwrap();
        writer.flush().unwrap();
        assert_eq!(writer.get_ref().len(), 42);
        dst.extend_from_slice(writer.get_ref());

        let chain_spec = spec_with_all_forks_enabled();
        // 10 (for stream identifier) + 80 + 42 = 132 > `max_compressed_len`. Hence, decoding should fail with `InvalidData`.
        assert!(matches!(
            decode_response(
                SupportedProtocol::StatusV1,
                &mut dst,
                ForkName::Base,
                &chain_spec
            )
            .unwrap_err(),
            RPCError::InvalidData(_)
        ));
    }

    /// Test a malicious snappy encoding for a V2 `BlocksByRange` message where the attacker
    /// sends a valid message filled with a stream of useless padding before the actual message.
    #[test]
    fn test_decode_malicious_v2_message() {
        let chain_spec = spec_with_all_forks_enabled();
        let fork_context = Arc::new(fork_context(ForkName::Altair, &chain_spec));

        // 10 byte snappy stream identifier
        let stream_identifier: &'static [u8] = b"\xFF\x06\x00\x00sNaPpY";

        assert_eq!(stream_identifier.len(), 10);

        // byte 0(0xFE) is padding chunk type identifier for snappy messages
        // byte 1,2,3 are chunk length (little endian)
        let malicious_padding: &'static [u8] = b"\xFE\x00\x00\x00";

        let block_message_bytes = altair_block(&fork_context.spec).as_ssz_bytes();
        let max_compressed_len = snap::raw::max_compress_len(block_message_bytes.len());

        let mut writer = FrameEncoder::new(Vec::new());
        writer.write_all(&block_message_bytes).unwrap();
        writer.flush().unwrap();
        let compressed_payload = writer.get_ref();

        let mut uvi_codec: Uvi<usize> = Uvi::default();
        let mut dst = BytesMut::with_capacity(1024);

        // Insert context bytes
        let altair_epoch = fork_context.spec.altair_fork_epoch.unwrap();
        dst.extend_from_slice(&fork_context.context_bytes(altair_epoch));

        // Insert length-prefix
        uvi_codec
            .encode(block_message_bytes.len(), &mut dst)
            .unwrap();

        // Insert snappy stream identifier
        dst.extend_from_slice(stream_identifier);

        // Insert just enough malicious padding to push the message past `max_compressed_len`.
        let padding_len = max_compressed_len - stream_identifier.len() - compressed_payload.len();
        for _ in 0..padding_len / malicious_padding.len() + 1 {
            dst.extend_from_slice(malicious_padding);
        }

        // Insert payload
        dst.extend_from_slice(compressed_payload);

        let chain_spec = spec_with_all_forks_enabled();

        // The message is longer than `max_compressed_len`, so decoding should fail with `InvalidData`.
        assert!(matches!(
            decode_response(
                SupportedProtocol::BlocksByRangeV2,
                &mut dst,
                ForkName::Altair,
                &chain_spec,
            )
            .unwrap_err(),
            RPCError::InvalidData(_)
        ));
    }

    /// Test sending a message with encoded length prefix > max_rpc_size.
    #[test]
    fn test_decode_invalid_length() {
        // 10 byte snappy stream identifier
        let stream_identifier: &'static [u8] = b"\xFF\x06\x00\x00sNaPpY";

        assert_eq!(stream_identifier.len(), 10);

        // Status message is 84 bytes uncompressed. `max_compressed_len` is 32 + 84 + 84/6 = 130.
        let status_message_bytes = StatusMessageV1 {
            fork_digest: [0; 4],
            finalized_root: Hash256::zero(),
            finalized_epoch: Epoch::new(1),
            head_root: Hash256::zero(),
            head_slot: Slot::new(1),
        }
        .as_ssz_bytes();

        let mut uvi_codec: Uvi<usize> = Uvi::default();
        let mut dst = BytesMut::with_capacity(1024);

        let chain_spec = spec_with_all_forks_enabled();

        // Insert length-prefix
        uvi_codec
            .encode(chain_spec.max_payload_size as usize + 1, &mut dst)
            .unwrap();

        // Insert snappy stream identifier
        dst.extend_from_slice(stream_identifier);

        // Insert payload
        let mut writer = FrameEncoder::new(Vec::new());
        writer.write_all(&status_message_bytes).unwrap();
        writer.flush().unwrap();
        dst.extend_from_slice(writer.get_ref());

        assert!(matches!(
            decode_response(
                SupportedProtocol::StatusV1,
                &mut dst,
                ForkName::Base,
                &chain_spec
            )
            .unwrap_err(),
            RPCError::InvalidData(_)
        ));
    }

    #[test]
    fn test_decode_status_message() {
        let message = hex::decode("0054ff060000734e615070590032000006e71e7b54989925efd6c9cbcb8ceb9b5f71216f5137282bf6a1e3b50f64e42d6c7fb347abe07eb0db8200000005029e2800").unwrap();
        let mut buf = BytesMut::new();
        buf.extend_from_slice(&message);

        let snappy_protocol_id = ProtocolId::new(SupportedProtocol::StatusV1, Encoding::SSZSnappy);

        let chain_spec = spec_with_all_forks_enabled();
        let fork_context = Arc::new(fork_context(ForkName::Base, &chain_spec));

        let mut snappy_outbound_codec = SSZSnappyOutboundCodec::<Spec>::new(
            snappy_protocol_id,
            chain_spec.max_payload_size as usize,
            fork_context,
        );

        // remove response code
        let mut snappy_buf = buf.clone();
        let _ = snappy_buf.split_to(1);

        // decode message just as snappy message
        let _snappy_decoded_message = snappy_outbound_codec
            .decode_response(&mut snappy_buf)
            .unwrap();

        // decode message as ssz snappy chunk
        let _snappy_decoded_chunk = snappy_outbound_codec.decode(&mut buf).unwrap();
    }

    #[test]
    fn test_invalid_length_prefix() {
        let mut uvi_codec: Uvi<u128> = Uvi::default();
        let mut dst = BytesMut::with_capacity(1024);

        // Smallest > 10 byte varint
        let len: u128 = 2u128.pow(70);

        // Insert length-prefix
        uvi_codec.encode(len, &mut dst).unwrap();

        let snappy_protocol_id = ProtocolId::new(SupportedProtocol::StatusV1, Encoding::SSZSnappy);

        let chain_spec = spec_with_all_forks_enabled();
        let fork_context = Arc::new(fork_context(ForkName::Base, &chain_spec));

        let mut snappy_outbound_codec = SSZSnappyOutboundCodec::<Spec>::new(
            snappy_protocol_id,
            chain_spec.max_payload_size as usize,
            fork_context,
        );

        let snappy_decoded_message = snappy_outbound_codec.decode_response(&mut dst).unwrap_err();

        assert_eq!(
            snappy_decoded_message,
            RPCError::IoError("input bytes exceed maximum".to_string()),
            "length-prefix of > 10 bytes is invalid"
        );
    }

    #[test]
    fn test_length_limits() {
        fn encode_len(len: usize) -> BytesMut {
            let mut uvi_codec: Uvi<usize> = Uvi::default();
            let mut dst = BytesMut::with_capacity(1024);
            uvi_codec.encode(len, &mut dst).unwrap();
            dst
        }

        let protocol_id = ProtocolId::new(SupportedProtocol::BlocksByRangeV1, Encoding::SSZSnappy);

        // Response limits
        let chain_spec = spec_with_all_forks_enabled();
        let fork_context = Arc::new(fork_context(ForkName::Base, &chain_spec));

        let max_rpc_size = chain_spec.max_payload_size as usize;
        let limit = protocol_id.rpc_response_limits::<Spec>(&fork_context);
        let mut max = encode_len(limit.max + 1);
        let mut codec = SSZSnappyOutboundCodec::<Spec>::new(
            protocol_id.clone(),
            max_rpc_size,
            fork_context.clone(),
        );
        assert!(matches!(
            codec.decode_response(&mut max).unwrap_err(),
            RPCError::InvalidData(_)
        ));

        let mut min = encode_len(limit.min - 1);
        let mut codec = SSZSnappyOutboundCodec::<Spec>::new(
            protocol_id.clone(),
            max_rpc_size,
            fork_context.clone(),
        );
        assert!(matches!(
            codec.decode_response(&mut min).unwrap_err(),
            RPCError::InvalidData(_)
        ));

        // Request limits
        let limit = protocol_id.rpc_request_limits::<Spec>(&fork_context.spec);
        let mut max = encode_len(limit.max + 1);
        let mut codec = SSZSnappyOutboundCodec::<Spec>::new(
            protocol_id.clone(),
            max_rpc_size,
            fork_context.clone(),
        );
        assert!(matches!(
            codec.decode_response(&mut max).unwrap_err(),
            RPCError::InvalidData(_)
        ));

        let mut min = encode_len(limit.min - 1);
        let mut codec =
            SSZSnappyOutboundCodec::<Spec>::new(protocol_id, max_rpc_size, fork_context);
        assert!(matches!(
            codec.decode_response(&mut min).unwrap_err(),
            RPCError::InvalidData(_)
        ));
    }

    /// Test invalid snappy response.
    #[test]
    fn test_invalid_snappy_response() {
        let spec = spec_with_all_forks_enabled();
        let fork_ctx = Arc::new(fork_context(ForkName::latest(), &spec));
        let max_packet_size = spec.max_payload_size as usize; // 10 MiB.

        let protocol = ProtocolId::new(SupportedProtocol::BlocksByRangeV2, Encoding::SSZSnappy);

        let mut codec = SSZSnappyOutboundCodec::<Spec>::new(
            protocol.clone(),
            max_packet_size,
            fork_ctx.clone(),
        );

        let mut payload = BytesMut::new();
        payload.extend_from_slice(&[0u8]);
        let deneb_epoch = spec.deneb_fork_epoch.unwrap();
        payload.extend_from_slice(&fork_ctx.context_bytes(deneb_epoch));

        // Claim the MAXIMUM allowed size (10 MiB)
        let claimed_size = max_packet_size;
        let mut uvi_codec: Uvi<usize> = Uvi::default();
        uvi_codec.encode(claimed_size, &mut payload).unwrap();
        payload.extend_from_slice(&[0xBB; 16]); // Junk snappy.

        let result = codec.decode(&mut payload);

        assert!(result.is_err(), "Expected decode to fail");

        // IoError = reached snappy decode (allocation happened).
        let err = result.unwrap_err();
        assert!(
            matches!(err, RPCError::InvalidData(_)),
            "Should return invalid data variant {}",
            err
        );
    }
}
