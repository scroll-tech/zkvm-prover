use alloy_primitives::B256;
use itertools::Itertools;
use types_base::{
    public_inputs::scroll::chunk::{BlockContextV2, ChunkInfo, SIZE_BLOCK_CTX},
    utils::keccak256,
};

use crate::{BatchHeaderV7, N_BLOB_BYTES};

/// Envelope@v7 represents the generic envelope type from v7 onwards, marked by the appropriate
/// da-codec version byte.
///
/// The same envelope is used in da-codec versions v7, v8 and v9.
pub type EnvelopeV7 = GenericEnvelopeV7;

pub type PayloadV7 = GenericPayloadV7;

/// Represents the data contained within an EIP-4844 blob that is published on-chain.
///
/// The bytes following some metadata represent zstd-encoded [`PayloadV7`] if the envelope is
/// indicated as `is_encoded == true`.
///
/// da-codec@v7, da-codec@v8 and da-codec@v9 use the same envelope and payload structure, the only
/// difference being the codec version byte in the envelope. Hence we supply that as a generic
/// version type to [`EnvelopeV7`].
#[derive(Debug, Clone)]
pub struct GenericEnvelopeV7 {
    /// The original envelope bytes supplied.
    ///
    /// Caching just for re-use later in challenge digest computation.
    pub envelope_bytes: Vec<u8>,
    /// The version from da-codec, i.e. v7 in this case.
    pub version: u8,
    /// A single byte boolean flag (value is 0 or 1) to denote whether or not the following blob
    /// bytes represent a batch in its zstd-encoded or raw form.
    pub is_encoded: u8,
    /// The unpadded bytes that possibly encode the [`PayloadV7`].
    pub unpadded_bytes: Vec<u8>,
}

impl super::Envelope for GenericEnvelopeV7 {
    fn from_slice(blob_bytes: &[u8]) -> Self {
        // The number of bytes is as expected.
        assert_eq!(blob_bytes.len(), N_BLOB_BYTES);

        // The version of the blob encoding was as expected, i.e. da-codec@v7.
        let version = blob_bytes[0];

        // Calculate the unpadded size of the encoded payload.
        //
        // It should be at most the maximum number of bytes allowed.
        let unpadded_size = (blob_bytes[1] as usize) * 256 * 256
            + (blob_bytes[2] as usize) * 256
            + blob_bytes[3] as usize;
        assert!(unpadded_size <= N_BLOB_BYTES - 5);

        // Whether the envelope represents encoded payload or raw payload.
        //
        // Is a boolean.
        let is_encoded = blob_bytes[4];
        assert!(is_encoded <= 1);

        // The padded bytes are all 0s.
        for &padded_byte in blob_bytes.iter().skip(5 + unpadded_size) {
            assert_eq!(padded_byte, 0);
        }

        Self {
            version,
            is_encoded,
            unpadded_bytes: blob_bytes[5..(5 + unpadded_size)].to_vec(),
            envelope_bytes: blob_bytes.to_vec(),
        }
    }

    /// The verification of the EIP-4844 blob is done via point-evaluation precompile
    /// implemented in-circuit.
    ///
    /// We require a random challenge point for this, and using Fiat-Shamir we compute it with
    /// every byte in the blob along with the blob's versioned hash, i.e. an identifier for its KZG
    /// commitment.
    ///
    /// keccak256(
    ///     keccak256(envelope) ||
    ///     versioned hash
    /// )
    fn challenge_digest(&self, blob_versioned_hash: B256) -> B256 {
        keccak256(
            std::iter::empty()
                .chain(keccak256(&self.envelope_bytes))
                .chain(blob_versioned_hash.0)
                .collect::<Vec<u8>>(),
        )
    }

    fn version(&self) -> Option<u8> {
        Some(self.version)
    }
}

pub const INDEX_PREV_MSG_QUEUE_HASH: usize = 0;
pub const INDEX_POST_MSG_QUEUE_HASH: usize = INDEX_PREV_MSG_QUEUE_HASH + 32;
pub const INDEX_L2_BLOCK_NUM: usize = INDEX_POST_MSG_QUEUE_HASH + 32;
pub const INDEX_NUM_BLOCKS: usize = INDEX_L2_BLOCK_NUM + 8;
pub const INDEX_BLOCK_CTX: usize = INDEX_NUM_BLOCKS + 2;

/// Represents the batch data, eventually encoded into an [`GenericEnvelopeV7`].
///
/// | Field                  | # Bytes | Type           | Index         |
/// |------------------------|---------|----------------|---------------|
/// | prevL1MessageQueueHash | 32      | bytes32        | 0             |
/// | postL1MessageQueueHash | 32      | bytes32        | 32            |
/// | initialL2BlockNumber   | 8       | u64            | 64            |
/// | numBlocks              | 2       | u16            | 72            |
/// | blockCtxs[0]           | 52      | BlockContextV2 | 74            |
/// | ... blockCtxs[i] ...   | 52      | BlockContextV2 | 74 + 52*i     |
/// | blockCtxs[n-1]         | 52      | BlockContextV2 | 74 + 52*(n-1) |
/// | l2TxsData              | dynamic | bytes          | 74 + 52*n     |
#[derive(Debug, Clone)]
pub struct GenericPayloadV7 {
    /// The version from da-codec, i.e. v7 in this case.
    ///
    /// Note: This is not really a part of payload, simply coopied from the envelope for
    /// convenience.
    pub version: u8,
    /// Message queue hash at the end of the previous batch.
    pub prev_msg_queue_hash: B256,
    /// Message queue hash at the end of the current batch.
    pub post_msg_queue_hash: B256,
    /// The block number of the first block in the batch.
    pub initial_block_number: u64,
    /// The number of blocks in the batch.
    pub num_blocks: u16,
    /// The block contexts of each block in the batch.
    pub block_contexts: Vec<BlockContextV2>,
    /// The L2 tx data flattened over every tx in every block in the batch.
    pub tx_data: Vec<u8>,
}

impl super::Payload for GenericPayloadV7 {
    type BatchHeader = BatchHeaderV7;

    type Envelope = GenericEnvelopeV7;

    fn from_envelope(envelope: &Self::Envelope) -> Self {
        // Conditionally decode depending on the flag set in the envelope.
        let payload_bytes = if envelope.is_encoded & 1 == 1 {
            vm_zstd::process(&envelope.unpadded_bytes)
                .expect("zstd decode should succeed")
                .decoded_data
        } else {
            envelope.unpadded_bytes.to_vec()
        };

        // Sanity check on the payload size.
        assert!(payload_bytes.len() >= INDEX_BLOCK_CTX);
        let num_blocks = u16::from_be_bytes(
            payload_bytes[INDEX_NUM_BLOCKS..INDEX_BLOCK_CTX]
                .try_into()
                .expect("should not fail"),
        );
        assert!(payload_bytes.len() >= INDEX_BLOCK_CTX + ((num_blocks as usize) * SIZE_BLOCK_CTX));

        // Deserialize the other fields.
        let prev_msg_queue_hash =
            B256::from_slice(&payload_bytes[INDEX_PREV_MSG_QUEUE_HASH..INDEX_POST_MSG_QUEUE_HASH]);
        let post_msg_queue_hash =
            B256::from_slice(&payload_bytes[INDEX_POST_MSG_QUEUE_HASH..INDEX_L2_BLOCK_NUM]);
        let initial_block_number = u64::from_be_bytes(
            payload_bytes[INDEX_L2_BLOCK_NUM..INDEX_NUM_BLOCKS]
                .try_into()
                .expect("should not fail"),
        );

        // Deserialize block contexts depending on the number of blocks in the batch.
        let mut block_contexts = Vec::with_capacity(num_blocks as usize);
        for i in 0..num_blocks {
            let start = (i as usize) * SIZE_BLOCK_CTX + INDEX_BLOCK_CTX;
            block_contexts.push(BlockContextV2::from(
                &payload_bytes[start..(start + SIZE_BLOCK_CTX)],
            ));
        }

        // All remaining bytes are flattened L2 txs.
        let tx_data =
            payload_bytes[INDEX_BLOCK_CTX + ((num_blocks as usize) * SIZE_BLOCK_CTX)..].to_vec();

        Self {
            version: envelope.version,
            prev_msg_queue_hash,
            post_msg_queue_hash,
            initial_block_number,
            num_blocks,
            block_contexts,
            tx_data,
        }
    }

    fn validate<'a>(
        &self,
        _header: &Self::BatchHeader,
        chunk_infos: &'a [ChunkInfo],
    ) -> (&'a ChunkInfo, &'a ChunkInfo) {
        // Get the first and last chunks' info, to construct the batch info.
        let (first_chunk, last_chunk) = (
            chunk_infos.first().expect("at least one chunk in batch"),
            chunk_infos.last().expect("at least one chunk in batch"),
        );

        // number of blocks in the batch
        assert_eq!(
            usize::from(self.num_blocks),
            chunk_infos
                .iter()
                .flat_map(|chunk_info| chunk_info.block_ctxs.as_slice())
                .count()
        );
        assert_eq!(usize::from(self.num_blocks), self.block_contexts.len());

        // the block number of every chunk in the batch must be > 0 and advance contiguously from
        // `self.initial_block_number` without overflow
        assert!(
            self.initial_block_number > 0,
            "initial_block_number must be greater than 0"
        );
        let mut expected_block_number = self.initial_block_number;
        for chunk_info in chunk_infos.iter() {
            assert!(
                !chunk_info.block_ctxs.is_empty(),
                "chunk must contain at least one block"
            );
            assert_eq!(
                chunk_info.initial_block_number, expected_block_number,
                "discontinuous chunk initial_block_number against payload"
            );
            expected_block_number = expected_block_number
                .checked_add(
                    u64::try_from(chunk_info.block_ctxs.len()).expect("len(block_ctxs): u64"),
                )
                .expect("batch block number overflow");
        }

        // prev message queue hash
        assert_eq!(
            self.prev_msg_queue_hash.0,
            first_chunk.prev_msg_queue_hash.0
        );

        // post message queue hash
        assert_eq!(self.post_msg_queue_hash.0, last_chunk.post_msg_queue_hash.0);

        // for each chunk, the tx_data_digest, i.e. keccak digest of the rlp-encoded L2 tx bytes
        // flattened over every tx in the chunk, should be re-computed and matched against the
        // public input of the chunk-circuit.
        //
        // first check that the total size of rlp-encoded tx data flattened over all txs in the
        // chunk is in fact the size available from the payload.
        assert_eq!(
            u64::try_from(self.tx_data.len()).expect("len(tx-data) is u64"),
            chunk_infos
                .iter()
                .map(|chunk_info| chunk_info.tx_data_length)
                .sum::<u64>(),
        );
        let mut index: usize = 0;
        for chunk_info in chunk_infos.iter() {
            let chunk_size = chunk_info.tx_data_length as usize;
            let chunk_tx_data_digest =
                keccak256(&self.tx_data.as_slice()[index..(index + chunk_size)]);
            assert_eq!(chunk_tx_data_digest.0, chunk_info.tx_data_digest.0);
            index += chunk_size;
        }

        // for each block in the batch, check that the block context matches what's provided as
        // witness.
        for (block_ctx, witness_block_ctx) in self.block_contexts.iter().zip_eq(
            chunk_infos
                .iter()
                .flat_map(|chunk_info| chunk_info.block_ctxs.as_slice()),
        ) {
            assert_eq!(block_ctx, witness_block_ctx);
        }

        (first_chunk, last_chunk)
    }
}
