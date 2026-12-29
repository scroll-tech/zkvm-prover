use super::{ChunkWitness, types::ChunkExt};
use ecies::SecretKey;
use itertools::Itertools;
use sbv_core::verifier::{self, VerifyResult};
use sbv_helpers::manually_drop_on_zkvm;
use sbv_primitives::{
    B256, U256,
    chainspec::{Chain, build_chain_spec_force_hardfork},
    hardforks::Hardfork,
    types::{
        consensus::BlockHeader,
        reth::primitives::{Block, RecoveredBlock},
    },
};
use types_base::{
    fork_name::ForkName,
    public_inputs::scroll::chunk::{BlockContextV2, ChunkInfo},
};

/// `compression_infos` can be `None` in host mode.
/// But in guest mode, it must be provided.
pub fn execute(witness: ChunkWitness) -> Result<ChunkInfo, String> {
    let version = types_base::version::Version::from(witness.version);
    if version.is_validium() != witness.validium.is_some() {
        return Err(format!(
            "validium witness mismatch for version {:?}: validium.is_some() == {}",
            version,
            witness.validium.is_some()
        ));
    }
    if witness.blocks.is_empty() {
        return Err("empty block witnesses".to_string());
    }
    if witness.blocks[0].header.number == 0 {
        return Err("block number must be greater than 0".to_string());
    }
    for w in witness.blocks.windows(2) {
        let expected = w[0]
            .header
            .number
            .checked_add(1)
            .ok_or_else(|| "block number overflow inside chunk".to_string())?;
        if w[1].header.number != expected {
            return Err(format!(
                "non-sequential block number: expected {expected}, got {}",
                w[1].header.number
            ));
        }
    }
    if witness.blocks.len() != witness.compression_infos.len() {
        return Err(format!(
            "compression_infos block count mismatch: expected {}, got {}",
            witness.blocks.len(),
            witness.compression_infos.len()
        ));
    }
    for (block_idx, (block, compression_infos)) in witness
        .blocks
        .iter()
        .zip_eq(witness.compression_infos.iter())
        .enumerate()
    {
        if block.transactions.len() != compression_infos.len() {
            return Err(format!(
                "compression_infos length mismatch at block {block_idx}: expected {}, got {}",
                block.transactions.len(),
                compression_infos.len()
            ));
        }
    }
    let chain = Chain::from_id(witness.blocks[0].chain_id);
    let prev_blockhash = witness.blocks[0].header.parent_hash();
    let post_blockhash = witness
        .blocks
        .last()
        .expect("witnesses can not be empty")
        .header
        .hash_slow();
    let chain_spec = build_chain_spec_force_hardfork(
        chain,
        match witness.fork_name {
            ForkName::EuclidV1 => Hardfork::Euclid,
            ForkName::EuclidV2 => Hardfork::EuclidV2,
            ForkName::Feynman => Hardfork::Feynman,
            ForkName::Galileo => Hardfork::Galileo,
            ForkName::GalileoV2 => Hardfork::GalileoV2,
        },
    );

    let VerifyResult {
        blocks,
        pre_state_root,
        post_state_root,
        withdraw_root,
        ..
    } = verifier::run(&witness.blocks, chain_spec, witness.compression_infos)
        .map_err(|e| format!("verify error: {e}"))?;

    let blocks = manually_drop_on_zkvm!(blocks);
    let mut rlp_buffer = manually_drop_on_zkvm!(Vec::with_capacity(2048));
    let (tx_data_length, tx_data_digest) = blocks.tx_bytes_hash_in(rlp_buffer.as_mut());

    let data_hash = if witness.fork_name < ForkName::EuclidV2 {
        blocks.legacy_data_hash()
    } else {
        B256::default()
    };
    let post_msg_queue_hash = if witness.fork_name >= ForkName::EuclidV2 {
        blocks.rolling_msg_queue_hash(witness.prev_msg_queue_hash, witness.validium.as_ref())
    } else {
        B256::default()
    };

    let chunk_info = ChunkInfo {
        chain_id: chain.id(),
        prev_state_root: pre_state_root,
        post_state_root,
        data_hash,
        withdraw_root,
        tx_data_digest,
        tx_data_length: tx_data_length as u64,
        initial_block_number: blocks[0].header().number,
        prev_msg_queue_hash: witness.prev_msg_queue_hash,
        post_msg_queue_hash,
        block_ctxs: blocks.iter().map(block_to_context).collect(),
        prev_blockhash,
        post_blockhash,
        encryption_key: witness.validium.map(|input| {
            SecretKey::try_from_bytes(input.secret_key)
                .expect("validium key")
                .public_key()
                .to_bytes(true)
        }),
    };

    #[cfg(target_os = "zkvm")]
    println!("chunk_info = {}", chunk_info);

    Ok(chunk_info)
}

fn block_to_context(block: &RecoveredBlock<Block>) -> BlockContextV2 {
    BlockContextV2 {
        timestamp: block.timestamp,
        gas_limit: block.gas_limit,
        base_fee: U256::from(block.base_fee_per_gas().expect("base_fee_expected")),
        num_txs: u16::try_from(block.body().transactions.len()).expect("num txs u16"),
        num_l1_msgs: u16::try_from(
            block
                .body()
                .transactions
                .iter()
                .filter(|tx| tx.is_l1_message())
                .count(),
        )
        .expect("num l1 msgs u16"),
    }
}
