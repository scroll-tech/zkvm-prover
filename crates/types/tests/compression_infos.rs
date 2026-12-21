#![cfg(feature = "scroll")]
#![allow(missing_docs)]

use alloy_primitives::B256;
use scroll_zkvm_types::{
    public_inputs::{ForkName, Version},
    scroll::chunk::{ChunkWitness, execute as chunk_execute},
};

#[test]
fn test_reject_mismatched_compression_infos_length() {
    let witness_json =
        include_str!("../../integration/testdata/galileov2/witnesses/20239240.json");
    let honest_block = serde_json::from_str(witness_json).expect("valid galileov2 witness");
    let version = Version::galileo_v2();

    let honest_wit = ChunkWitness::new_scroll(
        version.as_version_byte(),
        &[honest_block],
        B256::ZERO,
        ForkName::GalileoV2,
    );
    let tx_count = honest_wit.blocks[0].transactions.len();
    assert!(tx_count > 1, "fixture should contain multiple transactions");
    assert_eq!(honest_wit.compression_infos[0].len(), tx_count);

    // Honest witness succeeds.
    let honest_chunk = chunk_execute(honest_wit.clone()).expect("honest witness should succeed");

    // Compute the intermediate state root after executing only the first transaction,
    // which previously passed when compression_infos was truncated to length 1.
    let mut prefix_block = honest_wit.blocks[0].clone();
    prefix_block.transactions.truncate(1);
    prefix_block.header.state_root = B256::ZERO;
    let prefix_err = chunk_execute(ChunkWitness::new_scroll(
        version.as_version_byte(),
        &[prefix_block],
        B256::ZERO,
        ForkName::GalileoV2,
    ))
    .expect_err("zero state root should fail");
    let marker = "mismatched post-state root: ";
    let start = prefix_err
        .find(marker)
        .expect("expected mismatched post-state root error")
        + marker.len();
    let prefix_state_root: B256 = prefix_err[start..start + 66]
        .parse()
        .expect("valid B256 state root");
    assert_ne!(prefix_state_root, honest_chunk.post_state_root);

    // Truncated inner compression_infos (len 1 vs 110) must be rejected even with matching prefix_state_root.
    let mut truncated_wit = honest_wit.clone();
    truncated_wit.blocks[0].header.state_root = prefix_state_root;
    truncated_wit.compression_infos = vec![vec![honest_wit.compression_infos[0][0]]];
    let err = chunk_execute(truncated_wit).expect_err("truncated compression_infos must fail");
    assert!(
        err.contains("compression_infos length mismatch"),
        "unexpected error: {err}"
    );

    // Empty inner compression_infos must be rejected.
    let mut empty_inner_wit = honest_wit.clone();
    empty_inner_wit.compression_infos = vec![vec![]];
    let err = chunk_execute(empty_inner_wit).expect_err("empty inner compression_infos must fail");
    assert!(
        err.contains("compression_infos length mismatch"),
        "unexpected error: {err}"
    );

    // Oversized inner compression_infos must be rejected.
    let mut extra_inner_wit = honest_wit.clone();
    extra_inner_wit.compression_infos[0].push(honest_wit.compression_infos[0][0]);
    let err =
        chunk_execute(extra_inner_wit).expect_err("oversized inner compression_infos must fail");
    assert!(
        err.contains("compression_infos length mismatch"),
        "unexpected error: {err}"
    );

    // Mismatched outer block count must be rejected.
    let mut empty_outer_wit = honest_wit.clone();
    empty_outer_wit.compression_infos = vec![];
    let err =
        chunk_execute(empty_outer_wit).expect_err("mismatched outer compression_infos must fail");
    assert!(
        err.contains("compression_infos block count mismatch"),
        "unexpected error: {err}"
    );

    // Empty blocks must fail cleanly.
    let mut empty_blocks_wit = honest_wit;
    empty_blocks_wit.blocks.clear();
    empty_blocks_wit.compression_infos.clear();
    let err = chunk_execute(empty_blocks_wit).expect_err("empty blocks must fail");
    assert!(err.contains("empty block witnesses"), "unexpected error: {err}");
}
