//! Runs the validium rewrite vectors (`validium-migration/rewrite-tests` in the migration
//! repo) through the real prover code, and prints one JSON result per vector.
//!
//! cargo run --release --features scroll --example rewrite_runner -- vectors/*.json

use alloy_primitives::{Address, Bytes, U256};
use sbv_primitives::types::consensus::TxL1Message;
use scroll_zkvm_types_chunk::scroll::{SecretKey, validium};
use serde_json::{Value, json};

fn hex_bytes(v: &Value) -> Vec<u8> {
    let s = v.as_str().expect("hex string");
    hex::decode(s.trim_start_matches("0x")).expect("valid hex")
}

fn message(v: &Value) -> TxL1Message {
    let value = v["value"].as_str().expect("value");
    TxL1Message {
        queue_index: v["queueIndex"].as_u64().expect("queueIndex"),
        gas_limit: v["gasLimit"].as_u64().expect("gasLimit"),
        to: v["target"]
            .as_str()
            .expect("target")
            .parse::<Address>()
            .expect("address"),
        value: U256::from_str_radix(value.trim_start_matches("0x"), 16).expect("value"),
        sender: v["sender"]
            .as_str()
            .expect("sender")
            .parse::<Address>()
            .expect("address"),
        input: Bytes::from(hex_bytes(&v["data"])),
    }
}

fn run(vector: &Value) -> Value {
    let tx = message(&vector["message"]);
    let key = SecretKey::try_from_bytes(hex_bytes(&vector["privateKey"])).expect("private key");
    let (kind, data, reason) = match validium::rewrite(&tx, &key) {
        validium::Rewrite::Rewritten(out) => ("rewritten", out.input, ""),
        validium::Rewrite::Unchanged(reason) => ("unchanged", tx.input.clone(), reason.code()),
    };
    json!({
        "name": vector["name"],
        "kind": kind,
        "data": format!("0x{}", hex::encode(&data)),
        "reason": reason,
    })
}

fn main() {
    let mut results = Vec::new();
    for path in std::env::args().skip(1) {
        let raw = std::fs::read_to_string(&path).expect("read vectors");
        let vectors: Vec<Value> = serde_json::from_str(&raw).expect("parse vectors");
        for v in vectors.iter().filter(|v| v["l2gethOnly"] != json!(true)) {
            results.push(run(v));
        }
    }
    println!(
        "{}",
        serde_json::to_string_pretty(&results).expect("encode")
    );
}
