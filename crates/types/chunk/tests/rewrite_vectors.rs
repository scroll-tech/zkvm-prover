//! Runs the shared rewrite vectors (`testdata/rewrite`). l2geth runs the same files.
#![cfg(feature = "scroll")]

use alloy_primitives::{Address, Bytes, U256};
use sbv_primitives::types::consensus::TxL1Message;
use scroll_zkvm_types_chunk::scroll::{SecretKey, validium};
use serde_json::Value;

fn hex_bytes(v: &Value) -> Vec<u8> {
    hex::decode(v.as_str().expect("hex string").trim_start_matches("0x")).expect("valid hex")
}

fn address(v: &Value) -> Address {
    v.as_str().expect("address").parse().expect("valid address")
}

#[test]
fn rewrite_vectors() {
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/testdata/rewrite");
    let mut count = 0;
    for entry in std::fs::read_dir(dir).expect("vector directory") {
        let path = entry.expect("entry").path();
        let vectors: Vec<Value> =
            serde_json::from_str(&std::fs::read_to_string(&path).expect("read")).expect("parse");
        for v in vectors
            .iter()
            .filter(|v| v["l2gethOnly"] != Value::Bool(true))
        {
            let m = &v["message"];
            let tx = TxL1Message {
                queue_index: m["queueIndex"].as_u64().expect("queueIndex"),
                gas_limit: m["gasLimit"].as_u64().expect("gasLimit"),
                to: address(&m["target"]),
                value: U256::from_str_radix(
                    m["value"].as_str().expect("value").trim_start_matches("0x"),
                    16,
                )
                .expect("value"),
                sender: address(&m["sender"]),
                input: Bytes::from(hex_bytes(&m["data"])),
            };
            let key = SecretKey::try_from_bytes(hex_bytes(&v["privateKey"])).expect("key");
            let want_data = Bytes::from(hex_bytes(&v["expect"]["data"]));
            let want_reason = v["expect"]["reason"].as_str().expect("reason");
            match (validium::rewrite(&tx, &key), v["expect"]["kind"].as_str()) {
                (validium::Rewrite::Rewritten(out), Some("rewritten")) => {
                    assert_eq!(out.input, want_data, "{}: bytes", v["name"]);
                    assert_eq!(
                        TxL1Message {
                            input: tx.input.clone(),
                            ..out
                        },
                        tx,
                        "{}: only the data may change",
                        v["name"]
                    );
                }
                (validium::Rewrite::Unchanged(reason), Some("unchanged")) => {
                    assert_eq!(reason.code(), want_reason, "{}: reason", v["name"]);
                    assert_eq!(tx.input, want_data, "{}: vector data", v["name"]);
                }
                (got, want) => panic!("{}: got {got:?}, want {want:?}", v["name"]),
            }
            count += 1;
        }
    }
    assert!(count > 50, "only {count} vectors ran");
}
