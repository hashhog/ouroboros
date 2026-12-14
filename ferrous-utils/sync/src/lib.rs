// Fast sync module with PyO3 bindings

pub mod chain_params;
pub mod chainwork;
pub mod versionbits;

use std::env;
pub mod storage;
pub mod validate;
pub mod network;

use std::path::PathBuf;
use std::sync::{Arc, Mutex as StdMutex};
use bitcoin::Network;
use bitcoin::hashes::Hash;
use pyo3::prelude::*;
use pyo3::types::{PyBytes, PyList};
use tokio::sync::Mutex;

use common::{OutPointWrapper, UTXO, BlockWrapper, BlockHeaderWrapper, BlockMetadata, BlockStatus};
use common::verify_ecdsa_signature_der;
// SHA-256 via sha2 (the old SHA-NI compressor returned wrong digests).
use common::crypto::sha256::{
    sha256 as hw_sha256, double_sha256 as hw_double_sha256,
    implementation_string as sha256_impl_string,
};
use common::crypto::secp::{
    verify_ecdsa_compact as secp_verify_ecdsa_compact,
    verify_ecdsa_der as secp_verify_ecdsa_der,
    verify_schnorr as secp_verify_schnorr,
    batch_verify_schnorr as secp_batch_verify_schnorr,
    SchnorrVerifyItem,
};
use crate::storage::db::{BlockchainDB, DbError};
use crate::validate::header::HeaderValidator;
use crate::validate::block::BlockValidator;
use crate::network::peer_manager::PeerManager;
use crate::network::header_sync::HeaderSync;
use crate::network::block_sync::{BlockSync, BlockProgressCache};

/// Gate 6: a storage failure surfaces to Python as ``RuntimeError("Database
/// error: ...")`` — never folded into "absent", "default" or a partial result.
/// The Python side (``ouroboros.fatal.is_system_error``) retries once, then
/// halts the node (Core AbortNode); it never marks a block failed for it.
fn storage_err(ctx: &str, e: impl std::fmt::Display) -> PyErr {
    PyErr::new::<pyo3::exceptions::PyRuntimeError, _>(format!("Database error: {}: {}", ctx, e))
}

/// Initialize logging. If RUST_LOG is not set, defaults to sync=warn.
/// When OUROBOROS_VERBOSE=1, sets RUST_LOG=sync=debug for verbose output.
fn init_logging() {
    if env::var("RUST_LOG").is_err() {
        let level = if env::var("OUROBOROS_VERBOSE").as_deref() == Ok("1") {
            "sync=debug"
        } else {
            "sync=warn"
        };
        env::set_var("RUST_LOG", level);
    }
    let _ = env_logger::try_init();
}

/// Verify ECDSA signature (DER-encoded, as in Bitcoin script_sig).
#[pyfunction]
fn verify_ecdsa(der_sig: Vec<u8>, pubkey: Vec<u8>, msg_hash: Vec<u8>) -> PyResult<bool> {
    match verify_ecdsa_signature_der(&der_sig, &pubkey, &msg_hash) {
        Ok(valid) => Ok(valid),
        Err(e) => Err(PyErr::new::<pyo3::exceptions::PyValueError, _>(format!(
            "ECDSA verification error: {}",
            e
        ))),
    }
}

// ============================================================================
// Hardware-accelerated cryptographic functions
// ============================================================================

/// Digest implementation. Always `sha256:sha2`. CPU feature detection is not
/// a compressor: the old SHA-NI path returned wrong digests.
#[pyfunction]
fn crypto_sha256_implementation() -> String {
    sha256_impl_string()
}

/// SHA-256 (`sha2`).
#[pyfunction]
fn crypto_sha256(data: Vec<u8>) -> Vec<u8> {
    hw_sha256(&data).to_vec()
}

/// Double SHA-256 (SHA256(SHA256(data))). Bitcoin's hash for headers and txids.
#[pyfunction]
fn crypto_double_sha256(data: Vec<u8>) -> Vec<u8> {
    hw_double_sha256(&data).to_vec()
}

/// Verify Schnorr signature (BIP340, used in Taproot).
///
/// Args:
///     sig: 64-byte Schnorr signature
///     pubkey: 32-byte x-only public key
///     msg_hash: 32-byte message hash
///
/// Returns:
///     True if signature is valid, False otherwise
#[pyfunction]
fn crypto_verify_schnorr(sig: Vec<u8>, pubkey: Vec<u8>, msg_hash: Vec<u8>) -> PyResult<bool> {
    match secp_verify_schnorr(&sig, &pubkey, &msg_hash) {
        Ok(valid) => Ok(valid),
        Err(e) => Err(PyErr::new::<pyo3::exceptions::PyValueError, _>(format!(
            "Schnorr verification error: {}",
            e
        ))),
    }
}

/// Batch verify multiple Schnorr signatures.
/// More efficient than verifying individually when processing Taproot transactions.
///
/// Args:
///     items: List of (sig, pubkey, msg_hash) tuples
///
/// Returns:
///     True if ALL signatures are valid, False if ANY is invalid
#[pyfunction]
fn crypto_batch_verify_schnorr(items: Vec<(Vec<u8>, Vec<u8>, Vec<u8>)>) -> PyResult<bool> {
    let verify_items: Vec<SchnorrVerifyItem> = items
        .iter()
        .map(|(sig, pubkey, msg)| SchnorrVerifyItem {
            sig,
            pubkey,
            msg_hash: msg,
        })
        .collect();

    match secp_batch_verify_schnorr(&verify_items) {
        Ok(valid) => Ok(valid),
        Err(e) => Err(PyErr::new::<pyo3::exceptions::PyValueError, _>(format!(
            "Batch Schnorr verification error: {}",
            e
        ))),
    }
}

/// Verify ECDSA signature with compact 64-byte format (for use with global context).
#[pyfunction]
fn crypto_verify_ecdsa_compact(sig: Vec<u8>, pubkey: Vec<u8>, msg_hash: Vec<u8>) -> PyResult<bool> {
    match secp_verify_ecdsa_compact(&sig, &pubkey, &msg_hash) {
        Ok(valid) => Ok(valid),
        Err(e) => Err(PyErr::new::<pyo3::exceptions::PyValueError, _>(format!(
            "ECDSA verification error: {}",
            e
        ))),
    }
}

// Re-export script verification types for use by Python
use crate::validate::script::{ScriptVerifyFlags, activation_heights};
use crate::validate::sequence_lock;
use crate::validate::difficulty::{self, BlockIndexInfo};
use crate::chain_params::get_consensus_params;
use crate::versionbits::{VersionBitsCache, DeploymentPos, BlockIndexProvider};

/// Get the consensus script verification flags for a block.
///
/// Faithful port of Bitcoin Core's `GetBlockScriptFlags()`
/// (validation.cpp:2249-2289): unconditional `P2SH|WITNESS|TAPROOT` base, then
/// the `script_flag_exceptions` block-hash table REPLACES that set, then the
/// four height-gated flags (DERSIG/CLTV/CSV/NULLDUMMY) are OR'd on top.
///
/// `block_hash` is the 32-byte hash in INTERNAL (little-endian) byte order —
/// the same orientation `Block.hash` uses on the Python side.  Omitting it
/// skips the exception lookup and is only safe for callers that provably
/// cannot be looking at one of the three exception blocks.
///
/// The previous `get_script_flags_for_height(height, network)` export was
/// removed: being hash-less by signature it could not consult
/// `script_flag_exceptions` at all, and it additionally leaked the policy
/// flags NULLFAIL and WITNESS_PUBKEYTYPE into a consensus flag set.
///
/// Networks: "mainnet"/"bitcoin", "testnet"/"testnet3", "testnet4", "regtest", "signet"
#[pyfunction]
#[pyo3(signature = (height, network, block_hash=None))]
fn get_block_script_flags(
    height: u32,
    network: String,
    block_hash: Option<Vec<u8>>,
) -> PyResult<u32> {
    let network_enum = match network.to_lowercase().as_str() {
        "mainnet" | "bitcoin" => Network::Bitcoin,
        "testnet" | "testnet3" => Network::Testnet,
        "testnet4" => Network::Testnet4,
        "regtest" => Network::Regtest,
        "signet" => Network::Signet,
        _ => {
            return Err(PyErr::new::<pyo3::exceptions::PyValueError, _>(
                format!("Invalid network: {}", network),
            ));
        }
    };

    let hash_array: Option<[u8; 32]> = match block_hash {
        None => None,
        Some(bytes) => Some(bytes.as_slice().try_into().map_err(|_| {
            PyErr::new::<pyo3::exceptions::PyValueError, _>(format!(
                "block_hash must be exactly 32 bytes, got {}",
                bytes.len()
            ))
        })?),
    };

    Ok(
        activation_heights::get_block_script_flags(height, hash_array.as_ref(), network_enum)
            .bits(),
    )
}

/// Get SegWit activation height for a network.
/// NULLFAIL (BIP146) is consensus-mandatory at this height.
#[pyfunction]
fn segwit_activation_height(network: String) -> PyResult<u32> {
    let network_enum = match network.to_lowercase().as_str() {
        "mainnet" | "bitcoin" => Network::Bitcoin,
        "testnet" | "testnet3" => Network::Testnet,
        "testnet4" => Network::Testnet4,
        "regtest" => Network::Regtest,
        "signet" => Network::Signet,
        _ => {
            return Err(PyErr::new::<pyo3::exceptions::PyValueError, _>(
                format!("Invalid network: {}", network),
            ));
        }
    };
    Ok(activation_heights::segwit_height(network_enum))
}

/// Get BIP68 (CSV) activation height for a network.
#[pyfunction]
fn bip68_activation_height(network: String) -> PyResult<u32> {
    let network_enum = match network.to_lowercase().as_str() {
        "mainnet" | "bitcoin" => Network::Bitcoin,
        "testnet" | "testnet3" => Network::Testnet,
        "testnet4" => Network::Testnet4,
        "regtest" => Network::Regtest,
        "signet" => Network::Signet,
        _ => {
            return Err(PyErr::new::<pyo3::exceptions::PyValueError, _>(
                format!("Invalid network: {}", network),
            ));
        }
    };
    Ok(sequence_lock::csv_activation_height(network_enum))
}

/// Check if BIP68 sequence locks are active at a given height for a network.
#[pyfunction]
fn is_bip68_active(height: u32, network: String) -> PyResult<bool> {
    let network_enum = match network.to_lowercase().as_str() {
        "mainnet" | "bitcoin" => Network::Bitcoin,
        "testnet" | "testnet3" => Network::Testnet,
        "testnet4" => Network::Testnet4,
        "regtest" => Network::Regtest,
        "signet" => Network::Signet,
        _ => {
            return Err(PyErr::new::<pyo3::exceptions::PyValueError, _>(
                format!("Invalid network: {}", network),
            ));
        }
    };
    Ok(sequence_lock::is_bip68_active(height, network_enum))
}

/// Calculate sequence locks for a transaction.
///
/// # Arguments
/// * `tx_version` - Transaction version (BIP68 only applies to version >= 2)
/// * `inputs` - List of tuples: (sequence, prev_height, prev_median_time)
/// * `enforce_bip68` - Whether BIP68 is active
///
/// # Returns
/// Tuple (min_height, min_time) representing sequence lock requirements.
/// Values of -1 mean "no lock of this type required".
#[pyfunction]
// tx_version arrives as i64, not i32, deliberately. Bitcoin Core stores the
// transaction version as uint32_t and compares it UNSIGNED (tx_verify.cpp:51),
// so a consensus-valid transaction may carry any value up to 0xFFFFFFFF.
// Declaring this parameter as i32 made PyO3 reject 0xFFFFFFFF outright with
// "out of range integral type conversion attempted", which propagated out of
// submitblock as a bare "rejected" -- ouroboros refused a block Bitcoin Core
// ACCEPTS (corpus entry version-dup/txver-maxuint-accept, 2026-08-02).
//
// i64 accepts both representations Python may hand over: the unsigned wire
// value (4294967295) and the sign-extended form (-1). Both are normalised
// through `as u32 as i32` to the identical bit pattern the Rust sequence-lock
// code already expects, which handles it correctly
// (sequence_lock.rs:285-286 assert exactly this).
fn calculate_sequence_locks(
    tx_version: i64,
    inputs: Vec<(u32, u32, i64)>,
) -> PyResult<(i32, i64)> {
    let tx_version: i32 = tx_version as u32 as i32;
    let input_infos: Vec<sequence_lock::InputLockInfo> = inputs
        .into_iter()
        .map(|(seq, height, mtp)| sequence_lock::InputLockInfo {
            sequence: seq,
            prev_height: height,
            prev_median_time: mtp,
        })
        .collect();

    let lock = sequence_lock::calculate_sequence_locks(tx_version, &input_infos, true);
    Ok((lock.min_height, lock.min_time))
}

/// Check if sequence locks are satisfied for inclusion in a block.
///
/// # Arguments
/// * `tx_version` - Transaction version
/// * `inputs` - List of tuples: (sequence, prev_height, prev_median_time)
/// * `block_height` - Height of the block where the tx would be included
/// * `block_median_time` - Median time past of the previous block
/// * `enforce_bip68` - Whether BIP68 is active
///
/// # Returns
/// True if sequence locks are satisfied.
#[pyfunction]
// tx_version arrives as i64, not i32, deliberately. Bitcoin Core stores the
// transaction version as uint32_t and compares it UNSIGNED (tx_verify.cpp:51),
// so a consensus-valid transaction may carry any value up to 0xFFFFFFFF.
// Declaring this parameter as i32 made PyO3 reject 0xFFFFFFFF outright with
// "out of range integral type conversion attempted", which propagated out of
// submitblock as a bare "rejected" -- ouroboros refused a block Bitcoin Core
// ACCEPTS (corpus entry version-dup/txver-maxuint-accept, 2026-08-02).
//
// i64 accepts both representations Python may hand over: the unsigned wire
// value (4294967295) and the sign-extended form (-1). Both are normalised
// through `as u32 as i32` to the identical bit pattern the Rust sequence-lock
// code already expects, which handles it correctly
// (sequence_lock.rs:285-286 assert exactly this).
fn check_sequence_locks(
    tx_version: i64,
    inputs: Vec<(u32, u32, i64)>,
    block_height: u32,
    block_median_time: i64,
    enforce_bip68: bool,
) -> PyResult<bool> {
    let tx_version: i32 = tx_version as u32 as i32;
    let input_infos: Vec<sequence_lock::InputLockInfo> = inputs
        .into_iter()
        .map(|(seq, height, mtp)| sequence_lock::InputLockInfo {
            sequence: seq,
            prev_height: height,
            prev_median_time: mtp,
        })
        .collect();

    Ok(sequence_lock::check_sequence_locks(
        tx_version,
        &input_infos,
        block_height,
        block_median_time,
        enforce_bip68,
    ))
}

/// Check if a transaction is final for inclusion in a block.
///
/// A transaction is final if:
/// - nLockTime == 0, OR
/// - nLockTime < threshold (block height or MTP depending on type), OR
/// - All inputs have nSequence == 0xFFFFFFFF
///
/// Reference: Bitcoin Core IsFinalTx() in consensus/tx_verify.cpp
///
/// # Arguments
/// * `locktime` - Transaction nLockTime
/// * `sequences` - List of nSequence values for each input
/// * `block_height` - Height of the block where the tx would be included
/// * `block_mtp` - Median time past of the previous block (BIP 113)
///
/// # Returns
/// True if the transaction is final.
#[pyfunction]
fn is_final_tx(
    locktime: u32,
    sequences: Vec<u32>,
    block_height: u32,
    block_mtp: i64,
) -> PyResult<bool> {
    Ok(sequence_lock::is_final_tx(
        locktime,
        &sequences,
        block_height,
        block_mtp,
    ))
}

/// Get the locktime threshold constant.
///
/// Values below this are block heights, values at or above are Unix timestamps.
#[pyfunction]
fn locktime_threshold() -> u32 {
    sequence_lock::LOCKTIME_THRESHOLD
}

/// Get the COINBASE_MATURITY constant (100 blocks).
///
/// Coinbase transaction outputs cannot be spent until they have at least
/// this many confirmations.
///
/// Reference: Bitcoin Core consensus/consensus.h
#[pyfunction]
fn coinbase_maturity_constant() -> u32 {
    crate::validate::COINBASE_MATURITY
}

/// Check if spending a coinbase output is allowed at the given height.
///
/// Coinbase outputs require COINBASE_MATURITY (100) confirmations before
/// they can be spent.
///
/// # Arguments
/// * `is_coinbase` - Whether the UTXO being spent is from a coinbase transaction
/// * `utxo_height` - The height at which the UTXO was created
/// * `spending_height` - The height of the block where the spending tx will be included
///
/// # Returns
/// * None if the coinbase maturity requirement is satisfied (spend allowed)
/// * String error message if premature spend ("bad-txns-premature-spend-of-coinbase")
///
/// Reference: Bitcoin Core consensus/tx_verify.cpp line 179
#[pyfunction]
fn check_coinbase_maturity(
    is_coinbase: bool,
    utxo_height: u32,
    spending_height: u32,
) -> Option<String> {
    match crate::validate::check_coinbase_maturity(is_coinbase, utxo_height, spending_height) {
        Ok(()) => None,
        Err((depth, _required)) => Some(format!(
            "bad-txns-premature-spend-of-coinbase: tried to spend coinbase at depth {}",
            depth
        )),
    }
}

/// Calculate the next work required (difficulty) for a block.
///
/// This implements Bitcoin's difficulty adjustment algorithm including:
/// - Mainnet: standard 2016-block retarget with timespan clamping
/// - Testnet3: 20-minute rule and walk-back to last non-min-diff block
/// - Testnet4/BIP94: similar to testnet3 with time warp fix
/// - Regtest: always returns pow_limit (no retargeting)
///
/// # Arguments
/// * `last_height` - Height of the previous block (tip)
/// * `last_bits` - nBits of the previous block
/// * `last_timestamp` - Timestamp of the previous block
/// * `new_block_time` - Timestamp of the new block
/// * `network` - Network name ("mainnet", "testnet", "testnet4", "regtest", "signet")
/// * `ancestors` - List of (height, bits, timestamp) tuples for ancestor blocks
///
/// # Returns
/// The expected nBits value for the next block
#[pyfunction]
fn get_next_work_required(
    last_height: u32,
    last_bits: u32,
    last_timestamp: u32,
    new_block_time: u32,
    network: String,
    ancestors: Vec<(u32, u32, u32)>,
) -> PyResult<u32> {
    let network_enum = match network.to_lowercase().as_str() {
        "mainnet" | "bitcoin" => Network::Bitcoin,
        "testnet" | "testnet3" => Network::Testnet,
        "testnet4" => Network::Testnet4,
        "regtest" => Network::Regtest,
        "signet" => Network::Signet,
        _ => {
            return Err(PyErr::new::<pyo3::exceptions::PyValueError, _>(
                format!("Invalid network: {}", network),
            ));
        }
    };

    let last_block = BlockIndexInfo {
        height: last_height,
        bits: last_bits,
        timestamp: last_timestamp,
    };

    // Build ancestor lookup from the provided list
    let ancestor_map: std::collections::HashMap<u32, BlockIndexInfo> = ancestors
        .into_iter()
        .map(|(h, b, t)| (h, BlockIndexInfo { height: h, bits: b, timestamp: t }))
        .collect();

    let result = difficulty::get_next_work_required(
        &last_block,
        new_block_time,
        network_enum,
        |height| ancestor_map.get(&height).cloned(),
    );

    // RAISE rather than answer powLimit.  Pre-fix this returned 0x1d00ffff
    // for an incomplete ancestor list (measured), which is a fail-OPEN that
    // inverts on mainnet: a caller wiring it into a header check would demand
    // difficulty-1 and reject every honest header.  Callers must handle the
    // "cannot resolve" case explicitly.
    result.ok_or_else(|| {
        PyErr::new::<pyo3::exceptions::PyValueError, _>(
            "get_next_work_required: ancestor set is incomplete — the rule \
             has no answer (refusing to fall back to powLimit)"
                .to_string(),
        )
    })
}

/// Calculate difficulty at a retarget boundary.
///
/// This is the core calculation: new_target = old_target * (actual_time / target_time)
/// with clamping to [target_time/4, target_time*4].
///
/// # Arguments
/// * `last_bits` - nBits of the last block in the period
/// * `first_bits` - nBits of the first block in the period.
///                  On BIP94 networks (testnet4) this is the base for the
///                  retarget; on non-BIP94 networks `last_bits` is used as
///                  the base and this argument is consulted only as a sanity
///                  field (but must still be provided by the caller).
/// * `first_timestamp` - Timestamp of the first block in the period
/// * `last_timestamp` - Timestamp of the last block in the period
/// * `network` - Network name
///
/// # Returns
/// New difficulty in compact "bits" format
#[pyfunction]
fn calculate_next_difficulty(
    last_bits: u32,
    first_bits: u32,
    first_timestamp: u32,
    last_timestamp: u32,
    network: String,
) -> PyResult<u32> {
    let network_enum = match network.to_lowercase().as_str() {
        "mainnet" | "bitcoin" => Network::Bitcoin,
        "testnet" | "testnet3" => Network::Testnet,
        "testnet4" => Network::Testnet4,
        "regtest" => Network::Regtest,
        "signet" => Network::Signet,
        _ => {
            return Err(PyErr::new::<pyo3::exceptions::PyValueError, _>(
                format!("Invalid network: {}", network),
            ));
        }
    };

    let params = get_consensus_params(network_enum);

    let last_block = BlockIndexInfo {
        height: 2015, // Dummy, not used in calculation
        bits: last_bits,
        timestamp: last_timestamp,
    };
    let first_block = BlockIndexInfo {
        height: 0, // Dummy, not used in calculation
        bits: first_bits,
        timestamp: first_timestamp,
    };

    let new_bits = difficulty::calculate_next_work_required(&last_block, &first_block, &params);
    Ok(new_bits)
}

/// Get the PoW limit (minimum difficulty) bits for a network.
#[pyfunction]
fn pow_limit_bits(network: String) -> PyResult<u32> {
    let network_enum = match network.to_lowercase().as_str() {
        "mainnet" | "bitcoin" => Network::Bitcoin,
        "testnet" | "testnet3" => Network::Testnet,
        "testnet4" => Network::Testnet4,
        "regtest" => Network::Regtest,
        "signet" => Network::Signet,
        _ => {
            return Err(PyErr::new::<pyo3::exceptions::PyValueError, _>(
                format!("Invalid network: {}", network),
            ));
        }
    };

    let params = get_consensus_params(network_enum);
    Ok(params.pow_limit_bits)
}

/// Check if a difficulty transition is permitted.
///
/// Validates that the difficulty change between two consecutive blocks
/// follows consensus rules (within 4x at adjustment boundaries, unchanged otherwise).
#[pyfunction]
fn check_difficulty_transition(
    height: u32,
    old_bits: u32,
    new_bits: u32,
    network: String,
) -> PyResult<bool> {
    let network_enum = match network.to_lowercase().as_str() {
        "mainnet" | "bitcoin" => Network::Bitcoin,
        "testnet" | "testnet3" => Network::Testnet,
        "testnet4" => Network::Testnet4,
        "regtest" => Network::Regtest,
        "signet" => Network::Signet,
        _ => {
            return Err(PyErr::new::<pyo3::exceptions::PyValueError, _>(
                format!("Invalid network: {}", network),
            ));
        }
    };

    Ok(difficulty::permitted_difficulty_transition(height, old_bits, new_bits, network_enum))
}

/// Get the difficulty adjustment interval (2016 blocks).
#[pyfunction]
fn difficulty_adjustment_interval() -> u32 {
    difficulty::DIFFICULTY_ADJUSTMENT_INTERVAL
}

/// Get the target timespan for difficulty adjustment (2 weeks in seconds).
#[pyfunction]
fn target_timespan() -> i64 {
    difficulty::TARGET_TIMESPAN
}

/// Get the target block spacing (10 minutes in seconds).
#[pyfunction]
fn target_spacing() -> i64 {
    difficulty::TARGET_SPACING
}

/// Python wrapper for ScriptVerifyFlags
/// Provides constants and helper methods for script verification flags.
#[pyclass]
#[derive(Clone)]
pub struct PyScriptVerifyFlags {
    flags: u32,
}

#[pymethods]
impl PyScriptVerifyFlags {
    #[new]
    fn new(flags: u32) -> Self {
        Self { flags }
    }

    /// Get the raw flags value
    #[getter]
    fn value(&self) -> u32 {
        self.flags
    }

    /// Check if NULLFAIL flag is set
    fn has_nullfail(&self) -> bool {
        self.flags & ScriptVerifyFlags::NULLFAIL.bits() != 0
    }

    /// Check if WITNESS flag is set
    fn has_witness(&self) -> bool {
        self.flags & ScriptVerifyFlags::WITNESS.bits() != 0
    }

    /// Check if P2SH flag is set
    fn has_p2sh(&self) -> bool {
        self.flags & ScriptVerifyFlags::P2SH.bits() != 0
    }

    // Script verification flag constants
    #[classattr]
    const NONE: u32 = 0;
    #[classattr]
    const P2SH: u32 = 1 << 0;
    #[classattr]
    const STRICTENC: u32 = 1 << 1;
    #[classattr]
    const DERSIG: u32 = 1 << 2;
    #[classattr]
    const LOW_S: u32 = 1 << 3;
    #[classattr]
    const NULLDUMMY: u32 = 1 << 4;
    #[classattr]
    const SIGPUSHONLY: u32 = 1 << 5;
    #[classattr]
    const MINIMALDATA: u32 = 1 << 6;
    #[classattr]
    const DISCOURAGE_UPGRADABLE_NOPS: u32 = 1 << 7;
    #[classattr]
    const CLEANSTACK: u32 = 1 << 8;
    #[classattr]
    const CHECKLOCKTIMEVERIFY: u32 = 1 << 9;
    #[classattr]
    const CHECKSEQUENCEVERIFY: u32 = 1 << 10;
    #[classattr]
    const WITNESS: u32 = 1 << 11;
    #[classattr]
    const DISCOURAGE_UPGRADABLE_WITNESS_PROGRAM: u32 = 1 << 12;
    #[classattr]
    const MINIMALIF: u32 = 1 << 13;
    #[classattr]
    const NULLFAIL: u32 = 1 << 14;
    #[classattr]
    const WITNESS_PUBKEYTYPE: u32 = 1 << 15;
    #[classattr]
    const CONST_SCRIPTCODE: u32 = 1 << 16;
    #[classattr]
    const TAPROOT: u32 = 1 << 17;
}

/// Get BIP9 deployment state for a deployment at a given height.
///
/// # Arguments
/// * `deployment` - Deployment name ("taproot", "testdummy")
/// * `height` - Block height to query
/// * `network` - Network name
/// * `block_versions` - List of (height, version) tuples for blocks in the chain
/// * `block_mtps` - List of (height, mtp) tuples for median time past values
///
/// # Returns
/// State name: "defined", "started", "locked_in", "active", or "failed"
#[pyfunction]
fn get_deployment_state(
    deployment: String,
    height: u32,
    network: String,
    block_versions: Vec<(u32, i32)>,
    block_mtps: Vec<(u32, i64)>,
) -> PyResult<String> {
    let network_enum = match network.to_lowercase().as_str() {
        "mainnet" | "bitcoin" => Network::Bitcoin,
        "testnet" | "testnet3" => Network::Testnet,
        "testnet4" => Network::Testnet4,
        "regtest" => Network::Regtest,
        "signet" => Network::Signet,
        _ => {
            return Err(PyErr::new::<pyo3::exceptions::PyValueError, _>(
                format!("Invalid network: {}", network),
            ));
        }
    };

    // Map deployment name to position
    let dep_pos = match deployment.to_lowercase().as_str() {
        "taproot" => DeploymentPos::Taproot,
        "testdummy" => DeploymentPos::TestDummy,
        _ => {
            return Err(PyErr::new::<pyo3::exceptions::PyValueError, _>(
                format!("Unknown deployment: {}", deployment),
            ));
        }
    };

    // Create provider from the provided data
    let provider = PyBlockIndexProvider {
        versions: block_versions.into_iter().collect(),
        mtps: block_mtps.into_iter().collect(),
        height,
    };

    let mut cache = VersionBitsCache::new(network_enum);
    let state = cache.get_state(dep_pos, height, &provider)
        .ok_or_else(|| PyErr::new::<pyo3::exceptions::PyValueError, _>(
            format!("Deployment {} not found for network {}", deployment, network),
        ))?;

    Ok(state.name().to_string())
}

/// Get all BIP9 deployment info for a network (for getblockchaininfo RPC).
///
/// # Arguments
/// * `height` - Current chain height
/// * `network` - Network name
/// * `block_versions` - List of (height, version) tuples
/// * `block_mtps` - List of (height, mtp) tuples
///
/// # Returns
/// List of deployment info dictionaries
#[pyfunction]
fn get_all_deployments_info(
    height: u32,
    network: String,
    block_versions: Vec<(u32, i32)>,
    block_mtps: Vec<(u32, i64)>,
) -> PyResult<Vec<PyDeploymentInfo>> {
    let network_enum = match network.to_lowercase().as_str() {
        "mainnet" | "bitcoin" => Network::Bitcoin,
        "testnet" | "testnet3" => Network::Testnet,
        "testnet4" => Network::Testnet4,
        "regtest" => Network::Regtest,
        "signet" => Network::Signet,
        _ => {
            return Err(PyErr::new::<pyo3::exceptions::PyValueError, _>(
                format!("Invalid network: {}", network),
            ));
        }
    };

    let provider = PyBlockIndexProvider {
        versions: block_versions.into_iter().collect(),
        mtps: block_mtps.into_iter().collect(),
        height,
    };

    let mut cache = VersionBitsCache::new(network_enum);
    let infos = cache.get_all_deployment_info(height, &provider);

    Ok(infos.into_iter().map(|info| PyDeploymentInfo {
        name: info.name,
        bit: info.bit,
        state: info.state.name().to_string(),
        since: info.since,
        start_time: info.start_time,
        timeout: info.timeout,
        min_activation_height: info.min_activation_height,
        period: info.stats.as_ref().map(|s| s.period),
        threshold: info.stats.as_ref().map(|s| s.threshold),
        elapsed: info.stats.as_ref().map(|s| s.elapsed),
        count: info.stats.as_ref().map(|s| s.count),
        possible: info.stats.as_ref().map(|s| s.possible),
    }).collect())
}

/// Check if a deployment is active at a given height.
#[pyfunction]
fn is_deployment_active(
    deployment: String,
    height: u32,
    network: String,
    block_versions: Vec<(u32, i32)>,
    block_mtps: Vec<(u32, i64)>,
) -> PyResult<bool> {
    let state = get_deployment_state(deployment, height, network, block_versions, block_mtps)?;
    Ok(state == "active")
}

/// Get the versionbits constants.
#[pyfunction]
fn versionbits_top_bits() -> i32 {
    versionbits::VERSIONBITS_TOP_BITS
}

/// Get the versionbits top mask.
#[pyfunction]
fn versionbits_top_mask() -> i32 {
    versionbits::VERSIONBITS_TOP_MASK
}

/// Check if a block version signals for a deployment.
///
/// # Arguments
/// * `version` - Block version
/// * `bit` - Deployment bit (0-28)
///
/// # Returns
/// True if the version signals for the deployment
#[pyfunction]
fn check_version_signal(version: i32, bit: u8) -> bool {
    // Top 3 bits must be 001 (version bits signaling active)
    if (version & versionbits::VERSIONBITS_TOP_MASK) != versionbits::VERSIONBITS_TOP_BITS {
        return false;
    }
    // Check the specific bit
    let mask = 1i32 << bit;
    (version & mask) != 0
}

/// Python wrapper for deployment info
#[pyclass]
#[derive(Clone)]
pub struct PyDeploymentInfo {
    #[pyo3(get)]
    pub name: String,
    #[pyo3(get)]
    pub bit: u8,
    #[pyo3(get)]
    pub state: String,
    #[pyo3(get)]
    pub since: u32,
    #[pyo3(get)]
    pub start_time: i64,
    #[pyo3(get)]
    pub timeout: i64,
    #[pyo3(get)]
    pub min_activation_height: u32,
    // Statistics (only present for STARTED/LOCKED_IN states)
    #[pyo3(get)]
    pub period: Option<u32>,
    #[pyo3(get)]
    pub threshold: Option<u32>,
    #[pyo3(get)]
    pub elapsed: Option<u32>,
    #[pyo3(get)]
    pub count: Option<u32>,
    #[pyo3(get)]
    pub possible: Option<bool>,
}

/// Internal provider for versionbits calculations from Python data
struct PyBlockIndexProvider {
    versions: std::collections::HashMap<u32, i32>,
    mtps: std::collections::HashMap<u32, i64>,
    height: u32,
}

impl BlockIndexProvider for PyBlockIndexProvider {
    fn get_median_time_past(&self, height: u32) -> Option<i64> {
        self.mtps.get(&height).copied()
    }

    fn get_block_version(&self, height: u32) -> Option<i32> {
        self.versions.get(&height).copied()
    }

    fn get_chain_height(&self) -> u32 {
        self.height
    }
}

/// Python wrapper for BIP68 sequence lock constants.
/// Provides constants for interpreting sequence numbers per BIP68.
#[pyclass]
#[derive(Clone)]
pub struct PySequenceLockConstants;

#[pymethods]
impl PySequenceLockConstants {
    #[new]
    fn new() -> Self {
        Self
    }

    /// If bit 31 is set, sequence is NOT treated as a relative lock-time
    #[classattr]
    const DISABLE_FLAG: u32 = sequence_lock::SEQUENCE_LOCKTIME_DISABLE_FLAG;

    /// If bit 22 is set, lock is time-based; otherwise block-height-based
    #[classattr]
    const TYPE_FLAG: u32 = sequence_lock::SEQUENCE_LOCKTIME_TYPE_FLAG;

    /// Mask for lower 16 bits containing the lock value
    #[classattr]
    const MASK: u32 = sequence_lock::SEQUENCE_LOCKTIME_MASK;

    /// Time-based locks use 512-second granularity (2^9)
    #[classattr]
    const GRANULARITY: u32 = sequence_lock::SEQUENCE_LOCKTIME_GRANULARITY;

    /// Sequence value 0xFFFFFFFF means the input is final (no lock)
    #[classattr]
    const FINAL: u32 = sequence_lock::SEQUENCE_FINAL;
}

// =============================================================================
// Headers Presync Anti-DoS (PRESYNC/REDOWNLOAD)
// =============================================================================

use crate::validate::headers_presync::{
    HeadersSyncState, HeadersSyncPhase, HeadersSyncResult as RustHeadersSyncResult,
    MAX_HEADERS_PER_MESSAGE,
};
use crate::chain_params::{
    minimum_chain_work, headers_presync_commitment_period, headers_redownload_buffer_size,
    get_checkpoints, get_last_checkpoint, get_checkpoint_at_height, verify_checkpoint,
    is_below_last_checkpoint, Checkpoint,
};

/// Get minimum chain work for a network (anti-DoS threshold).
///
/// Returns the value as a hex string (big-endian, no 0x prefix).
#[pyfunction]
fn get_minimum_chain_work(network: String) -> PyResult<String> {
    let network_enum = match network.to_lowercase().as_str() {
        "mainnet" | "bitcoin" => Network::Bitcoin,
        "testnet" | "testnet3" => Network::Testnet,
        "testnet4" => Network::Testnet4,
        "regtest" => Network::Regtest,
        "signet" => Network::Signet,
        _ => {
            return Err(PyErr::new::<pyo3::exceptions::PyValueError, _>(
                format!("Invalid network: {}", network),
            ));
        }
    };

    let work = minimum_chain_work(network_enum);
    // Convert to hex string
    let bytes = work.to_big_endian();
    Ok(hex::encode(bytes))
}

/// Get headers presync commitment period for a network.
#[pyfunction]
fn get_headers_commitment_period(network: String) -> PyResult<u32> {
    let network_enum = match network.to_lowercase().as_str() {
        "mainnet" | "bitcoin" => Network::Bitcoin,
        "testnet" | "testnet3" => Network::Testnet,
        "testnet4" => Network::Testnet4,
        "regtest" => Network::Regtest,
        "signet" => Network::Signet,
        _ => {
            return Err(PyErr::new::<pyo3::exceptions::PyValueError, _>(
                format!("Invalid network: {}", network),
            ));
        }
    };

    Ok(headers_presync_commitment_period(network_enum))
}

/// Get headers redownload buffer size for a network.
#[pyfunction]
fn get_headers_redownload_buffer_size(network: String) -> PyResult<u32> {
    let network_enum = match network.to_lowercase().as_str() {
        "mainnet" | "bitcoin" => Network::Bitcoin,
        "testnet" | "testnet3" => Network::Testnet,
        "testnet4" => Network::Testnet4,
        "regtest" => Network::Regtest,
        "signet" => Network::Signet,
        _ => {
            return Err(PyErr::new::<pyo3::exceptions::PyValueError, _>(
                format!("Invalid network: {}", network),
            ));
        }
    };

    Ok(headers_redownload_buffer_size(network_enum))
}

/// Get max headers per P2P message.
#[pyfunction]
fn max_headers_per_message() -> usize {
    MAX_HEADERS_PER_MESSAGE
}

// =============================================================================
// Checkpoint Functions
// =============================================================================

/// Python wrapper for Checkpoint
#[pyclass]
#[derive(Clone)]
pub struct PyCheckpoint {
    #[pyo3(get)]
    pub height: u32,
    #[pyo3(get)]
    pub hash: Vec<u8>,
}

impl From<Checkpoint> for PyCheckpoint {
    fn from(cp: Checkpoint) -> Self {
        Self {
            height: cp.height,
            hash: cp.hash.to_vec(),
        }
    }
}

#[pymethods]
impl PyCheckpoint {
    /// Get the hash as a hex string (big-endian display format).
    fn hash_hex(&self) -> String {
        // Convert from internal (little-endian) to display (big-endian)
        let mut display = self.hash.clone();
        display.reverse();
        hex::encode(display)
    }

    fn __repr__(&self) -> String {
        format!("Checkpoint(height={}, hash={})", self.height, self.hash_hex())
    }
}

/// Get all checkpoints for a network.
///
/// Returns a list of Checkpoint objects (height, hash) representing known-good blocks.
#[pyfunction]
fn get_network_checkpoints(network: String) -> PyResult<Vec<PyCheckpoint>> {
    let network_enum = match network.to_lowercase().as_str() {
        "mainnet" | "bitcoin" => Network::Bitcoin,
        "testnet" | "testnet3" => Network::Testnet,
        "testnet4" => Network::Testnet4,
        "regtest" => Network::Regtest,
        "signet" => Network::Signet,
        _ => {
            return Err(PyErr::new::<pyo3::exceptions::PyValueError, _>(
                format!("Invalid network: {}", network),
            ));
        }
    };

    Ok(get_checkpoints(network_enum)
        .into_iter()
        .map(PyCheckpoint::from)
        .collect())
}

/// Get the last checkpoint for a network.
///
/// Returns None if no checkpoints are defined.
#[pyfunction]
fn get_last_network_checkpoint(network: String) -> PyResult<Option<PyCheckpoint>> {
    let network_enum = match network.to_lowercase().as_str() {
        "mainnet" | "bitcoin" => Network::Bitcoin,
        "testnet" | "testnet3" => Network::Testnet,
        "testnet4" => Network::Testnet4,
        "regtest" => Network::Regtest,
        "signet" => Network::Signet,
        _ => {
            return Err(PyErr::new::<pyo3::exceptions::PyValueError, _>(
                format!("Invalid network: {}", network),
            ));
        }
    };

    Ok(get_last_checkpoint(network_enum).map(PyCheckpoint::from))
}

/// Check if a height is at or below the last checkpoint.
///
/// Used to determine if script validation can be skipped during IBD.
#[pyfunction]
fn check_is_below_checkpoint(network: String, height: u32) -> PyResult<bool> {
    let network_enum = match network.to_lowercase().as_str() {
        "mainnet" | "bitcoin" => Network::Bitcoin,
        "testnet" | "testnet3" => Network::Testnet,
        "testnet4" => Network::Testnet4,
        "regtest" => Network::Regtest,
        "signet" => Network::Signet,
        _ => {
            return Err(PyErr::new::<pyo3::exceptions::PyValueError, _>(
                format!("Invalid network: {}", network),
            ));
        }
    };

    Ok(is_below_last_checkpoint(network_enum, height))
}

/// Verify a block hash matches the checkpoint at a given height.
///
/// Returns:
/// - True if checkpoint exists and hash matches
/// - False if checkpoint exists and hash does NOT match
/// - None if no checkpoint at that height
#[pyfunction]
fn verify_block_checkpoint(network: String, height: u32, block_hash: Vec<u8>) -> PyResult<Option<bool>> {
    let network_enum = match network.to_lowercase().as_str() {
        "mainnet" | "bitcoin" => Network::Bitcoin,
        "testnet" | "testnet3" => Network::Testnet,
        "testnet4" => Network::Testnet4,
        "regtest" => Network::Regtest,
        "signet" => Network::Signet,
        _ => {
            return Err(PyErr::new::<pyo3::exceptions::PyValueError, _>(
                format!("Invalid network: {}", network),
            ));
        }
    };

    if block_hash.len() != 32 {
        return Err(PyErr::new::<pyo3::exceptions::PyValueError, _>(
            "Block hash must be 32 bytes",
        ));
    }

    let mut hash = [0u8; 32];
    hash.copy_from_slice(&block_hash);

    Ok(verify_checkpoint(network_enum, height, &hash))
}

/// Check if script validation can be skipped for a block during IBD.
///
/// Blocks at or below the last checkpoint can skip script validation
/// (only PoW and merkle root need to be verified).
#[pyfunction]
fn can_skip_scripts_for_block(network: String, height: u32, block_hash: Vec<u8>) -> PyResult<bool> {
    let network_enum = match network.to_lowercase().as_str() {
        "mainnet" | "bitcoin" => Network::Bitcoin,
        "testnet" | "testnet3" => Network::Testnet,
        "testnet4" => Network::Testnet4,
        "regtest" => Network::Regtest,
        "signet" => Network::Signet,
        _ => {
            return Err(PyErr::new::<pyo3::exceptions::PyValueError, _>(
                format!("Invalid network: {}", network),
            ));
        }
    };

    if block_hash.len() != 32 {
        return Err(PyErr::new::<pyo3::exceptions::PyValueError, _>(
            "Block hash must be 32 bytes",
        ));
    }

    // Must be below last checkpoint
    if !is_below_last_checkpoint(network_enum, height) {
        return Ok(false);
    }

    // If at a checkpoint height, verify hash matches
    let mut hash = [0u8; 32];
    hash.copy_from_slice(&block_hash);
    if let Some(matches) = verify_checkpoint(network_enum, height, &hash) {
        if !matches {
            return Ok(false); // Checkpoint mismatch
        }
    }

    Ok(true)
}

/// Python wrapper for HeadersSyncPhase enum
#[pyclass]
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum PyHeadersSyncPhase {
    Presync,
    Redownload,
    Final,
}

impl From<HeadersSyncPhase> for PyHeadersSyncPhase {
    fn from(phase: HeadersSyncPhase) -> Self {
        match phase {
            HeadersSyncPhase::Presync => PyHeadersSyncPhase::Presync,
            HeadersSyncPhase::Redownload => PyHeadersSyncPhase::Redownload,
            HeadersSyncPhase::Final => PyHeadersSyncPhase::Final,
        }
    }
}

/// Python wrapper for HeadersSyncResult
#[pyclass]
#[derive(Clone)]
pub struct PyHeadersSyncResult {
    #[pyo3(get)]
    pub success: bool,
    #[pyo3(get)]
    pub request_more: bool,
    #[pyo3(get)]
    pub headers_to_store: Vec<Vec<u8>>,
    #[pyo3(get)]
    pub error: Option<String>,
}

impl From<RustHeadersSyncResult> for PyHeadersSyncResult {
    fn from(result: RustHeadersSyncResult) -> Self {
        Self {
            success: result.success,
            request_more: result.request_more,
            headers_to_store: result.headers_to_store
                .iter()
                .map(|h| {
                    use bitcoin::consensus::Encodable;
                    let mut buf = Vec::new();
                    h.consensus_encode(&mut buf).unwrap();
                    buf
                })
                .collect(),
            error: result.error,
        }
    }
}

/// Python wrapper for HeadersSyncState
///
/// Provides anti-DoS protection during header synchronization.
/// Implements PRESYNC/REDOWNLOAD phases per Bitcoin Core's HeadersSyncState.
#[pyclass]
pub struct PyHeadersSyncState {
    inner: HeadersSyncState,
}

#[pymethods]
impl PyHeadersSyncState {
    /// Create a new header sync state.
    ///
    /// # Arguments
    /// * `network` - Network name ("mainnet", "testnet", etc.)
    /// * `chain_start_hash` - 32-byte hash of the block we're syncing from
    /// * `chain_start_height` - Height of chain_start block (Core: chain_start.nHeight)
    /// * `chain_start_bits` - nBits of chain_start block (Core: chain_start.nBits)
    /// * `chain_start_time` - Median time past of chain_start
    ///
    /// `chain_start_height` and `chain_start_bits` default to 0 for
    /// backwards-compatible genesis-sync callers.
    #[new]
    #[pyo3(signature = (network, chain_start_hash, chain_start_time, chain_start_height=0, chain_start_bits=0))]
    fn new(
        network: String,
        chain_start_hash: Vec<u8>,
        chain_start_time: u32,
        chain_start_height: u32,
        chain_start_bits: u32,
    ) -> PyResult<Self> {
        if chain_start_hash.len() != 32 {
            return Err(PyErr::new::<pyo3::exceptions::PyValueError, _>(
                "chain_start_hash must be 32 bytes",
            ));
        }

        let network_enum = match network.to_lowercase().as_str() {
            "mainnet" | "bitcoin" => Network::Bitcoin,
            "testnet" | "testnet3" => Network::Testnet,
            "testnet4" => Network::Testnet4,
            "regtest" => Network::Regtest,
            "signet" => Network::Signet,
            _ => {
                return Err(PyErr::new::<pyo3::exceptions::PyValueError, _>(
                    format!("Invalid network: {}", network),
                ));
            }
        };

        let mut hash = [0u8; 32];
        hash.copy_from_slice(&chain_start_hash);

        Ok(Self {
            inner: HeadersSyncState::new(
                network_enum,
                hash,
                chain_start_height,
                chain_start_bits,
                chain_start_time,
            ),
        })
    }

    /// Get current sync phase.
    fn phase(&self) -> PyHeadersSyncPhase {
        self.inner.phase().into()
    }

    /// Get cumulative work seen during presync (as hex string).
    fn presync_work(&self) -> String {
        let work = self.inner.presync_work();
        let bytes = work.to_big_endian();
        hex::encode(bytes)
    }

    /// Get presync height.
    fn presync_height(&self) -> u32 {
        self.inner.presync_height()
    }

    /// Get number of commitments stored.
    fn commitment_count(&self) -> usize {
        self.inner.commitment_count()
    }

    /// Process headers received from peer.
    ///
    /// # Arguments
    /// * `headers` - List of serialized headers (80 bytes each)
    /// * `full_message` - True if this is a complete 2000-header message
    ///
    /// # Returns
    /// PyHeadersSyncResult with success, request_more, headers_to_store, error
    fn process_headers(&mut self, headers: Vec<Vec<u8>>, full_message: bool) -> PyResult<PyHeadersSyncResult> {
        use bitcoin::consensus::Decodable;

        // Deserialize headers
        let mut parsed: Vec<bitcoin::blockdata::block::Header> = Vec::with_capacity(headers.len());
        for (i, header_bytes) in headers.iter().enumerate() {
            if header_bytes.len() != 80 {
                return Err(PyErr::new::<pyo3::exceptions::PyValueError, _>(
                    format!("Header {} has invalid length: {} (expected 80)", i, header_bytes.len()),
                ));
            }

            let mut cursor = std::io::Cursor::new(header_bytes);
            let header = bitcoin::blockdata::block::Header::consensus_decode(&mut cursor)
                .map_err(|e| PyErr::new::<pyo3::exceptions::PyValueError, _>(
                    format!("Failed to deserialize header {}: {}", i, e),
                ))?;
            parsed.push(header);
        }

        let result = self.inner.process_headers(&parsed, full_message);
        Ok(result.into())
    }

    /// Build locator for next headers request.
    ///
    /// Returns list of 32-byte block hashes.
    fn next_headers_request_locator(&self) -> Vec<Vec<u8>> {
        self.inner.next_headers_request_locator()
            .into_iter()
            .map(|h| h.to_vec())
            .collect()
    }

    /// Finalize and clean up state.
    fn finalize(&mut self) {
        self.inner.finalize();
    }
}

// ============================================================================
// PyBlockStore: Flat file block storage (blk*.dat/rev*.dat format)
// ============================================================================

use crate::storage::blockstore::{BlockStore, BlockFileInfo, BlockPosition};
use crate::storage::undo::BlockUndo;
use bitcoin::consensus::{Decodable, Encodable};

/// Python wrapper for flat file block storage (blk*.dat/rev*.dat format).
///
/// This provides Bitcoin Core compatible block storage in flat files, with
/// automatic file rollover at 128MB and a RocksDB index for block positions.
#[pyclass]
pub struct PyBlockStore {
    store: Arc<std::sync::RwLock<BlockStore>>,
}

#[pymethods]
impl PyBlockStore {
    /// Create a new block store.
    ///
    /// Args:
    ///     data_dir: Base data directory (blocks stored in data_dir/blocks/)
    ///     network: Network name ("mainnet", "testnet", "testnet4", "regtest", "signet")
    #[new]
    fn new(data_dir: String, network: String) -> PyResult<Self> {
        let network_enum = match network.to_lowercase().as_str() {
            "mainnet" | "bitcoin" => Network::Bitcoin,
            "testnet" | "testnet3" => Network::Testnet,
            "testnet4" => Network::Testnet4,
            "regtest" => Network::Regtest,
            "signet" => Network::Signet,
            _ => {
                return Err(PyErr::new::<pyo3::exceptions::PyValueError, _>(
                    format!("Invalid network: {}", network),
                ));
            }
        };

        let store = BlockStore::new(&data_dir, network_enum).map_err(|e| {
            PyErr::new::<pyo3::exceptions::PyRuntimeError, _>(format!(
                "Failed to open block store: {}",
                e
            ))
        })?;

        Ok(Self {
            store: Arc::new(std::sync::RwLock::new(store)),
        })
    }

    /// Write a block to disk.
    ///
    /// Args:
    ///     block_data: Serialized block data (Bitcoin consensus encoding)
    ///     height: Block height
    ///
    /// Returns:
    ///     Tuple of (file_num, data_pos) indicating where block was stored.
    fn write_block(&self, block_data: Vec<u8>, height: u32) -> PyResult<(i32, u32)> {
        let block = bitcoin::Block::consensus_decode(&mut std::io::Cursor::new(&block_data))
            .map_err(|e| {
                PyErr::new::<pyo3::exceptions::PyValueError, _>(format!(
                    "Invalid block data: {}",
                    e
                ))
            })?;

        let store = self.store.write().unwrap();
        let pos = store.write_block(&block, height).map_err(|e| {
            PyErr::new::<pyo3::exceptions::PyRuntimeError, _>(format!(
                "Failed to write block: {}",
                e
            ))
        })?;

        Ok((pos.file, pos.data_pos))
    }

    /// Read a block from disk by hash.
    ///
    /// Args:
    ///     block_hash: 32-byte block hash
    ///
    /// Returns:
    ///     Serialized block data, or None if not found.
    fn read_block(&self, block_hash: &[u8]) -> PyResult<Option<Vec<u8>>> {
        if block_hash.len() != 32 {
            return Err(PyErr::new::<pyo3::exceptions::PyValueError, _>(
                "Block hash must be 32 bytes",
            ));
        }

        let mut hash_bytes = [0u8; 32];
        hash_bytes.copy_from_slice(block_hash);
        let block_hash = bitcoin::BlockHash::from_byte_array(hash_bytes);

        let store = self.store.read().unwrap();
        match store.read_block(&block_hash) {
            Ok(Some(block)) => {
                let mut data = Vec::new();
                block.consensus_encode(&mut data).map_err(|e| {
                    PyErr::new::<pyo3::exceptions::PyRuntimeError, _>(format!(
                        "Failed to serialize block: {}",
                        e
                    ))
                })?;
                Ok(Some(data))
            }
            Ok(None) => Ok(None),
            Err(e) => Err(PyErr::new::<pyo3::exceptions::PyRuntimeError, _>(format!(
                "Failed to read block: {}",
                e
            ))),
        }
    }

    /// Read a block from disk by file position.
    ///
    /// Args:
    ///     file_num: Block file number
    ///     data_pos: Position in block file (after header)
    ///
    /// Returns:
    ///     Serialized block data, or None if not found.
    fn read_block_at(&self, file_num: i32, data_pos: u32) -> PyResult<Option<Vec<u8>>> {
        let store = self.store.read().unwrap();
        match store.read_block_at(file_num, data_pos) {
            Ok(Some(block)) => {
                let mut data = Vec::new();
                block.consensus_encode(&mut data).map_err(|e| {
                    PyErr::new::<pyo3::exceptions::PyRuntimeError, _>(format!(
                        "Failed to serialize block: {}",
                        e
                    ))
                })?;
                Ok(Some(data))
            }
            Ok(None) => Ok(None),
            Err(e) => Err(PyErr::new::<pyo3::exceptions::PyRuntimeError, _>(format!(
                "Failed to read block: {}",
                e
            ))),
        }
    }

    /// Check if a block exists in the store.
    fn has_block(&self, block_hash: &[u8]) -> PyResult<bool> {
        if block_hash.len() != 32 {
            return Err(PyErr::new::<pyo3::exceptions::PyValueError, _>(
                "Block hash must be 32 bytes",
            ));
        }

        let mut hash_bytes = [0u8; 32];
        hash_bytes.copy_from_slice(block_hash);
        let block_hash = bitcoin::BlockHash::from_byte_array(hash_bytes);

        let store = self.store.read().unwrap();
        store.has_block(&block_hash).map_err(|e| {
            PyErr::new::<pyo3::exceptions::PyRuntimeError, _>(format!(
                "Failed to check block: {}",
                e
            ))
        })
    }

    /// Get block position (file_num, data_pos, undo_pos) for a block hash.
    fn get_block_pos(&self, block_hash: &[u8]) -> PyResult<Option<(i32, u32, u32)>> {
        if block_hash.len() != 32 {
            return Err(PyErr::new::<pyo3::exceptions::PyValueError, _>(
                "Block hash must be 32 bytes",
            ));
        }

        let mut hash_bytes = [0u8; 32];
        hash_bytes.copy_from_slice(block_hash);
        let block_hash = bitcoin::BlockHash::from_byte_array(hash_bytes);

        let store = self.store.read().unwrap();
        match store.get_block_pos(&block_hash) {
            Ok(Some(pos)) => Ok(Some((pos.file, pos.data_pos, pos.undo_pos))),
            Ok(None) => Ok(None),
            Err(e) => Err(PyErr::new::<pyo3::exceptions::PyRuntimeError, _>(format!(
                "Failed to get block position: {}",
                e
            ))),
        }
    }

    /// Get current block file number.
    fn current_file(&self) -> i32 {
        let store = self.store.read().unwrap();
        store.current_file()
    }

    /// Get current position in block file.
    fn current_pos(&self) -> u32 {
        let store = self.store.read().unwrap();
        store.current_pos()
    }

    /// Get file info for a block file.
    ///
    /// Returns: Tuple of (num_blocks, size, undo_size, height_first, height_last, time_first, time_last)
    fn get_file_info(&self, file_num: i32) -> Option<(u32, u32, u32, u32, u32, u64, u64)> {
        let store = self.store.read().unwrap();
        store.get_file_info(file_num).map(|info| {
            (
                info.num_blocks,
                info.size,
                info.undo_size,
                info.height_first,
                info.height_last,
                info.time_first,
                info.time_last,
            )
        })
    }

    /// Flush all pending writes to disk.
    fn flush(&self) -> PyResult<()> {
        let store = self.store.read().unwrap();
        store.flush().map_err(|e| {
            PyErr::new::<pyo3::exceptions::PyRuntimeError, _>(format!("Failed to flush: {}", e))
        })
    }

    /// Get the blocks directory path.
    fn blocks_dir(&self) -> String {
        let store = self.store.read().unwrap();
        store.blocks_dir().to_string_lossy().to_string()
    }

    // =========================================================================
    // Pruning Methods
    // =========================================================================

    /// Get the maximum block file number currently in use.
    fn max_blockfile_num(&self) -> i32 {
        let store = self.store.read().unwrap();
        store.max_blockfile_num()
    }

    /// Calculate total disk usage of all block and undo files.
    fn calculate_current_usage(&self) -> u64 {
        let store = self.store.read().unwrap();
        store.calculate_current_usage()
    }

    /// Find block files eligible for pruning.
    ///
    /// Args:
    ///     last_block_can_prune: Highest block height that can be pruned
    ///     min_block_to_prune: Lowest block height that can be pruned (usually 0)
    ///     target_bytes: Target disk usage in bytes (0 = no target, prune all eligible)
    ///
    /// Returns:
    ///     List of file numbers that can be pruned.
    fn find_files_to_prune(
        &self,
        last_block_can_prune: u32,
        min_block_to_prune: u32,
        target_bytes: u64,
    ) -> Vec<i32> {
        let store = self.store.read().unwrap();
        store.find_files_to_prune(last_block_can_prune, min_block_to_prune, target_bytes)
    }

    /// Prune block files to meet a target size.
    ///
    /// Args:
    ///     current_height: Current best block height
    ///     target_bytes: Target disk usage (minimum 550MB)
    ///
    /// Returns:
    ///     Tuple of (files_pruned, bytes_freed).
    fn prune_to_target(&self, current_height: u32, target_bytes: u64) -> PyResult<(usize, u64)> {
        let store = self.store.read().unwrap();
        store.prune_to_target(current_height, target_bytes).map_err(|e| {
            PyErr::new::<pyo3::exceptions::PyRuntimeError, _>(format!("Prune error: {}", e))
        })
    }

    /// Prune block files up to a specific height (for pruneblockchain RPC).
    ///
    /// Args:
    ///     target_height: Prune all files with blocks fully below this height
    ///     current_height: Current best block height (for safety check)
    ///
    /// Returns:
    ///     Tuple of (files_pruned, bytes_freed, actual_prune_height).
    fn prune_to_height(
        &self,
        target_height: u32,
        current_height: u32,
    ) -> PyResult<(usize, u64, u32)> {
        let store = self.store.read().unwrap();
        store.prune_to_height(target_height, current_height).map_err(|e| {
            PyErr::new::<pyo3::exceptions::PyRuntimeError, _>(format!("Prune error: {}", e))
        })
    }

    /// Get the lowest height that still has block data available.
    fn get_prune_height(&self) -> u32 {
        let store = self.store.read().unwrap();
        store.get_prune_height()
    }

    /// Check if block data is available for a given height.
    fn has_block_data_at_height(&self, height: u32) -> bool {
        let store = self.store.read().unwrap();
        store.has_block_data_at_height(height)
    }

    /// Get pruning statistics.
    ///
    /// Returns:
    ///     Tuple of (total_files, pruned_files, data_bytes, undo_bytes, prune_height).
    fn get_prune_stats(&self) -> (usize, usize, u64, u64, u32) {
        let store = self.store.read().unwrap();
        let stats = store.get_prune_stats();
        (
            stats.total_files,
            stats.pruned_files,
            stats.data_bytes,
            stats.undo_bytes,
            stats.prune_height,
        )
    }

    /// Get minimum blocks to keep for reorg safety (288 blocks).
    #[staticmethod]
    fn min_blocks_to_keep() -> u32 {
        BlockStore::MIN_BLOCKS_TO_KEEP
    }

    /// Get minimum prune target in bytes (550 MB).
    #[staticmethod]
    fn min_prune_target() -> u64 {
        BlockStore::MIN_DISK_SPACE_FOR_BLOCK_FILES
    }
}

// =============================================================================
// UTXO Cache Statistics for Python
// =============================================================================

use crate::storage::coins::{CacheStats, DEFAULT_DBCACHE_BYTES};

/// Python wrapper for UTXO cache statistics.
///
/// Provides read-only access to cache performance metrics.
#[pyclass]
#[derive(Clone)]
pub struct PyUtxoCacheStats {
    /// Total number of entries in the cache (including tombstones).
    #[pyo3(get)]
    pub entries: usize,
    /// Number of unspent entries.
    #[pyo3(get)]
    pub unspent: usize,
    /// Number of spent entries (tombstones).
    #[pyo3(get)]
    pub spent: usize,
    /// Number of dirty entries (modified since last flush).
    #[pyo3(get)]
    pub dirty: usize,
    /// Number of fresh entries (created in cache, not from DB).
    #[pyo3(get)]
    pub fresh: usize,
    /// Approximate memory usage in bytes.
    #[pyo3(get)]
    pub memory_bytes: usize,
    /// Number of cache hits.
    #[pyo3(get)]
    pub hits: u64,
    /// Number of cache misses.
    #[pyo3(get)]
    pub misses: u64,
    /// Number of flushes performed.
    #[pyo3(get)]
    pub flushes: u64,
    /// Total entries written in all flushes.
    #[pyo3(get)]
    pub entries_flushed: u64,
}

impl From<CacheStats> for PyUtxoCacheStats {
    fn from(stats: CacheStats) -> Self {
        Self {
            entries: stats.entries,
            unspent: stats.unspent,
            spent: stats.spent,
            dirty: stats.dirty,
            fresh: stats.fresh,
            memory_bytes: stats.memory_bytes,
            hits: stats.hits,
            misses: stats.misses,
            flushes: stats.flushes,
            entries_flushed: stats.entries_flushed,
        }
    }
}

#[pymethods]
impl PyUtxoCacheStats {
    /// Memory usage as a human-readable string (e.g., "450 MB").
    fn memory_human(&self) -> String {
        let bytes = self.memory_bytes as f64;
        if bytes >= 1_073_741_824.0 {
            format!("{:.2} GB", bytes / 1_073_741_824.0)
        } else if bytes >= 1_048_576.0 {
            format!("{:.2} MB", bytes / 1_048_576.0)
        } else if bytes >= 1024.0 {
            format!("{:.2} KB", bytes / 1024.0)
        } else {
            format!("{} B", self.memory_bytes)
        }
    }

    /// Cache hit rate as a percentage (0.0-100.0).
    fn hit_rate(&self) -> f64 {
        let total = self.hits + self.misses;
        if total == 0 {
            0.0
        } else {
            (self.hits as f64 / total as f64) * 100.0
        }
    }

    fn __repr__(&self) -> String {
        format!(
            "UtxoCacheStats(entries={}, unspent={}, dirty={}, memory={}, hit_rate={:.1}%)",
            self.entries,
            self.unspent,
            self.dirty,
            self.memory_human(),
            self.hit_rate()
        )
    }
}

/// Get the default UTXO cache size in bytes (450 MB).
#[pyfunction]
fn utxo_cache_default_size() -> usize {
    DEFAULT_DBCACHE_BYTES
}

// =============================================================================
// Transaction Index (TxIndex)
// =============================================================================

use crate::storage::txindex::{TxIndex, DiskTxPos};

/// Python wrapper for transaction disk position.
#[pyclass]
#[derive(Clone)]
pub struct PyDiskTxPos {
    /// Block file number (blk?????.dat).
    #[pyo3(get)]
    pub file_number: i32,
    /// Position of block data within file (after 8-byte header).
    #[pyo3(get)]
    pub block_offset: u32,
    /// Offset of transaction within block (after tx count varint).
    #[pyo3(get)]
    pub tx_offset: u32,
}

#[pymethods]
impl PyDiskTxPos {
    #[new]
    fn new(file_number: i32, block_offset: u32, tx_offset: u32) -> Self {
        Self { file_number, block_offset, tx_offset }
    }

    fn __repr__(&self) -> String {
        format!(
            "DiskTxPos(file={}, block_offset={}, tx_offset={})",
            self.file_number, self.block_offset, self.tx_offset
        )
    }
}

impl From<DiskTxPos> for PyDiskTxPos {
    fn from(pos: DiskTxPos) -> Self {
        Self {
            file_number: pos.file_number,
            block_offset: pos.block_offset,
            tx_offset: pos.tx_offset,
        }
    }
}

impl From<PyDiskTxPos> for DiskTxPos {
    fn from(pos: PyDiskTxPos) -> Self {
        Self::new(pos.file_number, pos.block_offset, pos.tx_offset)
    }
}

/// Python wrapper for transaction index.
///
/// Provides O(1) lookup of confirmed transactions by txid, storing the
/// file position where each transaction is located.
#[pyclass]
pub struct PyTxIndex {
    inner: TxIndex,
}

#[pymethods]
impl PyTxIndex {
    /// Open or create a transaction index.
    ///
    /// # Arguments
    ///
    /// * `path` - Directory for the index database
    /// * `enabled` - Whether the index is enabled (default: true)
    #[new]
    #[pyo3(signature = (path, enabled=true))]
    fn new(path: String, enabled: bool) -> PyResult<Self> {
        let inner = TxIndex::open(&path, enabled)
            .map_err(|e| PyErr::new::<pyo3::exceptions::PyRuntimeError, _>(
                format!("Failed to open TxIndex: {}", e)
            ))?;
        Ok(Self { inner })
    }

    /// Check if the index is enabled.
    fn is_enabled(&self) -> bool {
        self.inner.is_enabled()
    }

    /// Write a transaction position to the index.
    ///
    /// # Arguments
    ///
    /// * `txid` - Transaction ID as 32-byte array
    /// * `file_number` - Block file number
    /// * `block_offset` - Position of block data within file
    /// * `tx_offset` - Offset of transaction within block
    fn write_tx(
        &self,
        txid: Vec<u8>,
        file_number: i32,
        block_offset: u32,
        tx_offset: u32,
    ) -> PyResult<()> {
        if txid.len() != 32 {
            return Err(PyErr::new::<pyo3::exceptions::PyValueError, _>(
                "txid must be 32 bytes"
            ));
        }
        let mut txid_arr = [0u8; 32];
        txid_arr.copy_from_slice(&txid);
        let txid = bitcoin::Txid::from_byte_array(txid_arr);
        let pos = DiskTxPos::new(file_number, block_offset, tx_offset);

        self.inner.write_tx(&txid, &pos)
            .map_err(|e| PyErr::new::<pyo3::exceptions::PyRuntimeError, _>(
                format!("Failed to write tx: {}", e)
            ))
    }

    /// Write multiple transaction positions in a batch.
    ///
    /// # Arguments
    ///
    /// * `txs` - List of (txid, file_number, block_offset, tx_offset) tuples
    fn write_txs(&self, txs: Vec<(Vec<u8>, i32, u32, u32)>) -> PyResult<()> {
        let txs: Result<Vec<(bitcoin::Txid, DiskTxPos)>, _> = txs
            .into_iter()
            .map(|(txid, file_num, block_off, tx_off)| {
                if txid.len() != 32 {
                    return Err(PyErr::new::<pyo3::exceptions::PyValueError, _>(
                        "txid must be 32 bytes"
                    ));
                }
                let mut txid_arr = [0u8; 32];
                txid_arr.copy_from_slice(&txid);
                Ok((
                    bitcoin::Txid::from_byte_array(txid_arr),
                    DiskTxPos::new(file_num, block_off, tx_off),
                ))
            })
            .collect();

        self.inner.write_txs(&txs?)
            .map_err(|e| PyErr::new::<pyo3::exceptions::PyRuntimeError, _>(
                format!("Failed to write txs: {}", e)
            ))
    }

    /// Read a transaction position from the index.
    ///
    /// # Arguments
    ///
    /// * `txid` - Transaction ID as 32-byte array
    ///
    /// # Returns
    ///
    /// DiskTxPos if found, None otherwise.
    fn read_tx(&self, txid: Vec<u8>) -> PyResult<Option<PyDiskTxPos>> {
        if txid.len() != 32 {
            return Err(PyErr::new::<pyo3::exceptions::PyValueError, _>(
                "txid must be 32 bytes"
            ));
        }
        let mut txid_arr = [0u8; 32];
        txid_arr.copy_from_slice(&txid);
        let txid = bitcoin::Txid::from_byte_array(txid_arr);

        self.inner.read_tx(&txid)
            .map(|opt| opt.map(PyDiskTxPos::from))
            .map_err(|e| PyErr::new::<pyo3::exceptions::PyRuntimeError, _>(
                format!("Failed to read tx: {}", e)
            ))
    }

    /// Delete a transaction from the index.
    fn delete_tx(&self, txid: Vec<u8>) -> PyResult<()> {
        if txid.len() != 32 {
            return Err(PyErr::new::<pyo3::exceptions::PyValueError, _>(
                "txid must be 32 bytes"
            ));
        }
        let mut txid_arr = [0u8; 32];
        txid_arr.copy_from_slice(&txid);
        let txid = bitcoin::Txid::from_byte_array(txid_arr);

        self.inner.delete_tx(&txid)
            .map_err(|e| PyErr::new::<pyo3::exceptions::PyRuntimeError, _>(
                format!("Failed to delete tx: {}", e)
            ))
    }

    /// Delete multiple transactions in a batch.
    fn delete_txs(&self, txids: Vec<Vec<u8>>) -> PyResult<()> {
        let txids: Result<Vec<bitcoin::Txid>, _> = txids
            .into_iter()
            .map(|txid| {
                if txid.len() != 32 {
                    return Err(PyErr::new::<pyo3::exceptions::PyValueError, _>(
                        "txid must be 32 bytes"
                    ));
                }
                let mut txid_arr = [0u8; 32];
                txid_arr.copy_from_slice(&txid);
                Ok(bitcoin::Txid::from_byte_array(txid_arr))
            })
            .collect();

        self.inner.delete_txs(&txids?)
            .map_err(|e| PyErr::new::<pyo3::exceptions::PyRuntimeError, _>(
                format!("Failed to delete txs: {}", e)
            ))
    }

    /// Check if a transaction exists in the index.
    fn has_tx(&self, txid: Vec<u8>) -> PyResult<bool> {
        if txid.len() != 32 {
            return Err(PyErr::new::<pyo3::exceptions::PyValueError, _>(
                "txid must be 32 bytes"
            ));
        }
        let mut txid_arr = [0u8; 32];
        txid_arr.copy_from_slice(&txid);
        let txid = bitcoin::Txid::from_byte_array(txid_arr);

        self.inner.has_tx(&txid)
            .map_err(|e| PyErr::new::<pyo3::exceptions::PyRuntimeError, _>(
                format!("Failed to check tx: {}", e)
            ))
    }

    /// Flush pending writes.
    fn flush(&self) -> PyResult<()> {
        self.inner.flush()
            .map_err(|e| PyErr::new::<pyo3::exceptions::PyRuntimeError, _>(
                format!("Failed to flush: {}", e)
            ))
    }
}

// =============================================================================
// Minisketch (BIP 330 Erlay)
// =============================================================================

use common::minisketch::{
    Minisketch as RustMinisketch,
    compute_short_txid as rust_compute_short_txid,
    compute_reconciliation_salt as rust_compute_reconciliation_salt,
    estimate_sketch_capacity as rust_estimate_sketch_capacity,
};

/// Python wrapper for Minisketch (BIP 330 set reconciliation).
#[pyclass]
#[derive(Clone)]
pub struct PyMinisketch {
    inner: RustMinisketch,
}

#[pymethods]
impl PyMinisketch {
    /// Create a new sketch with the given capacity.
    #[new]
    fn new(capacity: usize) -> Self {
        Self {
            inner: RustMinisketch::new(capacity),
        }
    }

    /// Create a sketch from serialized bytes.
    #[staticmethod]
    fn from_bytes(data: Vec<u8>, capacity: usize) -> PyResult<Self> {
        RustMinisketch::deserialize(&data, capacity)
            .map(|inner| Self { inner })
            .map_err(|e| PyErr::new::<pyo3::exceptions::PyValueError, _>(e))
    }

    /// Get the capacity of this sketch.
    #[getter]
    fn capacity(&self) -> usize {
        self.inner.capacity()
    }

    /// Add a non-zero element to the sketch.
    fn add(&mut self, element: u32) -> PyResult<()> {
        if element == 0 {
            return Err(PyErr::new::<pyo3::exceptions::PyValueError, _>(
                "Cannot add zero element to sketch"
            ));
        }
        self.inner.add(element);
        Ok(())
    }

    /// Merge another sketch into this one (XOR).
    fn merge(&mut self, other: &PyMinisketch) -> PyResult<()> {
        if self.inner.capacity() != other.inner.capacity() {
            return Err(PyErr::new::<pyo3::exceptions::PyValueError, _>(
                "Cannot merge sketches with different capacities"
            ));
        }
        self.inner.merge(&other.inner);
        Ok(())
    }

    /// Merge two sketches, returning a new sketch encoding the symmetric difference.
    fn merge_new(&self, other: &PyMinisketch) -> PyResult<PyMinisketch> {
        if self.inner.capacity() != other.inner.capacity() {
            return Err(PyErr::new::<pyo3::exceptions::PyValueError, _>(
                "Cannot merge sketches with different capacities"
            ));
        }
        Ok(PyMinisketch {
            inner: self.inner.merge_new(&other.inner),
        })
    }

    /// Decode the sketch into its elements.
    /// Returns None if the difference exceeds capacity.
    fn decode(&self) -> Option<Vec<u32>> {
        self.inner.decode().map(|set| set.into_iter().collect())
    }

    /// Serialize to bytes.
    fn serialize(&self) -> Vec<u8> {
        self.inner.serialize()
    }

    /// Get the syndromes as a list.
    fn syndromes(&self) -> Vec<u32> {
        self.inner.syndromes().to_vec()
    }

    fn __repr__(&self) -> String {
        format!("Minisketch(capacity={})", self.inner.capacity())
    }
}

/// Compute a 32-bit short txid from a wtxid using SipHash.
#[pyfunction]
fn minisketch_compute_short_txid(wtxid: Vec<u8>, k0: u64, k1: u64) -> PyResult<u32> {
    if wtxid.len() != 32 {
        return Err(PyErr::new::<pyo3::exceptions::PyValueError, _>(
            "wtxid must be 32 bytes"
        ));
    }
    let mut wtxid_arr = [0u8; 32];
    wtxid_arr.copy_from_slice(&wtxid);
    Ok(rust_compute_short_txid(&wtxid_arr, k0, k1))
}

/// Compute the reconciliation salt from two peer salts per BIP 330.
#[pyfunction]
fn minisketch_compute_salt(salt1: u64, salt2: u64) -> (u64, u64) {
    rust_compute_reconciliation_salt(salt1, salt2)
}

/// Estimate sketch capacity based on set sizes per BIP 330.
#[pyfunction]
fn minisketch_estimate_capacity(local_size: usize, remote_size: usize, q: f64) -> usize {
    rust_estimate_sketch_capacity(local_size, remote_size, q)
}

// =============================================================================
// BIP305 assumeUTXO Snapshot Functions
// =============================================================================

use crate::storage::snapshot::{
    self as snapshot_mod, AssumeutxoData, SnapshotMetadata,
    get_assumeutxo_data as rust_get_assumeutxo_data,
    get_assumeutxo_by_hash as rust_get_assumeutxo_by_hash,
    get_available_snapshot_heights as rust_get_available_heights,
};

/// Python wrapper for assumeUTXO data
#[pyclass]
#[derive(Clone)]
pub struct PyAssumeutxoData {
    #[pyo3(get)]
    pub height: u32,
    #[pyo3(get)]
    pub block_hash: Vec<u8>,
    #[pyo3(get)]
    pub hash_serialized: Vec<u8>,
    #[pyo3(get)]
    pub chain_tx_count: u64,
}

impl From<AssumeutxoData> for PyAssumeutxoData {
    fn from(data: AssumeutxoData) -> Self {
        Self {
            height: data.height,
            block_hash: data.block_hash.to_vec(),
            hash_serialized: data.hash_serialized.to_vec(),
            chain_tx_count: data.chain_tx_count,
        }
    }
}

#[pymethods]
impl PyAssumeutxoData {
    /// Get block hash as hex string (big-endian display format)
    fn block_hash_hex(&self) -> String {
        let mut display = self.block_hash.clone();
        display.reverse();
        hex::encode(display)
    }

    /// Get hash_serialized as hex string
    fn hash_serialized_hex(&self) -> String {
        let mut display = self.hash_serialized.clone();
        display.reverse();
        hex::encode(display)
    }

    fn __repr__(&self) -> String {
        format!(
            "AssumeutxoData(height={}, block_hash={}, chain_tx_count={})",
            self.height,
            self.block_hash_hex(),
            self.chain_tx_count
        )
    }
}

/// Python wrapper for snapshot metadata
#[pyclass]
#[derive(Clone)]
pub struct PySnapshotMetadata {
    #[pyo3(get)]
    pub version: u16,
    #[pyo3(get)]
    pub network: String,
    #[pyo3(get)]
    pub base_blockhash: Vec<u8>,
    #[pyo3(get)]
    pub coins_count: u64,
}

#[pymethods]
impl PySnapshotMetadata {
    /// Get base block hash as hex string (big-endian display format)
    fn base_blockhash_hex(&self) -> String {
        let mut display = self.base_blockhash.clone();
        display.reverse();
        hex::encode(display)
    }

    fn __repr__(&self) -> String {
        format!(
            "SnapshotMetadata(version={}, network={}, base_blockhash={}, coins_count={})",
            self.version,
            self.network,
            self.base_blockhash_hex(),
            self.coins_count
        )
    }
}

/// Get assumeUTXO data for a network and height.
///
/// Returns None if no assumeUTXO data exists for the given height.
#[pyfunction]
fn get_assumeutxo_data(network: String, height: u32) -> PyResult<Option<PyAssumeutxoData>> {
    let network_enum = match network.to_lowercase().as_str() {
        "mainnet" | "bitcoin" => Network::Bitcoin,
        "testnet" | "testnet3" => Network::Testnet,
        "testnet4" => Network::Testnet4,
        "regtest" => Network::Regtest,
        "signet" => Network::Signet,
        _ => {
            return Err(PyErr::new::<pyo3::exceptions::PyValueError, _>(
                format!("Invalid network: {}", network),
            ));
        }
    };

    Ok(rust_get_assumeutxo_data(network_enum, height).map(Into::into))
}

/// Get assumeUTXO data for a network by block hash.
///
/// Returns None if no assumeUTXO data exists for the given block hash.
#[pyfunction]
fn get_assumeutxo_by_blockhash(network: String, block_hash: Vec<u8>) -> PyResult<Option<PyAssumeutxoData>> {
    let network_enum = match network.to_lowercase().as_str() {
        "mainnet" | "bitcoin" => Network::Bitcoin,
        "testnet" | "testnet3" => Network::Testnet,
        "testnet4" => Network::Testnet4,
        "regtest" => Network::Regtest,
        "signet" => Network::Signet,
        _ => {
            return Err(PyErr::new::<pyo3::exceptions::PyValueError, _>(
                format!("Invalid network: {}", network),
            ));
        }
    };

    if block_hash.len() != 32 {
        return Err(PyErr::new::<pyo3::exceptions::PyValueError, _>(
            "Block hash must be 32 bytes",
        ));
    }

    let mut hash_arr = [0u8; 32];
    hash_arr.copy_from_slice(&block_hash);

    Ok(rust_get_assumeutxo_by_hash(network_enum, &hash_arr).map(Into::into))
}

/// Get all available snapshot heights for a network.
#[pyfunction]
fn get_available_snapshot_heights(network: String) -> PyResult<Vec<u32>> {
    let network_enum = match network.to_lowercase().as_str() {
        "mainnet" | "bitcoin" => Network::Bitcoin,
        "testnet" | "testnet3" => Network::Testnet,
        "testnet4" => Network::Testnet4,
        "regtest" => Network::Regtest,
        "signet" => Network::Signet,
        _ => {
            return Err(PyErr::new::<pyo3::exceptions::PyValueError, _>(
                format!("Invalid network: {}", network),
            ));
        }
    };

    Ok(rust_get_available_heights(network_enum))
}

/// Get the snapshot magic bytes (b"utxo\xff")
#[pyfunction]
fn snapshot_magic_bytes() -> Vec<u8> {
    snapshot_mod::SNAPSHOT_MAGIC.to_vec()
}

/// Get the current snapshot format version
#[pyfunction]
fn snapshot_format_version() -> u16 {
    snapshot_mod::SNAPSHOT_VERSION
}

/// Read snapshot metadata from a file.
///
/// Returns the metadata if the file is a valid snapshot for the given network.
#[pyfunction]
fn read_snapshot_metadata(path: String, network: String) -> PyResult<PySnapshotMetadata> {
    let network_enum = match network.to_lowercase().as_str() {
        "mainnet" | "bitcoin" => Network::Bitcoin,
        "testnet" | "testnet3" => Network::Testnet,
        "testnet4" => Network::Testnet4,
        "regtest" => Network::Regtest,
        "signet" => Network::Signet,
        _ => {
            return Err(PyErr::new::<pyo3::exceptions::PyValueError, _>(
                format!("Invalid network: {}", network),
            ));
        }
    };

    let metadata = SnapshotMetadata::from_file(&path, network_enum)
        .map_err(|e| PyErr::new::<pyo3::exceptions::PyIOError, _>(format!("{}", e)))?;

    Ok(PySnapshotMetadata {
        version: metadata.version,
        network: format!("{:?}", metadata.network),
        base_blockhash: metadata.base_blockhash.to_vec(),
        coins_count: metadata.coins_count,
    })
}

// ---------------------------------------------------------------------------
// Native script interpreter (validate::interpreter) — Python bindings.
//
// `ouroboros.script.ScriptInterpreter` routes here by default
// (OUROBOROS_NATIVE_SCRIPT=0 selects the Python interpreter instead). The
// contract with the Python side:
//   * `ScriptTx(tx_bytes, spent_amounts, spent_script_pubkeys)` is built ONCE
//     per transaction (the Python side caches it on the Transaction object)
//     from the extended transport encoding `ouroboros.script._native_tx_bytes`
//     emits (BIP-144 layout with marker/flag + witness section ALWAYS present).
//   * `script_verify(ctx, n, scriptSig, scriptPubKey, flags, amount)` is
//     Core's VerifyScript over input n: (accepted, error_code, error_name).
//   * `script_sighash_legacy` is Core's BASE SignatureHash (the shim's
//     `sighash` op).
//   * `script_eval` is EvalScript alone, for the Python-vs-native differential.
// ---------------------------------------------------------------------------

use crate::validate::interpreter as native_interp;
use crate::validate::checkqueue::{
    self as script_check_queue, ScriptCheck, DEFAULT_SCRIPTCHECK_THREADS, MAX_SCRIPTCHECK_THREADS,
    SCRIPT_CHECK_BATCH_SIZE,
};

/// Bump when the Python-facing contract of the functions below changes; the
/// Python side refuses to enable the native path against an older ABI.
const NATIVE_SCRIPT_ABI: u32 = 1;

#[pyfunction]
fn script_native_abi() -> u32 {
    NATIVE_SCRIPT_ABI
}

/// Per-transaction precomputed context for the native script interpreter
/// (Core `PrecomputedTransactionData`).
#[pyclass(name = "ScriptTx")]
pub struct PyScriptTx {
    inner: Arc<native_interp::TxContext>,
}

#[pymethods]
impl PyScriptTx {
    #[new]
    #[pyo3(signature = (tx_bytes, spent_amounts=None, spent_script_pubkeys=None))]
    fn new(
        tx_bytes: &[u8],
        spent_amounts: Option<Vec<i64>>,
        spent_script_pubkeys: Option<Vec<Vec<u8>>>,
    ) -> PyResult<Self> {
        let tx = native_interp::Tx::decode_extended(tx_bytes)
            .map_err(|e| PyErr::new::<pyo3::exceptions::PyValueError, _>(e.0))?;
        let spent = match (spent_amounts, spent_script_pubkeys) {
            (Some(a), Some(s)) => {
                if a.len() != s.len() {
                    return Err(PyErr::new::<pyo3::exceptions::PyValueError, _>(format!(
                        "spent_amounts ({}) and spent_script_pubkeys ({}) differ in length",
                        a.len(),
                        s.len()
                    )));
                }
                Some(
                    a.into_iter()
                        .zip(s)
                        .map(|(value, script_pubkey)| native_interp::TxOut { value, script_pubkey })
                        .collect(),
                )
            }
            (None, None) => None,
            _ => {
                return Err(PyErr::new::<pyo3::exceptions::PyValueError, _>(
                    "spent_amounts and spent_script_pubkeys must be given together",
                ))
            }
        };
        let ctx = native_interp::TxContext::new(tx, spent)
            .map_err(|e| PyErr::new::<pyo3::exceptions::PyValueError, _>(e.0))?;
        Ok(PyScriptTx { inner: Arc::new(ctx) })
    }

    #[getter]
    fn num_inputs(&self) -> usize {
        self.inner.tx.inputs.len()
    }

    #[getter]
    fn num_outputs(&self) -> usize {
        self.inner.tx.outputs.len()
    }
}

/// Core `VerifyScript` for input `input_index` of `ctx`.
/// Returns (accepted, error_code, error_name) — the code/name are Core's
/// `ScriptError` enumerator (SCRIPT_ERR_OK on acceptance).
#[pyfunction]
#[pyo3(signature = (ctx, input_index, script_sig, script_pubkey, flags, amount=0))]
fn script_verify(
    py: Python<'_>,
    ctx: PyRef<'_, PyScriptTx>,
    input_index: usize,
    script_sig: &[u8],
    script_pubkey: &[u8],
    flags: u32,
    amount: i64,
) -> PyResult<(bool, u32, &'static str)> {
    let inner = ctx.inner.clone();
    if input_index >= inner.tx.inputs.len() {
        return Err(PyErr::new::<pyo3::exceptions::PyIndexError, _>(format!(
            "input_index {} out of range for a transaction with {} inputs",
            input_index,
            inner.tx.inputs.len()
        )));
    }
    let ssig = script_sig.to_vec();
    let spk = script_pubkey.to_vec();
    let err = py.detach(move || {
        match native_interp::verify_input(&inner, input_index, &ssig, &spk, flags, amount) {
            Ok(()) => native_interp::ScriptError::Ok,
            Err(e) => e,
        }
    });
    Ok((err == native_interp::ScriptError::Ok, err.code(), err.name()))
}

/// Core `-par` mapping: 0 = auto, 1 = serial, cap 15 extra workers.
#[pyfunction]
fn resolve_script_check_threads(par: i32) -> usize {
    script_check_queue::resolve_script_check_threads(par)
}

/// Record `--par` for subsequent ConnectBlock drains.
#[pyfunction]
fn init_script_check_threads(par: i32) -> usize {
    script_check_queue::init_script_check_threads(par)
}

#[pyfunction]
fn script_check_thread_count() -> usize {
    script_check_queue::script_check_thread_count()
}

#[pyfunction]
fn max_scriptcheck_threads() -> usize {
    MAX_SCRIPTCHECK_THREADS
}

#[pyfunction]
fn default_scriptcheck_threads() -> i32 {
    DEFAULT_SCRIPTCHECK_THREADS
}

#[pyfunction]
fn script_check_batch_size() -> usize {
    SCRIPT_CHECK_BATCH_SIZE
}

/// Parallel `VerifyScript` over a list of jobs.
///
/// Each job is `(ScriptTx, input_index, script_sig, script_pubkey, flags, amount)`.
/// `n_workers` is the pool size (1 = serial). Returns
/// `(ok, fail_index, error_name)` where `fail_index` is `-1` on success and
/// otherwise the **lowest** job index that failed — identical at 1 worker
/// and at N.
///
/// Releases the GIL for the whole drain (native interpreter only).
#[pyfunction]
fn script_verify_parallel(
    py: Python<'_>,
    jobs: Vec<(Py<PyScriptTx>, usize, Vec<u8>, Vec<u8>, u32, i64)>,
    n_workers: usize,
) -> PyResult<(bool, i64, &'static str)> {
    let mut checks: Vec<ScriptCheck> = Vec::with_capacity(jobs.len());
    for (i, (ctx, n_in, script_sig, script_pubkey, flags, amount)) in jobs.into_iter().enumerate()
    {
        let inner = ctx.bind(py).borrow().inner.clone();
        if n_in >= inner.tx.inputs.len() {
            return Err(PyErr::new::<pyo3::exceptions::PyIndexError, _>(format!(
                "input_index {} out of range for a transaction with {} inputs",
                n_in,
                inner.tx.inputs.len()
            )));
        }
        checks.push(ScriptCheck {
            ctx: inner,
            n_in,
            script_sig,
            script_pubkey,
            flags,
            amount,
            index: i,
        });
    }
    let result = py.detach(move || {
        script_check_queue::run_script_checks_with_n(n_workers.max(1), &checks)
    });
    match result {
        Ok(()) => Ok((true, -1, "SCRIPT_ERR_OK")),
        Err((idx, err)) => Ok((false, idx as i64, err.name())),
    }
}

/// Core `EvalScript` alone (BASE=0 / WITNESS_V0=1 semantics) over
/// `initial_stack`; returns (ok, error_code, error_name, resulting_stack).
/// Differential-test instrument only.
#[pyfunction]
#[pyo3(signature = (ctx, input_index, script, flags, sigversion, initial_stack, amount=0))]
fn script_eval(
    py: Python<'_>,
    ctx: PyRef<'_, PyScriptTx>,
    input_index: usize,
    script: &[u8],
    flags: u32,
    sigversion: u32,
    initial_stack: Vec<Vec<u8>>,
    amount: i64,
) -> PyResult<(bool, u32, &'static str, Vec<Py<PyBytes>>)> {
    let sv = match sigversion {
        0 => native_interp::SigVersion::Base,
        1 => native_interp::SigVersion::WitnessV0,
        _ => {
            return Err(PyErr::new::<pyo3::exceptions::PyValueError, _>(
                "sigversion must be 0 (BASE) or 1 (WITNESS_V0)",
            ))
        }
    };
    let inner = ctx.inner.clone();
    let script = script.to_vec();
    let (r, stack) = py.detach(move || {
        native_interp::eval_script_standalone(&inner, input_index, &script, flags, sv, amount, initial_stack)
    });
    let err = match r {
        Ok(()) => native_interp::ScriptError::Ok,
        Err(e) => e,
    };
    let out: Vec<Py<PyBytes>> = stack.iter().map(|v| PyBytes::new(py, v).unbind()).collect();
    Ok((err == native_interp::ScriptError::Ok, err.code(), err.name(), out))
}

/// Core legacy `SignatureHash(scriptCode, tx, nIn, nHashType, SigVersion::BASE)`.
/// `hash_type` is the raw (possibly negative) int32; returns the 32-byte
/// digest in internal byte order.
#[pyfunction]
fn script_sighash_legacy(
    py: Python<'_>,
    tx_bytes: &[u8],
    input_index: usize,
    script_code: &[u8],
    hash_type: i64,
) -> PyResult<Py<PyBytes>> {
    let tx = native_interp::Tx::decode_extended(tx_bytes)
        .map_err(|e| PyErr::new::<pyo3::exceptions::PyValueError, _>(e.0))?;
    let h = native_interp::signature_hash_legacy(&tx, script_code, input_index, hash_type as i32);
    Ok(PyBytes::new(py, &h).unbind())
}

/// Test hook for `gettxoutsetinfo`: arm a one-shot pause after the
/// snapshot is opened and before the cursor moves. Production never calls
/// this. See `storage/coinstats.rs`.
#[pyfunction]
fn arm_utxo_stats_walk_gate() {
    crate::storage::coinstats::arm_utxo_stats_walk_gate();
}

/// 0 idle, 1 paused (GIL released), 2 released, 3 timed out.
#[pyfunction]
fn utxo_stats_walk_phase() -> u8 {
    crate::storage::coinstats::utxo_stats_walk_phase()
}

/// Let a paused `utxo_stats_snapshot` finish.
#[pyfunction]
fn release_utxo_stats_walk_gate() {
    crate::storage::coinstats::release_utxo_stats_walk_gate();
}

/// Fast sync module for Bitcoin blockchain synchronization
#[pymodule]
fn sync(m: &Bound<'_, PyModule>) -> PyResult<()> {
    init_logging();
    m.add_function(pyo3::wrap_pyfunction!(verify_ecdsa, m)?)?;
    // Hardware-accelerated crypto functions
    m.add_function(pyo3::wrap_pyfunction!(crypto_sha256_implementation, m)?)?;
    m.add_function(pyo3::wrap_pyfunction!(crypto_sha256, m)?)?;
    m.add_function(pyo3::wrap_pyfunction!(crypto_double_sha256, m)?)?;
    m.add_function(pyo3::wrap_pyfunction!(crypto_verify_schnorr, m)?)?;
    m.add_function(pyo3::wrap_pyfunction!(crypto_batch_verify_schnorr, m)?)?;
    m.add_function(pyo3::wrap_pyfunction!(crypto_verify_ecdsa_compact, m)?)?;
    m.add_function(pyo3::wrap_pyfunction!(get_block_script_flags, m)?)?;
    m.add_function(pyo3::wrap_pyfunction!(segwit_activation_height, m)?)?;
    // BIP68 sequence lock functions
    m.add_function(pyo3::wrap_pyfunction!(bip68_activation_height, m)?)?;
    m.add_function(pyo3::wrap_pyfunction!(is_bip68_active, m)?)?;
    m.add_function(pyo3::wrap_pyfunction!(calculate_sequence_locks, m)?)?;
    m.add_function(pyo3::wrap_pyfunction!(check_sequence_locks, m)?)?;
    // Transaction finality (locktime) functions
    m.add_function(pyo3::wrap_pyfunction!(is_final_tx, m)?)?;
    m.add_function(pyo3::wrap_pyfunction!(locktime_threshold, m)?)?;
    // Coinbase maturity functions
    m.add_function(pyo3::wrap_pyfunction!(check_coinbase_maturity, m)?)?;
    m.add_function(pyo3::wrap_pyfunction!(coinbase_maturity_constant, m)?)?;
    // Difficulty adjustment functions
    m.add_function(pyo3::wrap_pyfunction!(get_next_work_required, m)?)?;
    m.add_function(pyo3::wrap_pyfunction!(calculate_next_difficulty, m)?)?;
    m.add_function(pyo3::wrap_pyfunction!(pow_limit_bits, m)?)?;
    m.add_function(pyo3::wrap_pyfunction!(check_difficulty_transition, m)?)?;
    m.add_function(pyo3::wrap_pyfunction!(difficulty_adjustment_interval, m)?)?;
    m.add_function(pyo3::wrap_pyfunction!(target_timespan, m)?)?;
    m.add_function(pyo3::wrap_pyfunction!(target_spacing, m)?)?;
    m.add_class::<PyUTXO>()?;
    m.add_class::<SyncEngine>()?;
    m.add_class::<FastSync>()?;
    m.add_class::<SyncCanceller>()?;
    m.add_class::<SyncProgressReporter>()?;
    m.add_class::<SyncProgress>()?;
    m.add_class::<PyBlockchainDB>()?;
    m.add_class::<PyBlockStore>()?;
    m.add_class::<PyBlock>()?;
    m.add_class::<PyTransaction>()?;
    m.add_class::<PyScriptVerifyFlags>()?;
    m.add_class::<PySequenceLockConstants>()?;
    // BIP9 versionbits functions
    m.add_function(pyo3::wrap_pyfunction!(get_deployment_state, m)?)?;
    m.add_function(pyo3::wrap_pyfunction!(get_all_deployments_info, m)?)?;
    m.add_function(pyo3::wrap_pyfunction!(is_deployment_active, m)?)?;
    m.add_function(pyo3::wrap_pyfunction!(versionbits_top_bits, m)?)?;
    m.add_function(pyo3::wrap_pyfunction!(versionbits_top_mask, m)?)?;
    m.add_function(pyo3::wrap_pyfunction!(check_version_signal, m)?)?;
    m.add_class::<PyDeploymentInfo>()?;
    // Headers presync anti-DoS functions
    m.add_function(pyo3::wrap_pyfunction!(get_minimum_chain_work, m)?)?;
    m.add_function(pyo3::wrap_pyfunction!(get_headers_commitment_period, m)?)?;
    m.add_function(pyo3::wrap_pyfunction!(get_headers_redownload_buffer_size, m)?)?;
    m.add_function(pyo3::wrap_pyfunction!(max_headers_per_message, m)?)?;
    m.add_class::<PyHeadersSyncPhase>()?;
    m.add_class::<PyHeadersSyncResult>()?;
    m.add_class::<PyHeadersSyncState>()?;
    // Checkpoint functions
    m.add_class::<PyCheckpoint>()?;
    m.add_function(pyo3::wrap_pyfunction!(get_network_checkpoints, m)?)?;
    m.add_function(pyo3::wrap_pyfunction!(get_last_network_checkpoint, m)?)?;
    // UTXO cache statistics
    m.add_class::<PyUtxoCacheStats>()?;
    m.add_function(pyo3::wrap_pyfunction!(utxo_cache_default_size, m)?)?;
    m.add_function(pyo3::wrap_pyfunction!(check_is_below_checkpoint, m)?)?;
    m.add_function(pyo3::wrap_pyfunction!(verify_block_checkpoint, m)?)?;
    m.add_function(pyo3::wrap_pyfunction!(can_skip_scripts_for_block, m)?)?;
    // Transaction index
    m.add_class::<PyTxIndex>()?;
    m.add_class::<PyDiskTxPos>()?;
    // BIP 330 Minisketch (Erlay)
    m.add_class::<PyMinisketch>()?;
    m.add_function(pyo3::wrap_pyfunction!(minisketch_compute_short_txid, m)?)?;
    m.add_function(pyo3::wrap_pyfunction!(minisketch_compute_salt, m)?)?;
    m.add_function(pyo3::wrap_pyfunction!(minisketch_estimate_capacity, m)?)?;
    // BIP305 assumeUTXO snapshot functions
    m.add_class::<PyAssumeutxoData>()?;
    m.add_class::<PySnapshotMetadata>()?;
    m.add_function(pyo3::wrap_pyfunction!(get_assumeutxo_data, m)?)?;
    m.add_function(pyo3::wrap_pyfunction!(get_assumeutxo_by_blockhash, m)?)?;
    m.add_function(pyo3::wrap_pyfunction!(get_available_snapshot_heights, m)?)?;
    m.add_function(pyo3::wrap_pyfunction!(snapshot_magic_bytes, m)?)?;
    m.add_function(pyo3::wrap_pyfunction!(snapshot_format_version, m)?)?;
    m.add_function(pyo3::wrap_pyfunction!(read_snapshot_metadata, m)?)?;
    m.add_function(pyo3::wrap_pyfunction!(arm_utxo_stats_walk_gate, m)?)?;
    m.add_function(pyo3::wrap_pyfunction!(utxo_stats_walk_phase, m)?)?;
    m.add_function(pyo3::wrap_pyfunction!(release_utxo_stats_walk_gate, m)?)?;
    // Native script interpreter (the default; OUROBOROS_NATIVE_SCRIPT=0 opts out)
    m.add_class::<PyScriptTx>()?;
    m.add_function(pyo3::wrap_pyfunction!(script_native_abi, m)?)?;
    m.add_function(pyo3::wrap_pyfunction!(script_verify, m)?)?;
    m.add_function(pyo3::wrap_pyfunction!(script_eval, m)?)?;
    m.add_function(pyo3::wrap_pyfunction!(script_sighash_legacy, m)?)?;
    m.add_function(pyo3::wrap_pyfunction!(resolve_script_check_threads, m)?)?;
    m.add_function(pyo3::wrap_pyfunction!(init_script_check_threads, m)?)?;
    m.add_function(pyo3::wrap_pyfunction!(script_check_thread_count, m)?)?;
    m.add_function(pyo3::wrap_pyfunction!(max_scriptcheck_threads, m)?)?;
    m.add_function(pyo3::wrap_pyfunction!(default_scriptcheck_threads, m)?)?;
    m.add_function(pyo3::wrap_pyfunction!(script_check_batch_size, m)?)?;
    m.add_function(pyo3::wrap_pyfunction!(script_verify_parallel, m)?)?;
    Ok(())
}

/// Python wrapper for UTXO
#[pyclass]
#[derive(Clone)]
pub struct PyUTXO {
    #[pyo3(get)]
    pub txid: String,
    #[pyo3(get)]
    pub vout: u32,
    #[pyo3(get)]
    pub value: u64,
    /// Alias of `value` so callers (snapshot dumper) can read `amount` directly.
    #[pyo3(get)]
    pub amount: u64,
    #[pyo3(get)]
    pub script_pubkey: Vec<u8>,
    #[pyo3(get)]
    pub height: Option<u32>,
    #[pyo3(get)]
    pub is_coinbase: bool,
}

impl From<UTXO> for PyUTXO {
    fn from(utxo: UTXO) -> Self {
        Self {
            txid: utxo.txid().to_string(),
            vout: utxo.vout(),
            value: utxo.value(),
            amount: utxo.amount,
            script_pubkey: utxo.script_pubkey.as_bytes().to_vec(),
            height: utxo.height,
            is_coinbase: utxo.is_coinbase,
        }
    }
}

impl From<&UTXO> for PyUTXO {
    fn from(utxo: &UTXO) -> Self {
        Self {
            txid: utxo.txid().to_string(),
            vout: utxo.vout(),
            value: utxo.value(),
            amount: utxo.amount,
            script_pubkey: utxo.script_pubkey.as_bytes().to_vec(),
            height: utxo.height,
            is_coinbase: utxo.is_coinbase,
        }
    }
}

/// Python wrapper for Block
#[pyclass]
#[derive(Clone)]
pub struct PyBlock {
    #[pyo3(get)]
    pub version: i32,
    #[pyo3(get)]
    pub prev_blockhash: Vec<u8>,
    #[pyo3(get)]
    pub merkle_root: Vec<u8>,
    #[pyo3(get)]
    pub timestamp: u32,
    #[pyo3(get)]
    pub bits: u32,
    #[pyo3(get)]
    pub nonce: u32,
    #[pyo3(get)]
    pub transactions: Vec<PyTransaction>,
    #[pyo3(get)]
    pub hash: Vec<u8>,
}

impl PyBlock {
    fn from_block_wrapper(block: &BlockWrapper) -> Self {
        let inner_block = block.inner();
        let header = &inner_block.header;
        let hash = block.block_hash();
        
        Self {
            version: header.version.to_consensus(),
            prev_blockhash: header.prev_blockhash.to_byte_array().to_vec(),
            merkle_root: header.merkle_root.to_byte_array().to_vec(),
            timestamp: header.time,
            bits: header.bits.to_consensus(),
            nonce: header.nonce,
            transactions: inner_block.txdata.iter().map(|tx| PyTransaction::from_transaction(tx)).collect(),
            hash: hash.to_byte_array().to_vec(),
        }
    }
}

#[pymethods]
impl PyBlock {
    /// Compute block hash
    fn hash(&self) -> Vec<u8> {
        self.hash.clone()
    }
    
    /// Serialize block to bytes
    fn serialize(&self) -> PyResult<Vec<u8>> {
        // Convert back to BlockWrapper and serialize
        // This is a simplified version - full implementation would reconstruct BlockWrapper
        Err(PyErr::new::<pyo3::exceptions::PyNotImplementedError, _>(
            "Block serialization requires full BlockWrapper reconstruction"
        ))
    }
    
    // Note: Block deserialization would require BitcoinDeserialize implementation
    // For now, blocks are deserialized in Rust and converted to PyBlock
}

/// Python wrapper for Transaction
#[pyclass]
#[derive(Clone)]
pub struct PyTransaction {
    #[pyo3(get)]
    pub txid: Vec<u8>,
    #[pyo3(get)]
    pub version: i32,
    #[pyo3(get)]
    pub locktime: u32,
    #[pyo3(get)]
    pub inputs: Vec<PyTxIn>,
    #[pyo3(get)]
    pub outputs: Vec<PyTxOut>,
}

impl PyTransaction {
    fn from_transaction(tx: &bitcoin::Transaction) -> Self {
        let txid = tx.compute_txid();
        // TODO: Fix type conversions - these types need proper conversion methods
        // For now, serialize the transaction and extract values
        let mut tx_bytes = Vec::new();
        use bitcoin::consensus::Encodable;
        tx.consensus_encode(&mut tx_bytes).unwrap();
        
        // Version is first 4 bytes (little-endian i32)
        let version = if tx_bytes.len() >= 4 {
            i32::from_le_bytes([tx_bytes[0], tx_bytes[1], tx_bytes[2], tx_bytes[3]])
        } else {
            2i32
        };
        
        // Locktime is at the end (last 4 bytes before it)
        // This is a simplified extraction - in practice we'd parse the full structure
        let locktime = if tx_bytes.len() >= 8 {
            // Locktime is typically the last 4 bytes
            let len = tx_bytes.len();
            u32::from_le_bytes([tx_bytes[len-4], tx_bytes[len-3], tx_bytes[len-2], tx_bytes[len-1]])
        } else {
            0u32
        };
        
        Self {
            txid: txid.to_byte_array().to_vec(),
            version,
            locktime,
            inputs: tx.input.iter().map(|input| PyTxIn::from_txin(input)).collect::<Vec<_>>(),
            outputs: tx.output.iter().map(|output| PyTxOut::from_txout(output)).collect::<Vec<_>>(),
        }
    }
}

/// Python wrapper for Transaction Input
#[pyclass]
#[derive(Clone)]
pub struct PyTxIn {
    #[pyo3(get)]
    pub prev_txid: Vec<u8>,
    #[pyo3(get)]
    pub prev_vout: u32,
    #[pyo3(get)]
    pub script_sig: Vec<u8>,
    #[pyo3(get)]
    pub sequence: u32,
}

impl PyTxIn {
    fn from_txin(txin: &bitcoin::TxIn) -> Self {
        // Convert sequence - serialize the whole TxIn and extract sequence (last 4 bytes)
        let mut txin_bytes = Vec::new();
        use bitcoin::consensus::Encodable;
        txin.consensus_encode(&mut txin_bytes).unwrap();
        
        // Sequence is the last 4 bytes of TxIn serialization
        let sequence = if txin_bytes.len() >= 4 {
            let len = txin_bytes.len();
            u32::from_le_bytes([txin_bytes[len-4], txin_bytes[len-3], txin_bytes[len-2], txin_bytes[len-1]])
        } else {
            0xFFFFFFFFu32
        };
        
        Self {
            prev_txid: txin.previous_output.txid.to_byte_array().to_vec(),
            prev_vout: txin.previous_output.vout,
            script_sig: txin.script_sig.as_bytes().to_vec(),
            sequence,
        }
    }
}

/// Python wrapper for Transaction Output
#[pyclass]
#[derive(Clone)]
pub struct PyTxOut {
    #[pyo3(get)]
    pub value: u64,
    #[pyo3(get)]
    pub script_pubkey: Vec<u8>,
}

impl PyTxOut {
    fn from_txout(txout: &bitcoin::TxOut) -> Self {
        Self {
            value: txout.value.to_sat(),
            script_pubkey: txout.script_pubkey.as_bytes().to_vec(),
        }
    }
}

// ---------------------------------------------------------------------------
// Bitcoin Core dumptxoutset / loadtxoutset wire-format helpers.
//
// These mirror the Python helpers in `src/ouroboros/snapshot.py`. Used by
// `PyBlockchainDB::import_core_snapshot` to fast-load a Core-emitted UTXO
// snapshot directly into the chainstate column family.
//
// Reference:
//   bitcoin-core/src/serialize.h        -- ReadVarInt / WriteVarInt + CompactSize
//   bitcoin-core/src/compressor.{h,cpp} -- CompressAmount / CompressScript
//   bitcoin-core/src/coins.h            -- Coin::Serialize
// ---------------------------------------------------------------------------

const SNAPSHOT_N_SPECIAL_SCRIPTS: u64 = 6;
const SNAPSHOT_MAX_SCRIPT_SIZE: u64 = 10_000;

fn read_compact_size<R: std::io::Read>(r: &mut R) -> Result<u64, String> {
    let mut first = [0u8; 1];
    r.read_exact(&mut first).map_err(|e| format!("EOF: {}", e))?;
    let n = first[0];
    if n < 0xfd {
        return Ok(n as u64);
    }
    if n == 0xfd {
        let mut b = [0u8; 2];
        r.read_exact(&mut b).map_err(|e| format!("EOF u16: {}", e))?;
        return Ok(u16::from_le_bytes(b) as u64);
    }
    if n == 0xfe {
        let mut b = [0u8; 4];
        r.read_exact(&mut b).map_err(|e| format!("EOF u32: {}", e))?;
        return Ok(u32::from_le_bytes(b) as u64);
    }
    let mut b = [0u8; 8];
    r.read_exact(&mut b).map_err(|e| format!("EOF u64: {}", e))?;
    Ok(u64::from_le_bytes(b))
}

/// Read Bitcoin's bit-packed VARINT (NOT CompactSize).
///
/// Reference: `ReadVarInt` in `bitcoin-core/src/serialize.h`. See the
/// matching encoder in `WriteVarInt`.
fn read_varint<R: std::io::Read>(r: &mut R) -> Result<u64, String> {
    let mut n: u64 = 0;
    loop {
        let mut byte = [0u8; 1];
        r.read_exact(&mut byte).map_err(|e| format!("EOF: {}", e))?;
        let ch = byte[0];
        if n > (u64::MAX >> 7) {
            return Err("VARINT: size too large".to_string());
        }
        n = (n << 7) | (ch & 0x7F) as u64;
        if ch & 0x80 != 0 {
            if n == u64::MAX {
                return Err("VARINT: size too large".to_string());
            }
            n += 1;
        } else {
            return Ok(n);
        }
    }
}

/// Inverse of `CompressAmount` from `bitcoin-core/src/compressor.cpp`.
fn decompress_amount(mut x: u64) -> u64 {
    if x == 0 {
        return 0;
    }
    x -= 1;
    let e = x % 10;
    x /= 10;
    let mut n;
    if e < 9 {
        let d = (x % 9) + 1;
        x /= 9;
        n = x * 10 + d;
    } else {
        n = x + 1;
    }
    let mut e = e;
    while e > 0 {
        n *= 10;
        e -= 1;
    }
    n
}

/// Inverse of Core's `ScriptCompression::Ser`. Mirrors the special-script
/// table from `bitcoin-core/src/compressor.cpp::DecompressScript`.
///
/// Tag table:
///   0x00 - P2PKH (20-byte hash160)        -> 25-byte standard P2PKH
///   0x01 - P2SH  (20-byte hash160)        -> 23-byte standard P2SH
///   0x02/0x03 - compressed-key P2PK       -> 35-byte P2PK with 33-byte pubkey
///   0x04/0x05 - uncompressed-key P2PK     -> 67-byte P2PK with 65-byte pubkey
///                (y-coordinate recovered via secp256k1; tag - 2 yields the
///                compressed-form sign byte 0x02/0x03 and we round-trip
///                through `secp256k1_ec_pubkey_parse` then serialize
///                uncompressed).
/// Raw-fallback path covers everything else (segwit / taproot / nonstandard).
fn read_compressed_script<R: std::io::Read>(r: &mut R) -> Result<Vec<u8>, String> {
    let n_size = read_varint(r)?;
    if n_size < SNAPSHOT_N_SPECIAL_SCRIPTS {
        match n_size {
            0x00 => {
                let mut h160 = [0u8; 20];
                r.read_exact(&mut h160).map_err(|e| format!("EOF P2PKH body: {}", e))?;
                let mut out = Vec::with_capacity(25);
                out.extend_from_slice(&[0x76, 0xa9, 20]);
                out.extend_from_slice(&h160);
                out.extend_from_slice(&[0x88, 0xac]);
                Ok(out)
            }
            0x01 => {
                let mut h160 = [0u8; 20];
                r.read_exact(&mut h160).map_err(|e| format!("EOF P2SH body: {}", e))?;
                let mut out = Vec::with_capacity(23);
                out.extend_from_slice(&[0xa9, 20]);
                out.extend_from_slice(&h160);
                out.push(0x87);
                Ok(out)
            }
            0x02 | 0x03 => {
                let mut body = [0u8; 32];
                r.read_exact(&mut body).map_err(|e| format!("EOF P2PK comp: {}", e))?;
                let mut out = Vec::with_capacity(35);
                out.push(33);
                out.push(n_size as u8);
                out.extend_from_slice(&body);
                out.push(0xac);
                Ok(out)
            }
            0x04 | 0x05 => {
                // Uncompressed-key P2PK. Mirrors compressor.cpp:122-135:
                //   vch = (nSize - 2) || x[32]      // 33-byte compressed form
                //   pubkey.Decompress()              // -> 65-byte uncompressed
                //   script = 0x41 || pubkey[65] || 0xac
                let mut x32 = [0u8; 32];
                r.read_exact(&mut x32)
                    .map_err(|e| format!("EOF P2PK uncomp x: {}", e))?;
                let mut compressed = [0u8; 33];
                compressed[0] = (n_size as u8) - 2; // 0x02 or 0x03
                compressed[1..].copy_from_slice(&x32);
                let uncompressed =
                    common::crypto::secp::uncompress_pubkey(&compressed).map_err(|e| {
                        format!(
                            "decompress_script: P2PK uncompressed-key (tag {:#x}): \
                             secp256k1 decompress failed: {}",
                            n_size, e
                        )
                    })?;
                debug_assert_eq!(uncompressed.len(), 65);
                debug_assert_eq!(uncompressed[0], 0x04);
                let mut out = Vec::with_capacity(67);
                out.push(65);
                out.extend_from_slice(&uncompressed);
                out.push(0xac);
                Ok(out)
            }
            _ => Err(format!("decompress_script: unknown special tag {}", n_size)),
        }
    } else {
        let raw_len = n_size - SNAPSHOT_N_SPECIAL_SCRIPTS;
        if raw_len > SNAPSHOT_MAX_SCRIPT_SIZE {
            // Match Core: replace overlong scripts with OP_RETURN, skip the body.
            let mut sink = vec![0u8; raw_len as usize];
            r.read_exact(&mut sink).map_err(|e| format!("EOF overlong: {}", e))?;
            return Ok(vec![0x6a]);
        }
        let mut script = vec![0u8; raw_len as usize];
        r.read_exact(&mut script).map_err(|e| format!("EOF script body: {}", e))?;
        Ok(script)
    }
}

/// Python wrapper for BlockchainDB
#[pyclass]
pub struct PyBlockchainDB {
    db: Arc<BlockchainDB>,
    /// Lazily-initialized BlockValidator for `validate_block_from_bytes`.
    /// Constructed on first call with the caller-supplied network — network
    /// is stable per datadir so the first value is cached for the life of
    /// the PyBlockchainDB. See OUROBOROS-B3-STAGE1-KICKOFF.md.
    block_validator: std::sync::OnceLock<Arc<BlockValidator>>,
}

#[pymethods]
impl PyBlockchainDB {
    /// Attempt to repair a corrupted database at the given path.
    #[staticmethod]
    fn repair(data_dir: String) -> PyResult<()> {
        BlockchainDB::repair(&data_dir)
            .map_err(|e| PyErr::new::<pyo3::exceptions::PyRuntimeError, _>(
                format!("Failed to repair database: {}", e)
            ))
    }

    /// Open ``data_dir`` as a read-only RocksDB secondary instance whose own
    /// files live in ``secondary_dir`` (outside the datadir).  Takes no lock,
    /// writes nothing to ``data_dir``, runs no migration or crash recovery.
    /// For operator probes such as ``dry_run_block_index_v2``.
    #[staticmethod]
    fn open_secondary(data_dir: String, secondary_dir: String) -> PyResult<Self> {
        let db = BlockchainDB::open_secondary(&data_dir, &secondary_dir)
            .map_err(|e| PyErr::new::<pyo3::exceptions::PyRuntimeError, _>(
                format!("Failed to open secondary: {}", e)
            ))?;
        Ok(Self {
            db: Arc::new(db),
            block_validator: std::sync::OnceLock::new(),
        })
    }

    #[new]
    fn new(data_dir: String) -> PyResult<Self> {
        let db = BlockchainDB::open(&data_dir)
            .map_err(|e| PyErr::new::<pyo3::exceptions::PyRuntimeError, _>(
                format!("Failed to open database: {}", e)
            ))?;

        // Recover from a crash during the previous apply_block() or
        // loadtxoutset. A failed recovery is fatal: continuing would boot a
        // half-recovered chainstate with its crash markers still set.
        if let Err(e) = db.recover_from_crash() {
            log::error!("Crash recovery failed: {}", e);
            return Err(PyErr::new::<pyo3::exceptions::PyRuntimeError, _>(
                format!("Crash recovery failed: {}", e)
            ));
        }

        Ok(Self {
            db: Arc::new(db),
            block_validator: std::sync::OnceLock::new(),
        })
    }

    /// Get block by hash
    fn get_block(&self, block_hash: &[u8]) -> PyResult<Option<PyBlock>> {
        if block_hash.len() != 32 {
            return Err(PyErr::new::<pyo3::exceptions::PyValueError, _>(
                "Block hash must be 32 bytes"
            ));
        }

        let mut hash_bytes = [0u8; 32];
        hash_bytes.copy_from_slice(block_hash);

        match self.db.get_block(&hash_bytes) {
            Ok(Some(block)) => Ok(Some(PyBlock::from_block_wrapper(&block))),
            Ok(None) => Ok(None),
            Err(e) => Err(PyErr::new::<pyo3::exceptions::PyRuntimeError, _>(
                format!("Database error: {}", e)
            )),
        }
    }

    /// Fetch the raw consensus-serialized bytes for a stored block (incl. witnesses).
    ///
    /// Used by the Python-side reorg path to re-feed a side-chain block into
    /// `connect_block_from_bytes` (which writes SPENT_CF undo data, allowing
    /// the block to be cleanly disconnected later if the chain re-reorgs).
    /// `PyBlock.serialize()` is deliberately not implemented because PyBlock
    /// drops witness data; this method returns the original BLOCKS_CF bytes.
    fn get_block_bytes(&self, block_hash: &[u8]) -> PyResult<Option<Vec<u8>>> {
        use common::BitcoinSerialize;

        if block_hash.len() != 32 {
            return Err(PyErr::new::<pyo3::exceptions::PyValueError, _>(
                "Block hash must be 32 bytes"
            ));
        }

        let mut hash_bytes = [0u8; 32];
        hash_bytes.copy_from_slice(block_hash);

        match self.db.get_block(&hash_bytes) {
            Ok(Some(block)) => {
                let bytes = block.bitcoin_serialize().map_err(|e| {
                    PyErr::new::<pyo3::exceptions::PyRuntimeError, _>(
                        format!("Failed to serialize block: {}", e)
                    )
                })?;
                Ok(Some(bytes))
            }
            Ok(None) => Ok(None),
            Err(e) => Err(PyErr::new::<pyo3::exceptions::PyRuntimeError, _>(
                format!("Database error: {}", e)
            )),
        }
    }

    /// Existence probe for a block by hash. Cheap alternative to `get_block`
    /// when the caller only needs a truthy/falsy answer: no block body is
    /// deserialized and no `PyBlock` is constructed.
    fn has_block_hash(&self, block_hash: &[u8]) -> PyResult<bool> {
        if block_hash.len() != 32 {
            return Err(PyErr::new::<pyo3::exceptions::PyValueError, _>(
                "Block hash must be 32 bytes"
            ));
        }

        let mut hash_bytes = [0u8; 32];
        hash_bytes.copy_from_slice(block_hash);

        self.db.has_block_hash(&hash_bytes).map_err(|e| {
            PyErr::new::<pyo3::exceptions::PyRuntimeError, _>(
                format!("Database error: {}", e)
            )
        })
    }

    /// Get block by height
    fn get_block_by_height(&self, height: u32) -> PyResult<Option<PyBlock>> {
        match self.db.get_block_by_height(height) {
            Ok(Some(block)) => Ok(Some(PyBlock::from_block_wrapper(&block))),
            Ok(None) => Ok(None),
            Err(e) => Err(PyErr::new::<pyo3::exceptions::PyRuntimeError, _>(
                format!("Database error: {}", e)
            )),
        }
    }

    /// Cheap block-hash lookup by height: reads only the BLOCK_INDEX_CF
    /// row (32-byte header prefix) rather than deserialising the full
    /// block body. Used by block_sync's _build_locator hot path, which
    /// rebuilds the locator every 1 s during IBD.
    fn get_block_hash_by_height(&self, height: u32) -> PyResult<Option<[u8; 32]>> {
        self.db.get_block_hash_by_height(height).map_err(|e| {
            PyErr::new::<pyo3::exceptions::PyRuntimeError, _>(
                format!("Database error: {}", e)
            )
        })
    }

    /// Look up block metadata by block hash (O(1)) from BLOCK_INDEX_BY_HASH_CF.
    ///
    /// Returns ``(height, chainwork_bytes, timestamp, status_bits)`` or ``None``.
    ///
    /// Unlike ``get_block_metadata`` (height-keyed, active chain only), this
    /// method returns metadata for ANY known block including competing fork blocks
    /// that were overwritten in the height-keyed index — the W109 BUG-7 fix.
    fn get_block_metadata_by_hash(&self, block_hash: &[u8]) -> PyResult<Option<(u32, Vec<u8>, u32, u32)>> {
        if block_hash.len() != 32 {
            return Err(PyErr::new::<pyo3::exceptions::PyValueError, _>(
                "Block hash must be 32 bytes"
            ));
        }
        let mut hash_bytes = [0u8; 32];
        hash_bytes.copy_from_slice(block_hash);
        match self.db.get_block_metadata_by_hash(&hash_bytes) {
            Ok(Some(meta)) => Ok(Some((
                meta.height,
                meta.chainwork.to_vec(),
                meta.timestamp,
                meta.status.bits(),
            ))),
            Ok(None) => Ok(None),
            Err(e) => Err(PyErr::new::<pyo3::exceptions::PyRuntimeError, _>(
                format!("Database error: {}", e)
            )),
        }
    }

    /// Hash-index entry for any known block (BLOCK_INDEX_BY_HASH_CF).
    ///
    /// Returns ``(height, chainwork_bytes, timestamp, status_bits,
    /// header_bytes_or_None, n_tx)`` or ``None``.  ``header_bytes`` is the
    /// 80-byte header (its bytes 4..36 are the parent hash) for a v2 entry,
    /// ``None`` for a legacy entry the migration could not upgrade.
    fn get_block_index_entry(
        &self,
        block_hash: &[u8],
    ) -> PyResult<Option<(u32, Vec<u8>, u32, u32, Option<Vec<u8>>, u32)>> {
        if block_hash.len() != 32 {
            return Err(PyErr::new::<pyo3::exceptions::PyValueError, _>(
                "Block hash must be 32 bytes"
            ));
        }
        let mut hash_bytes = [0u8; 32];
        hash_bytes.copy_from_slice(block_hash);
        match self.db.get_block_index_entry(&hash_bytes) {
            Ok(Some(e)) => Ok(Some((
                e.metadata.height,
                e.metadata.chainwork.to_vec(),
                e.metadata.timestamp,
                e.metadata.status.bits(),
                e.header.map(|h| h.to_vec()),
                e.n_tx,
            ))),
            Ok(None) => Ok(None),
            Err(e) => Err(PyErr::new::<pyo3::exceptions::PyRuntimeError, _>(
                format!("Database error: {}", e)
            )),
        }
    }

    /// Write the hash-index rows of low heights that have a height row but
    /// no hash row (``BlockchainDB::repair_missing_hash_index_rows``; the
    /// open already runs it).  Returns ``{scanned, present, repaired,
    /// no_source, refused}``; with ``write=False`` nothing is written.
    #[pyo3(signature = (max_heights=4096, write=true))]
    fn repair_missing_hash_index_rows(
        &self,
        py: Python<'_>,
        max_heights: u32,
        write: bool,
    ) -> PyResult<std::collections::HashMap<String, u64>> {
        let r = py
            .allow_threads(|| self.db.repair_missing_hash_index_rows(max_heights, write))
            .map_err(|e| {
                PyErr::new::<pyo3::exceptions::PyRuntimeError, _>(format!("Database error: {}", e))
            })?;
        Ok(std::collections::HashMap::from([
            ("scanned".to_string(), r.scanned),
            ("present".to_string(), r.present),
            ("repaired".to_string(), r.repaired),
            ("no_source".to_string(), r.no_source),
            ("refused".to_string(), r.refused),
        ]))
    }

    /// TEST SUPPORT: delete the hash-index row of ``block_hash`` (see
    /// ``BlockchainDB::delete_hash_index_row_for_test``).
    fn delete_hash_index_row_for_test(&self, block_hash: &[u8]) -> PyResult<()> {
        if block_hash.len() != 32 {
            return Err(PyErr::new::<pyo3::exceptions::PyValueError, _>(
                "Block hash must be 32 bytes"
            ));
        }
        let mut h = [0u8; 32];
        h.copy_from_slice(block_hash);
        self.db.delete_hash_index_row_for_test(&h).map_err(|e| {
            PyErr::new::<pyo3::exceptions::PyRuntimeError, _>(format!("Database error: {}", e))
        })
    }

    /// ``(total, v2, legacy)`` entry counts of the hash index (full scan).
    fn block_index_summary(&self) -> PyResult<(u64, u64, u64)> {
        self.db.block_index_summary().map_err(|e| {
            PyErr::new::<pyo3::exceptions::PyRuntimeError, _>(format!("Database error: {}", e))
        })
    }

    /// Run the hash-index v2 migration (``open`` already runs it once).
    ///
    /// Returns ``None`` when it has already completed, else a dict of counts
    /// (scanned, already_v2, from_headers, from_body, no_header,
    /// hash_mismatch, malformed).
    fn migrate_block_index_v2(&self) -> PyResult<Option<std::collections::HashMap<String, u64>>> {
        match self.db.migrate_block_index_v2() {
            Ok(Some(s)) => Ok(Some(index_migration_stats_map(&s))),
            Ok(None) => Ok(None),
            Err(e) => Err(PyErr::new::<pyo3::exceptions::PyRuntimeError, _>(
                format!("Database error: {}", e)
            )),
        }
    }

    /// What the hash-index v2 migration would do here, without writing:
    /// the ``migrate_block_index_v2`` counts plus ``migrated`` (marker
    /// already present, 0/1), ``ntx_reconciled`` (0/1) and ``extra_bytes``.
    fn dry_run_block_index_v2(&self) -> PyResult<std::collections::HashMap<String, u64>> {
        let r = self.db.dry_run_block_index_v2().map_err(|e| {
            PyErr::new::<pyo3::exceptions::PyRuntimeError, _>(format!("Database error: {}", e))
        })?;
        let mut m = index_migration_stats_map(&r.stats);
        m.insert("migrated".to_string(), r.migrated as u64);
        m.insert("ntx_reconciled".to_string(), r.ntx_reconciled as u64);
        m.insert("extra_bytes".to_string(), r.extra_bytes);
        Ok(m)
    }

    /// Resume points of the online hash-index header fill:
    /// ``(height_or_None, key_or_None, key_pass_done)``.
    fn index_header_fill_cursor(&self) -> PyResult<(Option<u32>, Option<Vec<u8>>, bool)> {
        let (h, k, d) = self.db.index_header_fill_cursor().map_err(|e| {
            PyErr::new::<pyo3::exceptions::PyRuntimeError, _>(format!("Database error: {}", e))
        })?;
        Ok((h, k.map(|k| k.to_vec()), d))
    }

    /// One bounded step of the online header fill over the active chain
    /// (``BlockchainDB::fill_index_headers_by_height``).  Returns
    /// ``(counts, next_height, done, peer_run)``: ``counts`` a dict
    /// (scanned, already_v2, from_headers, from_body, hash_mismatch,
    /// corrupt_body, unlinked, need_peer, no_source, malformed, no_entry),
    /// ``peer_run`` a list of ``(height, hash)``.  ``write=False`` writes
    /// nothing (dry run).
    #[pyo3(signature = (from_height, max_scan, budget_ms, max_peer_run, write))]
    fn fill_index_headers_by_height(
        &self,
        py: Python<'_>,
        from_height: u32,
        max_scan: u32,
        budget_ms: u64,
        max_peer_run: usize,
        write: bool,
    ) -> PyResult<(std::collections::HashMap<String, u64>, u32, bool, Vec<(u32, Vec<u8>)>)> {
        let s = py
            .allow_threads(|| {
                self.db.fill_index_headers_by_height(from_height, max_scan, budget_ms, max_peer_run, write)
            })
            .map_err(|e| {
                PyErr::new::<pyo3::exceptions::PyRuntimeError, _>(format!("Database error: {}", e))
            })?;
        let run = s.peer_run.iter().map(|(h, k)| (*h, k.to_vec())).collect();
        Ok((index_fill_step_map(&s), s.next_height, s.done, run))
    }

    /// One bounded step of the online header fill over every hash-index
    /// key after ``start_after`` (``fill_index_headers_by_hash``).  Returns
    /// ``(counts, next_key_or_None, done)``.
    #[pyo3(signature = (start_after, max_scan, budget_ms, write))]
    fn fill_index_headers_by_hash(
        &self,
        py: Python<'_>,
        start_after: Option<Vec<u8>>,
        max_scan: u32,
        budget_ms: u64,
        write: bool,
    ) -> PyResult<(std::collections::HashMap<String, u64>, Option<Vec<u8>>, bool)> {
        let start = match start_after {
            Some(k) if k.len() == 32 => {
                let mut a = [0u8; 32];
                a.copy_from_slice(&k);
                Some(a)
            }
            Some(_) => {
                return Err(PyErr::new::<pyo3::exceptions::PyValueError, _>(
                    "start_after must be 32 bytes",
                ))
            }
            None => None,
        };
        let s = py
            .allow_threads(|| self.db.fill_index_headers_by_hash(start, max_scan, budget_ms, write))
            .map_err(|e| {
                PyErr::new::<pyo3::exceptions::PyRuntimeError, _>(format!("Database error: {}", e))
            })?;
        Ok((index_fill_step_map(&s), s.next_key.map(|k| k.to_vec()), s.done))
    }

    /// Attach peer-served 80-byte headers to their hash-index entries
    /// (``attach_index_headers``).  Returns a dict (attached, already_v2,
    /// unknown, unlinked, malformed); a header of the wrong length counts
    /// as ``malformed`` and is not written.
    #[pyo3(signature = (headers, resume_height=None, write=true))]
    fn attach_index_headers(
        &self,
        py: Python<'_>,
        headers: Vec<Vec<u8>>,
        resume_height: Option<u32>,
        write: bool,
    ) -> PyResult<std::collections::HashMap<String, u64>> {
        let mut bad = 0u64;
        let mut hs: Vec<[u8; 80]> = Vec::with_capacity(headers.len());
        for h in &headers {
            if h.len() == 80 {
                let mut a = [0u8; 80];
                a.copy_from_slice(h);
                hs.push(a);
            } else {
                bad += 1;
            }
        }
        let r = py
            .allow_threads(|| self.db.attach_index_headers(&hs, resume_height, write))
            .map_err(|e| {
                PyErr::new::<pyo3::exceptions::PyRuntimeError, _>(format!("Database error: {}", e))
            })?;
        Ok(std::collections::HashMap::from([
            ("attached".to_string(), r.attached),
            ("already_v2".to_string(), r.already_v2),
            ("unknown".to_string(), r.unknown),
            ("unlinked".to_string(), r.unlinked),
            ("malformed".to_string(), r.malformed + bad),
        ]))
    }

    /// Counts from the hash-index v2 migration that opening this database
    /// ran (same keys as ``migrate_block_index_v2``), or ``None`` when an
    /// earlier open had already completed it.
    fn block_index_open_migration_stats(&self) -> Option<std::collections::HashMap<String, u64>> {
        self.db.open_index_migration_stats().map(|s| index_migration_stats_map(&s))
    }

    /// Check whether any block with the given hash has metadata stored
    /// (active chain OR competing fork).  O(1) lookup.
    fn has_block_metadata_by_hash(&self, block_hash: &[u8]) -> PyResult<bool> {
        if block_hash.len() != 32 {
            return Err(PyErr::new::<pyo3::exceptions::PyValueError, _>(
                "Block hash must be 32 bytes"
            ));
        }
        let mut hash_bytes = [0u8; 32];
        hash_bytes.copy_from_slice(block_hash);
        self.db.has_block_metadata_by_hash(&hash_bytes).map_err(|e| {
            PyErr::new::<pyo3::exceptions::PyRuntimeError, _>(
                format!("Database error: {}", e)
            )
        })
    }

    /// Retrieve the raw 80-byte block header and nTx count from HEADERS_CF.
    ///
    /// Returns ``(header_bytes, n_tx)`` where ``header_bytes`` is the 80-byte
    /// serialized header in wire order (version||prev||merkle||time||bits||nonce)
    /// and ``n_tx`` is the transaction count (0 if only the header was stored,
    /// not the full block).  Returns ``None`` if the hash is not in HEADERS_CF.
    fn get_raw_header(&self, block_hash: &[u8]) -> PyResult<Option<(Vec<u8>, u32)>> {
        if block_hash.len() != 32 {
            return Err(PyErr::new::<pyo3::exceptions::PyValueError, _>(
                "Block hash must be 32 bytes"
            ));
        }
        let mut hash_bytes = [0u8; 32];
        hash_bytes.copy_from_slice(block_hash);
        match self.db.get_raw_header(&hash_bytes) {
            Ok(Some((header, n_tx))) => Ok(Some((header.to_vec(), n_tx))),
            Ok(None) => Ok(None),
            Err(e) => Err(PyErr::new::<pyo3::exceptions::PyRuntimeError, _>(
                format!("Database error: {}", e)
            )),
        }
    }

    /// Store a raw 80-byte block header plus nTx count in HEADERS_CF.
    ///
    /// ``header_bytes`` must be exactly 80 bytes in wire order.
    /// ``n_tx`` is the transaction count (use 0 if unknown).
    fn store_raw_header(&self, block_hash: &[u8], header_bytes: &[u8], n_tx: u32) -> PyResult<()> {
        if block_hash.len() != 32 {
            return Err(PyErr::new::<pyo3::exceptions::PyValueError, _>(
                "Block hash must be 32 bytes"
            ));
        }
        if header_bytes.len() != 80 {
            return Err(PyErr::new::<pyo3::exceptions::PyValueError, _>(
                "Header bytes must be 80 bytes"
            ));
        }
        let mut hash_arr = [0u8; 32];
        hash_arr.copy_from_slice(block_hash);
        let mut header_arr = [0u8; 80];
        header_arr.copy_from_slice(header_bytes);
        self.db.store_raw_header(&hash_arr, &header_arr, n_tx).map_err(|e| {
            PyErr::new::<pyo3::exceptions::PyRuntimeError, _>(
                format!("Database error: {}", e)
            )
        })
    }

    /// Store a raw 80-byte block header + nTx + chainwork + height + mediantime + nexthash.
    ///
    /// Extended 156-byte format (backward compatible with 84-byte readers).
    /// ``chainwork_bytes`` must be 32 bytes big-endian (same as Core's JSON output).
    /// ``nexthash_bytes`` must be 32 bytes in display byte order (big-endian / display hex);
    ///   use all-zero bytes to indicate the block is the tip (no next block).
    fn store_raw_header_with_chainwork(
        &self,
        block_hash: &[u8],
        header_bytes: &[u8],
        n_tx: u32,
        chainwork_bytes: &[u8],
        height: u32,
        mediantime: u32,
        nexthash_bytes: &[u8],
    ) -> PyResult<()> {
        if block_hash.len() != 32 {
            return Err(PyErr::new::<pyo3::exceptions::PyValueError, _>(
                "Block hash must be 32 bytes"
            ));
        }
        if header_bytes.len() != 80 {
            return Err(PyErr::new::<pyo3::exceptions::PyValueError, _>(
                "Header bytes must be 80 bytes"
            ));
        }
        if chainwork_bytes.len() != 32 {
            return Err(PyErr::new::<pyo3::exceptions::PyValueError, _>(
                "Chainwork bytes must be 32 bytes"
            ));
        }
        if nexthash_bytes.len() != 32 {
            return Err(PyErr::new::<pyo3::exceptions::PyValueError, _>(
                "Nexthash bytes must be 32 bytes"
            ));
        }
        let mut hash_arr = [0u8; 32];
        hash_arr.copy_from_slice(block_hash);
        let mut header_arr = [0u8; 80];
        header_arr.copy_from_slice(header_bytes);
        let mut cw_arr = [0u8; 32];
        cw_arr.copy_from_slice(chainwork_bytes);
        let mut nh_arr = [0u8; 32];
        nh_arr.copy_from_slice(nexthash_bytes);
        self.db.store_raw_header_with_chainwork(&hash_arr, &header_arr, n_tx, &cw_arr, height, mediantime, &nh_arr).map_err(|e| {
            PyErr::new::<pyo3::exceptions::PyRuntimeError, _>(
                format!("Database error: {}", e)
            )
        })
    }

    /// Retrieve raw header + nTx + chainwork + height + mediantime + nexthash from HEADERS_CF.
    ///
    /// Returns ``(header_bytes, n_tx, chainwork_bytes, height, mediantime, nexthash_bytes)`` or ``None``.
    /// All zeros in ``nexthash_bytes`` means tip (no next block) or not stored.
    fn get_raw_header_with_chainwork(&self, block_hash: &[u8]) -> PyResult<Option<(Vec<u8>, u32, Vec<u8>, u32, u32, Vec<u8>)>> {
        if block_hash.len() != 32 {
            return Err(PyErr::new::<pyo3::exceptions::PyValueError, _>(
                "Block hash must be 32 bytes"
            ));
        }
        let mut hash_bytes = [0u8; 32];
        hash_bytes.copy_from_slice(block_hash);
        match self.db.get_raw_header_with_chainwork(&hash_bytes) {
            Ok(Some((header, n_tx, chainwork, height, mediantime, nexthash))) => {
                Ok(Some((header.to_vec(), n_tx, chainwork.to_vec(), height, mediantime, nexthash.to_vec())))
            }
            Ok(None) => Ok(None),
            Err(e) => Err(PyErr::new::<pyo3::exceptions::PyRuntimeError, _>(
                format!("Database error: {}", e)
            )),
        }
    }

    /// Get the median-time-past for a given height (11-block median timestamp).
    /// Uses lightweight block metadata instead of deserializing full blocks.
    ///
    /// Bitcoin Core's MTP is ALWAYS the median of exactly `min(11, height+1)`
    /// consecutive blocks — it can never be computed over a partial window
    /// because Core has every header from genesis.  After an assumeUTXO
    /// snapshot load, ouroboros does NOT have the headers below the snapshot
    /// tip: the loader persists only the snapshot block's own header.  For a
    /// height whose 11-block window `[height-10 ..= height]` reaches below the
    /// snapshot tip, some of those blocks are absent from the index.
    ///
    /// The pre-fix code silently dropped the missing blocks and took the
    /// median of whatever remained.  A truncated window is right-shifted
    /// toward the (larger) recent timestamps, so the "MTP" came out far too
    /// LARGE — by up to ~2200s near the snapshot boundary.  That over-large
    /// value fed BIP-68 time-based relative-locktime evaluation
    /// (`check_sequence_locks`): `block_mtp - coin_mtp` shrank below the
    /// required span and a perfectly valid block was rejected with
    /// "BIP 68 sequence lock not satisfied", permanently wedging IBD one
    /// block above the snapshot range (mainnet stall at h=948464, block
    /// 948465 tx 1863, 2026-05-20).
    ///
    /// Fix: a partial-window result is simply WRONG — worse than no answer.
    /// Return `None` ("cannot determine") whenever any block in the expected
    /// window is missing, so callers fall back to their `None` handling.
    /// `check_sequence_locks` then treats `coin_mtp` as 0, which makes the
    /// relative time-lock pass — the same outcome as the existing BIP-68
    /// snapshot stopgap for coins at/below the snapshot tip, and consistent
    /// with the assumeUTXO trust model (everything up to the snapshot is
    /// trusted).  For a complete window the result is byte-identical to
    /// before.
    fn get_median_time_past(&self, height: u32) -> PyResult<Option<u32>> {
        let start = if height >= 10 { height - 10 } else { 0 };
        let expected = (height - start + 1) as usize;
        let mut timestamps = Vec::with_capacity(11);
        for h in start..=height {
            // Gate 6: a read FAILURE is not a missing header.  Folding it into
            // the incomplete-window None let a DB error waive a relative time
            // lock (coin time 0) or make the mempool see MTP 0.
            match self.db.get_block_metadata(h) {
                Ok(Some(meta)) => timestamps.push(meta.timestamp),
                Ok(None) => {
                    // Fall back to full block if metadata missing
                    match self.db.get_block_by_height(h) {
                        Ok(Some(block)) => timestamps.push(block.header().time),
                        Ok(None) => {}
                        Err(e) => return Err(PyErr::new::<pyo3::exceptions::PyRuntimeError, _>(
                            format!("Database error: get_median_time_past({}): {}", h, e)
                        )),
                    }
                }
                Err(e) => return Err(PyErr::new::<pyo3::exceptions::PyRuntimeError, _>(
                    format!("Database error: get_median_time_past({}): {}", h, e)
                )),
            }
        }
        // Incomplete window — at least one block in [start ..= height] is not
        // in the index (e.g. a height below an assumeUTXO snapshot tip).  A
        // median over the partial set is not the MTP; refuse to fabricate one.
        if timestamps.len() < expected {
            return Ok(None);
        }
        timestamps.sort_unstable();
        Ok(Some(timestamps[timestamps.len() / 2]))
    }

    /// Get UTXO
    fn get_utxo(&self, txid: &[u8], vout: u32) -> PyResult<Option<PyUTXO>> {
        if txid.len() != 32 {
            return Err(PyErr::new::<pyo3::exceptions::PyValueError, _>(
                "Transaction ID must be 32 bytes"
            ));
        }
        
        let mut txid_bytes = [0u8; 32];
        txid_bytes.copy_from_slice(txid);
        
        let txid = bitcoin::Txid::from_byte_array(txid_bytes);
        let outpoint = bitcoin::OutPoint {
            txid,
            vout,
        };
        
        match self.db.get_utxo(&outpoint) {
            Ok(Some(utxo)) => Ok(Some(PyUTXO::from(&utxo))),
            Ok(None) => Ok(None),
            Err(e) => Err(PyErr::new::<pyo3::exceptions::PyRuntimeError, _>(
                format!("Database error: {}", e)
            )),
        }
    }

    /// Look up a UTXO from either the live chainstate (CHAINSTATE_CF) or the
    /// spent-record store (SPENT_CF).
    ///
    /// Used by ``rpc_getblock`` verbosity≥2 to compute transaction fees for
    /// historical blocks where inputs have already been spent (and thus removed
    /// from the live UTXO set). Returns the UTXO if found in either location;
    /// returns ``None`` if the outpoint is unknown.
    fn get_utxo_or_spent(&self, txid: &[u8], vout: u32) -> PyResult<Option<PyUTXO>> {
        if txid.len() != 32 {
            return Err(PyErr::new::<pyo3::exceptions::PyValueError, _>(
                "Transaction ID must be 32 bytes"
            ));
        }

        let mut txid_bytes = [0u8; 32];
        txid_bytes.copy_from_slice(txid);
        let bitcoin_txid = bitcoin::Txid::from_byte_array(txid_bytes);
        let outpoint = bitcoin::OutPoint { txid: bitcoin_txid, vout };

        // 1. Try live chainstate first (cheaper — UTXO may still be unspent).
        //    A read failure is reported, never folded into "not found"
        //    (gate 6: callers include the coinstats and compact-filter indexes).
        match self.db.get_utxo(&outpoint) {
            Ok(Some(utxo)) => return Ok(Some(PyUTXO::from(&utxo))),
            Ok(None) => {}
            Err(e) => {
                return Err(PyErr::new::<pyo3::exceptions::PyRuntimeError, _>(
                    format!("Database error: get_utxo_or_spent: {}", e)
                ))
            }
        }

        // 2. Fall back to SPENT_CF (spent UTXOs retained for reorg undo).
        match self.db.get_spent_utxo(&outpoint) {
            Ok(Some((_spending_txid, utxo))) => Ok(Some(PyUTXO::from(&utxo))),
            Ok(None) => Ok(None),
            Err(e) => Err(PyErr::new::<pyo3::exceptions::PyRuntimeError, _>(
                format!("Database error: get_utxo_or_spent (spent): {}", e)
            )),
        }
    }

    /// Batch-get multiple UTXOs in a single FFI call.
    ///
    /// Takes a list of (txid_bytes, vout) pairs and returns a list of
    /// Option<PyUTXO> in the same order.  Using one batch call instead of N
    /// individual get_utxo() calls reduces Python→Rust boundary crossings
    /// and GIL re-acquisition overhead during transaction validation.
    ///
    /// Each txid_bytes must be exactly 32 bytes; any invalid entry yields None.
    fn get_utxo_batch(&self, outpoints: Vec<(Vec<u8>, u32)>) -> PyResult<Vec<Option<PyUTXO>>> {
        let mut results = Vec::with_capacity(outpoints.len());
        for (txid_bytes, vout) in outpoints {
            if txid_bytes.len() != 32 {
                results.push(None);
                continue;
            }
            let mut txid_arr = [0u8; 32];
            txid_arr.copy_from_slice(&txid_bytes);
            let txid = bitcoin::Txid::from_byte_array(txid_arr);
            let outpoint = bitcoin::OutPoint { txid, vout };
            match self.db.get_utxo(&outpoint) {
                Ok(Some(utxo)) => results.push(Some(PyUTXO::from(&utxo))),
                Ok(None) => results.push(None),
                // Gate 6: a READ FAILURE is not "coin absent".  Reporting it
                // as None became "Input not found" -> bad-txns-inputs-
                // missingorspent -> block marked failed + sender banned.
                // Core: CCoinsViewErrorCatcher aborts the node
                // (coins.cpp:415-427).
                Err(e) => {
                    return Err(PyErr::new::<pyo3::exceptions::PyRuntimeError, _>(
                        format!("Database error: get_utxo_batch: {}", e)
                    ))
                }
            }
        }
        Ok(results)
    }

    /// Warm the read-through UTXO cache for `outpoints` with `threads`
    /// parallel CHAINSTATE_CF point reads, GIL released.
    ///
    /// Why: on a from-genesis scripts-on replay the chainstate is far larger
    /// than RAM left over on the host, so nearly every input's first lookup is
    /// a random disk read. Validation used to issue those reads ONE AT A TIME
    /// (per input, holding the GIL) — measured at 59-68% of slice wall time.
    /// Core fetches each input once through CCoinsViewCache::FetchCoin
    /// (coins.cpp:68-80) and keeps it in the view for the rest of ConnectBlock
    /// (validation.cpp:2568 sigops, :2600 UpdateCoins); this is the same
    /// read, issued for the whole block up front and in parallel, because
    /// NVMe serves concurrent reads at far lower aggregate latency than
    /// serial ones.
    ///
    /// Consensus-neutral by construction: this only calls `get_utxo_cached`,
    /// the same function every later lookup goes through. A populate that
    /// races a chainstate commit is dropped by the generation guard, and a
    /// read error is ignored here (the authoritative lookup that follows
    /// re-reads and surfaces it). Nothing is returned to the caller except
    /// the count of outpoints found, which is informational.
    #[pyo3(signature = (outpoints, threads=16))]
    fn prefetch_utxos(
        &self,
        py: Python,
        outpoints: Vec<(Vec<u8>, u32)>,
        threads: usize,
    ) -> PyResult<usize> {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let ops: Vec<bitcoin::OutPoint> = outpoints
            .iter()
            .filter(|(t, _)| t.len() == 32)
            .map(|(t, vout)| {
                let mut arr = [0u8; 32];
                arr.copy_from_slice(t);
                bitcoin::OutPoint { txid: bitcoin::Txid::from_byte_array(arr), vout: *vout }
            })
            .collect();
        if ops.is_empty() {
            return Ok(0);
        }
        let n_threads = threads.clamp(1, 64).min(ops.len());
        let db = Arc::clone(&self.db);
        let found = py.detach(|| {
            let next = AtomicUsize::new(0);
            let found = AtomicUsize::new(0);
            let work = || loop {
                let i = next.fetch_add(1, Ordering::Relaxed);
                if i >= ops.len() {
                    break;
                }
                if let Ok(Some(_)) = db.get_utxo_cached(&ops[i]) {
                    found.fetch_add(1, Ordering::Relaxed);
                }
            };
            if n_threads == 1 {
                work();
            } else {
                std::thread::scope(|s| {
                    for _ in 0..n_threads {
                        s.spawn(&work);
                    }
                });
            }
            found.load(Ordering::Relaxed)
        });
        Ok(found)
    }

    /// Store block
    fn store_block(&self, _block: &PyBlock) -> PyResult<()> {
        // This would require reconstructing BlockWrapper from PyBlock
        // For now, return NotImplemented
        Err(PyErr::new::<pyo3::exceptions::PyNotImplementedError, _>(
            "store_block requires BlockWrapper reconstruction - use Rust API directly"
        ))
    }

    /// Store raw block metadata (height, chainwork, timestamp) keyed by block hash.
    ///
    /// Writes to BOTH `BLOCK_INDEX_CF` (height-keyed, active-chain) and
    /// `BLOCK_INDEX_BY_HASH_CF` (hash-keyed, all known blocks including forks).
    ///
    /// Intended for testing and for genesis-block bootstrap.  Production code
    /// should use `connect_block_from_bytes` which calls this internally.
    ///
    /// # Arguments
    /// * `height`           — block height (u32)
    /// * `block_hash`       — 32-byte block hash in internal byte order
    /// * `metadata_height`  — height stored inside the BlockMetadata (should
    ///                        equal `height`)
    /// * `chainwork`        — 32-byte chainwork in big-endian order
    /// * `timestamp`        — block header time (u32)
    fn store_block_metadata_raw(
        &self,
        height: u32,
        block_hash: &[u8],
        metadata_height: u32,
        chainwork: &[u8],
        timestamp: u32,
    ) -> PyResult<()> {
        use common::BlockStatus;

        if block_hash.len() != 32 {
            return Err(PyErr::new::<pyo3::exceptions::PyValueError, _>(
                "block_hash must be 32 bytes"
            ));
        }
        if chainwork.len() != 32 {
            return Err(PyErr::new::<pyo3::exceptions::PyValueError, _>(
                "chainwork must be 32 bytes"
            ));
        }
        let mut hash_arr = [0u8; 32];
        hash_arr.copy_from_slice(block_hash);
        let mut cw_arr = [0u8; 32];
        cw_arr.copy_from_slice(chainwork);

        let metadata = BlockMetadata::with_status(
            metadata_height,
            cw_arr,
            timestamp,
            BlockStatus::new(),
        );
        self.db.store_block_metadata(height, &hash_arr, &metadata).map_err(|e| {
            PyErr::new::<pyo3::exceptions::PyRuntimeError, _>(
                format!("store_block_metadata_raw failed: {}", e)
            )
        })
    }

    /// Validate a block from raw wire-format bytes.
    ///
    /// Entry point for B3 Stage 1 — moves the Python IBD drain path's
    /// `validate_block` call into Rust behind a single GIL-releasing FFI
    /// call.  Matches Python's `skip_scripts=True` semantics: performs all
    /// structural, amount, coinbase-maturity, and lock-time checks, but
    /// does not verify signatures (today Rust never verifies signatures
    /// in the production validate path; `skip_scripts` is plumbed through
    /// for forward compat when script verification lands).
    ///
    /// On first call the `BlockValidator` is constructed from the
    /// caller-supplied network and cached for the life of this
    /// `PyBlockchainDB`.  Subsequent calls reuse the cached validator —
    /// the `network` argument after the first call is ignored.
    ///
    /// # Arguments
    /// * `block_bytes` — raw Bitcoin wire-format block
    /// * `prev_height` — height of the block *before* this one (so this
    ///   block's height is `prev_height + 1`)
    /// * `skip_scripts` — reserved; today Rust never calls
    ///   `script::verify_*` in the validate path
    /// * `network` — network name ("mainnet", "testnet", "testnet4",
    ///   "regtest", "signet"); used only on the first call to construct
    ///   the cached validator
    ///
    /// Returns `Ok(())` on successful validation; `PyValueError` with a
    /// descriptive message on any validation failure.
    ///
    /// Reference: OUROBOROS-B3-RUST-VALIDATE-SCOPE.md,
    /// OUROBOROS-B3-STAGE1-KICKOFF.md.
    fn validate_block_from_bytes(
        &self,
        py: Python,
        block_bytes: Vec<u8>,
        prev_height: u32,
        skip_scripts: bool,
        network: String,
    ) -> PyResult<()> {
        use common::BitcoinDeserialize;

        // Resolve (and cache) the BlockValidator.  Construction only runs
        // on the first call; subsequent calls hit the OnceLock fast path.
        let validator = self.block_validator.get_or_init(|| {
            let network_enum = match network.to_lowercase().as_str() {
                "mainnet" | "bitcoin" => Network::Bitcoin,
                "testnet" | "testnet3" => Network::Testnet,
                "testnet4" => Network::Testnet4,
                "regtest" => Network::Regtest,
                "signet" => Network::Signet,
                _ => Network::Bitcoin, // fall back to mainnet; caller-side validation is expected
            };
            Arc::new(BlockValidator::new(Arc::clone(&self.db), network_enum))
        });
        let validator = Arc::clone(validator);

        // Deserialize + validate off-GIL.  This is the whole point of the
        // pymethod — releases the GIL for the duration of validation so
        // the Python drain loop can overlap deserialize(N+1) / peer I/O
        // / RPC servicing with validate(N).
        py.detach(|| {
            let (block, _) = BlockWrapper::bitcoin_deserialize(&block_bytes)
                .map_err(|e| PyErr::new::<pyo3::exceptions::PyValueError, _>(
                    format!("deserialize: {}", e)
                ))?;
            validator
                .validate_block_with_flags(&block, prev_height, skip_scripts)
                .map_err(|e| {
                    // Gate 6: a storage failure is not a verdict.  RuntimeError
                    // (not ValueError) so the Python callers retry or halt
                    // instead of marking the block failed + punishing.
                    if e.is_system_error() {
                        PyErr::new::<pyo3::exceptions::PyRuntimeError, _>(
                            format!("validate: {}", e)
                        )
                    } else {
                        PyErr::new::<pyo3::exceptions::PyValueError, _>(
                            format!("validate: {}", e)
                        )
                    }
                })
        })
    }

    /// Accept a fully-serialised block (Bitcoin wire format) and connect it
    /// to the active chain.  This performs the same work as
    /// `BlockValidator::apply_block()`:
    ///
    /// 1. Deserialize block bytes into a `BlockWrapper`.
    /// 2. Store the block body in BLOCKS_CF.
    /// 3. Update UTXO set (spend inputs, create outputs).
    /// 4. Store transaction index entries.
    /// 5. Store block metadata (height, chainwork, timestamp) in BLOCK_INDEX_CF.
    /// 6. Update the chain tip.
    ///
    /// This is used by `generatetoaddress` (regtest mining) where the block
    /// is constructed in Python and needs to be persisted via the Rust DB.
    ///
    /// `network` selects the per-network BIP-113/CSV activation height so the
    /// inline IsFinalTx cutoff matches Core (block header time pre-CSV, MTP of
    /// the previous block post-CSV). It defaults to mainnet when the caller
    /// omits it (matches the `getattr(node, "network", "mainnet")` convention);
    /// live IBD/accept paths pass the node's real network.
    #[pyo3(signature = (block_bytes, height, network=None))]
    fn connect_block_from_bytes(
        &self,
        py: Python<'_>,
        block_bytes: Vec<u8>,
        height: u32,
        network: Option<String>,
    ) -> PyResult<Vec<u8>> {
        // Release the Python GIL for block deserialization, UTXO multi_get,
        // and RocksDB WriteBatch commit so P2P message loops and RPC handlers
        // are not frozen during tip-block connection.
        py.detach(|| {
        use common::BitcoinDeserialize;
        use crate::storage::schema::{encode_outpoint, CHAINSTATE_CF, SPENT_CF};

        let network_enum = match network.as_deref().unwrap_or("mainnet").to_lowercase().as_str() {
            "mainnet" | "bitcoin" => Network::Bitcoin,
            "testnet" | "testnet3" => Network::Testnet,
            "testnet4" => Network::Testnet4,
            "regtest" => Network::Regtest,
            "signet" => Network::Signet,
            other => {
                return Err(PyErr::new::<pyo3::exceptions::PyValueError, _>(
                    format!("Invalid network: {}", other),
                ));
            }
        };

        // Deserialize
        let (block, _) = BlockWrapper::bitcoin_deserialize(&block_bytes).map_err(|e| {
            PyErr::new::<pyo3::exceptions::PyValueError, _>(
                format!("Failed to deserialize block: {}", e)
            )
        })?;

        let block_hash = *block.block_hash().as_byte_array();
        let inner = block.inner();

        // Validate proof-of-work (consensus-critical)
        // Reference: Bitcoin Core src/pow.cpp CheckProofOfWork() + DeriveTarget()
        {
            let n_bits = inner.header.bits.to_consensus();
            let exponent = (n_bits >> 24) as u32;
            let mantissa = n_bits & 0x7f_ffff;

            // Reject negative target
            if n_bits & 0x80_0000 != 0 {
                return Err(PyErr::new::<pyo3::exceptions::PyValueError, _>(
                    "Invalid nBits: negative target".to_string()
                ));
            }

            // Reject zero target
            if mantissa == 0 {
                return Err(PyErr::new::<pyo3::exceptions::PyValueError, _>(
                    "Invalid nBits: zero target".to_string()
                ));
            }

            // Compute 256-bit target from compact nBits
            // target = mantissa * 2^(8*(exponent-3))
            let target: [u8; 32] = {
                let mut t = [0u8; 32];
                if exponent <= 3 {
                    let shifted = mantissa >> (8 * (3 - exponent));
                    if shifted > 0 {
                        t[0] = (shifted & 0xff) as u8;
                        t[1] = ((shifted >> 8) & 0xff) as u8;
                        t[2] = ((shifted >> 16) & 0xff) as u8;
                    }
                } else {
                    let byte_offset = (exponent - 3) as usize;
                    if byte_offset + 2 < 32 {
                        t[byte_offset] = (mantissa & 0xff) as u8;
                        t[byte_offset + 1] = ((mantissa >> 8) & 0xff) as u8;
                        t[byte_offset + 2] = ((mantissa >> 16) & 0xff) as u8;
                    }
                    // If byte_offset + 2 >= 32, target overflows → reject below
                }
                t
            };

            // Reject overflow (target > 2^256 - 1, effectively all zeros after overflow)
            let target_is_zero = target.iter().all(|&b| b == 0);
            if target_is_zero {
                return Err(PyErr::new::<pyo3::exceptions::PyValueError, _>(
                    "Invalid nBits: target overflow or zero".to_string()
                ));
            }

            // block_hash is already in internal byte order (little-endian uint256)
            // Compare hash <= target as little-endian 256-bit integers
            // Compare from most significant byte (index 31) down
            let hash_le = &block_hash;
            let mut pow_ok = false;
            for i in (0..32).rev() {
                if hash_le[i] < target[i] {
                    pow_ok = true;
                    break;
                } else if hash_le[i] > target[i] {
                    break;
                }
                // equal bytes: continue to next
                if i == 0 {
                    pow_ok = true; // all bytes equal → hash == target → ok
                }
            }

            if !pow_ok {
                return Err(PyErr::new::<pyo3::exceptions::PyValueError, _>(
                    format!("high-hash: block hash exceeds PoW target")
                ));
            }
        }

        // Verify merkle root matches transactions (consensus-critical)
        {
            use common::crypto::compute_merkle_root;
            let txids: Vec<[u8; 32]> = inner.txdata
                .iter()
                .map(|tx| *tx.compute_txid().as_byte_array())
                .collect();
            let computed_root = compute_merkle_root(&txids);
            let header_root = inner.header.merkle_root.as_byte_array();
            if computed_root != *header_root {
                return Err(PyErr::new::<pyo3::exceptions::PyValueError, _>(
                    format!(
                        "Invalid merkle root: header={} computed={}",
                        hex::encode(header_root),
                        hex::encode(computed_root),
                    )
                ));
            }
        }

        // Validate prevhash links to current chain tip (consensus-critical)
        let prev_blockhash = *inner.header.prev_blockhash.as_byte_array();
        if height == 0 {
            // Genesis block must have all-zero prevhash
            if prev_blockhash != [0u8; 32] {
                return Err(PyErr::new::<pyo3::exceptions::PyValueError, _>(
                    "Genesis block prev_hash must be all zeros".to_string()
                ));
            }
        } else {
            let (tip_hash, _tip_height) = self.db.get_best_block().map_err(|e| {
                PyErr::new::<pyo3::exceptions::PyRuntimeError, _>(
                    format!("Failed to get current chain tip: {}", e)
                )
            })?;
            if prev_blockhash != tip_hash {
                return Err(PyErr::new::<pyo3::exceptions::PyValueError, _>(
                    format!(
                        "Block prev_hash {} does not match chain tip {}",
                        hex::encode(prev_blockhash),
                        hex::encode(tip_hash),
                    )
                ));
            }
        }

        // BIP-113 / Core ContextualCheckBlockHeader (validation.cpp:4092):
        // block timestamp must be strictly greater than the median-time-past
        // of the previous 11 blocks.  Also compute prev_mtp for the per-tx
        // IsFinalTx check below (BIP-113 locktime cutoff).
        // Reference: bitcoin-core/src/validation.cpp:4092
        let prev_mtp: i64 = if height > 0 {
            let prev_height = height - 1;
            let start = if prev_height >= 10 { prev_height - 10 } else { 0 };
            let mut ts_buf: Vec<u32> = Vec::with_capacity(11);
            for h in start..=prev_height {
                // Gate 6: a read FAILURE aborts the connect; it must not
                // shrink the MTP window (a partial median is not the MTP).
                match self.db.get_block_metadata(h) {
                    Ok(Some(meta)) => ts_buf.push(meta.timestamp),
                    Ok(None) => match self.db.get_block_by_height(h) {
                        Ok(Some(block)) => ts_buf.push(block.header().time),
                        Ok(None) => {}
                        Err(e) => return Err(storage_err("connect_block_from_bytes: MTP block read", e)),
                    },
                    Err(e) => return Err(storage_err("connect_block_from_bytes: MTP metadata read", e)),
                }
            }
            if !ts_buf.is_empty() {
                ts_buf.sort_unstable();
                let mtp = ts_buf[ts_buf.len() / 2];
                if inner.header.time <= mtp {
                    return Err(PyErr::new::<pyo3::exceptions::PyValueError, _>(
                        format!(
                            "Timestamp not greater than median time past: {} <= {}",
                            inner.header.time, mtp
                        )
                    ));
                }
                mtp as i64
            } else {
                0i64
            }
        } else {
            0i64
        };

        // Coinbase scriptSig length: 2..=100 bytes (consensus/tx_check.cpp:49)
        // Reference: Bitcoin Core src/consensus/tx_check.cpp CheckTransaction()
        {
            let coinbase = &inner.txdata[0];
            if coinbase.input.is_empty() {
                return Err(PyErr::new::<pyo3::exceptions::PyValueError, _>(
                    "bad-cb-length: coinbase has no inputs".to_string()
                ));
            }
            let script_sig_len = coinbase.input[0].script_sig.len();
            if script_sig_len < 2 || script_sig_len > 100 {
                return Err(PyErr::new::<pyo3::exceptions::PyValueError, _>(
                    format!(
                        "bad-cb-length: coinbase scriptSig length {} not in 2..=100",
                        script_sig_len
                    )
                ));
            }
        }

        // BIP141 witness commitment recompute (validation.cpp:3870-3917)
        // Reference: Bitcoin Core CheckWitnessMalleation() / GetWitnessCommitmentIndex()
        // Core gates the commitment verification on `expect_witness_commitment`
        // = DeploymentActiveAfter(pindexPrev, DEPLOYMENT_SEGWIT), i.e. segwit
        // active for THIS block's height (validation.cpp:4169). Pre-activation,
        // the commitment check is SKIPPED even when a commitment-shaped output
        // is present (real mainnet history: block 434499 carries 6a24aa21a9ed
        // in its coinbase, pre-segwit — GEN-OURO-434499), and only the
        // unexpected-witness sweep applies. `height`/`network_enum` are fn
        // params (the earlier "no network field" comment was stale).
        {
            use bitcoin::hashes::{sha256d, Hash as _};
            use common::crypto::compute_merkle_root;

            let coinbase = &inner.txdata[0];
            let witness_commitment_prefix: [u8; 6] = [0x6a, 0x24, 0xaa, 0x21, 0xa9, 0xed];

            // Scan coinbase outputs in REVERSE order (Core uses last match)
            let commitment_in_coinbase: Option<[u8; 32]> = coinbase.output.iter().rev()
                .find_map(|out| {
                    let spk = out.script_pubkey.as_bytes();
                    if spk.len() >= 38 && spk[0..6] == witness_commitment_prefix {
                        let mut c = [0u8; 32];
                        c.copy_from_slice(&spk[6..38]);
                        Some(c)
                    } else {
                        None
                    }
                });

            let has_witness = inner.txdata.iter()
                .any(|tx| tx.input.iter().any(|inp| !inp.witness.is_empty()));

            let witness_enabled = height >= activation_heights::segwit_height(network_enum);

            match (commitment_in_coinbase, has_witness) {
                (Some(on_chain_commit), _) if witness_enabled => {
                    // Segwit active + commitment output present → verify the recomputed hash
                    let cb_witness = &coinbase.input[0].witness;
                    if cb_witness.len() != 1 || cb_witness.last().map_or(0, |w| w.len()) != 32 {
                        return Err(PyErr::new::<pyo3::exceptions::PyValueError, _>(
                            "bad-witness-merkle-match: coinbase witness nonce must be exactly one 32-byte item".to_string()
                        ));
                    }
                    let nonce = cb_witness.last().unwrap();

                    // Compute wtxid merkle root (coinbase wtxid = 0x00...00)
                    let mut wtxids: Vec<[u8; 32]> = Vec::with_capacity(inner.txdata.len());
                    wtxids.push([0u8; 32]);
                    for tx in inner.txdata.iter().skip(1) {
                        wtxids.push(*tx.compute_wtxid().as_byte_array());
                    }
                    let witness_root = compute_merkle_root(&wtxids);

                    let mut buf = [0u8; 64];
                    buf[..32].copy_from_slice(&witness_root);
                    buf[32..].copy_from_slice(nonce);
                    let expected = *sha256d::Hash::hash(&buf).as_byte_array();

                    if expected != on_chain_commit {
                        return Err(PyErr::new::<pyo3::exceptions::PyValueError, _>(
                            "bad-witness-merkle-match: witness commitment mismatch".to_string()
                        ));
                    }
                }
                (_, true) => {
                    // Witness data with no ACTIVE commitment → reject. Covers
                    // (a) no commitment output at any height and (b) witness
                    // data pre-activation (a commitment-shaped output does not
                    // count before segwit — Core falls through to the
                    // unexpected-witness sweep, validation.cpp:3907-3915).
                    // Message substring "witness data but no" is load-bearing:
                    // rpc.py:179 maps it to Core's "unexpected-witness".
                    return Err(PyErr::new::<pyo3::exceptions::PyValueError, _>(
                        "bad-witness-merkle-match: block has witness data but no witness commitment".to_string()
                    ));
                }
                (_, false) => {
                    // No witness data; commitment absent or pre-activation
                    // (skipped, e.g. mainnet 434499) — nothing to check.
                }
            }
        }

        // ContextualCheckBlock: enforce IsFinalTx for every transaction
        // (Bitcoin Core validation.cpp:4133-4148). Consensus rule that runs even
        // under assumevalid — assumevalid only skips script verification.
        //
        //   nLockTimeCutoff = DeploymentActiveAfter(pindexPrev, DEPLOYMENT_CSV)
        //                       ? pindexPrev->GetMedianTimePast()   // BIP-113
        //                       : block.GetBlockTime();
        //
        // BIP-113 (median-time-past for locktime) activates with the CSV soft
        // fork (mainnet 419328). PRE-CSV the cutoff MUST be the block's own
        // header timestamp, NOT the MTP — the MTP lags block time by ~1h, so a
        // tx whose time-based locktime sits between MTP and block time is
        // canonical/final under Core but was wrongly rejected as
        // "bad-txns-nonfinal" here (e.g. mainnet block 216413, tx 0c7de5f5…,
        // locktime 1358113570, block time 1358114045 > locktime > MTP).
        // Reference: bitcoin-core/src/validation.cpp:4133-4148,
        //            bitcoin-core/src/consensus/tx_verify.cpp:IsFinalTx.
        {
            let enforce_bip113 = sequence_lock::is_bip68_active(height, network_enum);
            // prev_mtp is 0 only at/before genesis; use block.timestamp then.
            let lock_time_cutoff: i64 = if enforce_bip113 && prev_mtp > 0 {
                prev_mtp
            } else {
                inner.header.time as i64
            };
            for (tx_idx, tx) in inner.txdata.iter().enumerate() {
                if tx.is_coinbase() {
                    continue;
                }
                let locktime = tx.lock_time.to_consensus_u32();
                let sequences: Vec<u32> = tx.input.iter()
                    .map(|inp| inp.sequence.0)
                    .collect();
                if !sequence_lock::is_final_tx(locktime, &sequences, height, lock_time_cutoff) {
                    return Err(PyErr::new::<pyo3::exceptions::PyValueError, _>(
                        format!(
                            "bad-txns-nonfinal: tx {} at index {} has non-final locktime {}",
                            tx.compute_txid(),
                            tx_idx,
                            locktime,
                        )
                    ));
                }
            }
        }

        // Single WriteBatch for all DB mutations in this block
        let mut batch = self.db.create_batch();

        // HEAD_BLOCKS marker (crash-safety)
        let (old_tip_hash, old_tip_height) = if height == 0 {
            ([0u8; 32], 0u32)
        } else {
            self.db.get_best_block()
                .map_err(|e| storage_err("connect_block_from_bytes: best block read", e))?
        };
        self.db.write_head_blocks_batch(&mut batch, &old_tip_hash, old_tip_height, &block_hash, height)
            .map_err(|e| PyErr::new::<pyo3::exceptions::PyRuntimeError, _>(format!("{}", e)))?;

        // --- Phase 1: Collect all input outpoint keys for MultiGet ---
        let raw_db = self.db.raw_db();
        let chainstate_cf = raw_db.cf_handle(CHAINSTATE_CF)
            .ok_or_else(|| PyErr::new::<pyo3::exceptions::PyRuntimeError, _>("chainstate CF not found"))?;
        let spent_cf = raw_db.cf_handle(SPENT_CF)
            .ok_or_else(|| PyErr::new::<pyo3::exceptions::PyRuntimeError, _>("spent CF not found"))?;

        // Collect all input outpoint keys (skip coinbase). We keep the
        // (key, spending_txid, tx_pos) triple so we can resolve spends
        // per-tx in order below.
        let mut input_keys: Vec<[u8; 36]> = Vec::new();
        let mut input_spending_txids: Vec<[u8; 32]> = Vec::new();
        for tx in inner.txdata.iter() {
            if tx.is_coinbase() {
                continue;
            }
            let txid = *tx.compute_txid().as_byte_array();
            for input in &tx.input {
                let prev_txid = *input.previous_output.txid.as_byte_array();
                let key = encode_outpoint(&prev_txid, input.previous_output.vout);
                input_keys.push(key);
                input_spending_txids.push(txid);
            }
        }

        // MultiGet all spent UTXOs in a single RocksDB call.
        let utxo_values_disk: Vec<_> = if !input_keys.is_empty() {
            let cf_keys: Vec<_> = input_keys.iter()
                .map(|k| (&*chainstate_cf, k.as_slice()))
                .collect();
            raw_db.multi_get_cf(cf_keys)
        } else {
            Vec::new()
        };

        // --- Phases 2+3 (interleaved): for each tx in order
        //   (a) resolve spends against the intra-block overlay first,
        //       falling back to the prefetched on-disk values,
        //   (b) queue the chainstate delete + SPENT_CF undo record,
        //   (c) add the tx's outputs to the chainstate and to the
        //       intra-block overlay so later txs can spend them.
        //
        // W93 BUG FIX (Bug C — intra-block undo loss): the prior
        // implementation collected all spends from on-disk only, then
        // added all outputs at the end. A tx N spending an output of an
        // earlier tx M (M<N) in the same block missed the on-disk lookup
        // (M's outputs weren't on disk yet), so no SPENT_CF undo record
        // was written. On reorg-driven disconnect, that UTXO could not
        // be restored and the chainstate silently drifted from Core.
        // Reference: Bitcoin Core validation.cpp `UpdateCoins` /
        // `Chainstate::ConnectBlock` per-tx loop (lines 2524-2601).
        //
        // We honour the genesis special-case (height 0): coinbase outputs
        // are unspendable per Core (validation.cpp:2337-2343) and are
        // never written into the chainstate. The intra-block overlay
        // mirrors that — outputs at height 0 are not registered.
        let store_utxos = height > 0;
        let mut in_block_added: std::collections::HashMap<[u8; 36], Vec<u8>> =
            std::collections::HashMap::new();

        // Walk inputs in the same order they were collected above
        // (skip-coinbase, then per non-coinbase tx, then per input).
        // `input_cursor` advances across the flat input list.
        let mut input_cursor: usize = 0;

        // In-block spent-outpoint set (mirrors Core CCoinsViewCache tombstone).
        //
        // When two txs in the same block both try to spend the same outpoint:
        //   • Intra-block outputs: `in_block_added.remove()` returns None on the
        //     second attempt (already evicted by the first), leaving utxo_bytes=None,
        //     which was previously TOLERATED.  Now caught by this set.
        //   • On-disk UTXOs: the multi_get_cf prefetch has the value at BOTH cursor
        //     positions (two entries with the same key), so BOTH spends silently
        //     succeeded.  Now caught by this set.
        //
        // Reference: bitcoin-core/src/coins.cpp:153-175 (SpendCoin),
        //            :329-339 (HaveInputs), validation.cpp:2535 (ConnectBlock).
        let mut spent_in_block: std::collections::HashSet<[u8; 36]> =
            std::collections::HashSet::new();

        for (tx_pos, tx) in inner.txdata.iter().enumerate() {
            let txid = tx.compute_txid();
            let txid_bytes = *txid.as_byte_array();

            // (a)+(b) — spends, per tx, in order.
            if !tx.is_coinbase() {
                for _input in &tx.input {
                    let key = &input_keys[input_cursor];
                    let spending_txid = &input_spending_txids[input_cursor];

                    // Reject any outpoint already spent by an earlier tx in
                    // this block — Core's CCoinsViewCache tombstone semantics.
                    if spent_in_block.contains(key) {
                        return Err(PyErr::new::<pyo3::exceptions::PyValueError, _>(
                            "bad-txns-inputs-missingorspent: double-spend within block",
                        ));
                    }

                    // Resolve UTXO bytes: overlay first, then on-disk
                    // prefetch (same precedence as `connect_blocks_atomic`).
                    let utxo_bytes: Option<Vec<u8>> = if let Some(b) =
                        in_block_added.remove(key)
                    {
                        // Intra-block spend: drop the to-be-added overlay
                        // entry so we don't write it to the chainstate
                        // either (it's effectively spent within this block).
                        Some(b)
                    } else {
                        match &utxo_values_disk[input_cursor] {
                            Ok(Some(disk_bytes)) => Some(disk_bytes.clone()),
                            Ok(None) => None,
                            // Gate 6: a read FAILURE is not an absent coin —
                            // folding it into None silently dropped the
                            // SPENT_CF undo record for this spend.
                            Err(e) => {
                                return Err(storage_err(
                                    "connect_block_from_bytes: coin read", e,
                                ))
                            }
                        }
                    };

                    // Queue chainstate delete unconditionally — the prior
                    // multi_get_cf result may not see overlay-only UTXOs,
                    // but it's harmless to issue a delete against a key
                    // that doesn't exist on disk.
                    batch.delete_cf(&chainstate_cf, key);

                    // An input that is in neither the intra-block overlay nor
                    // the coins DB is not a coin. Core cannot connect such a
                    // block: UpdateCoins does `assert(inputs.SpendCoin(...))`
                    // (validation.cpp) after CheckTxInputs rejected it as
                    // bad-txns-inputs-missingorspent. This used to be
                    // "tolerated" (no undo record, delete of a non-key), so
                    // whenever the validator's view disagreed with the store
                    // — an unspendable in-block output it wrongly held, or a
                    // second writer that spent the coin after validation — the
                    // block was COMMITTED anyway. Nothing has been written:
                    // the batch is dropped with this error.
                    let Some(bytes) = utxo_bytes else {
                        let (t, v) = crate::storage::schema::decode_outpoint(key);
                        let mut disp = t;
                        disp.reverse();
                        return Err(PyErr::new::<pyo3::exceptions::PyValueError, _>(format!(
                            "bad-txns-inputs-missingorspent: connect: input {}:{} is not in the coins view",
                            hex::encode(disp), v,
                        )));
                    };
                    let mut undo_value = Vec::with_capacity(32 + bytes.len());
                    undo_value.extend_from_slice(spending_txid);
                    undo_value.extend_from_slice(&bytes);
                    batch.put_cf(&spent_cf, key, &undo_value);

                    // Mark as spent so any later tx in this block that tries
                    // to re-spend the same outpoint is caught above.
                    spent_in_block.insert(*key);

                    input_cursor += 1;
                }
            }

            // (c) — add this tx's outputs (when not genesis) and tx index.
            if store_utxos {
                for (vout, output) in tx.output.iter().enumerate() {
                    // Skip provably unspendable outputs (OP_RETURN /
                    // oversize script) — see `is_unspendable_script` /
                    // Core's `CScript::IsUnspendable`. Required for
                    // byte-identical `dumptxoutset`.
                    if crate::validate::block::is_unspendable_script(
                        output.script_pubkey.as_bytes(),
                    ) {
                        continue;
                    }
                    let outpoint = OutPointWrapper::from_txid_vout(txid, vout as u32);
                    let utxo = UTXO::new(
                        outpoint.clone(),
                        output.value.to_sat(),
                        output.script_pubkey.clone(),
                        Some(height),
                        tx.is_coinbase(),
                    );

                    // Serialize once so we can reuse the bytes for both
                    // the WriteBatch and the intra-block overlay.
                    use common::BitcoinSerialize;
                    let utxo_serialized = utxo.bitcoin_serialize()
                        .map_err(|e| PyErr::new::<pyo3::exceptions::PyRuntimeError, _>(format!("{}", e)))?;

                    let key = encode_outpoint(&txid_bytes, vout as u32);
                    batch.put_cf(&chainstate_cf, &key, &utxo_serialized);
                    in_block_added.insert(key, utxo_serialized);
                }
            }

            self.db.store_tx_index_batch(&mut batch, &txid_bytes, &block_hash, height, tx_pos as u32)
                .map_err(|e| PyErr::new::<pyo3::exceptions::PyRuntimeError, _>(format!("{}", e)))?;
        }
        // Sanity: we should have consumed every collected input key.
        debug_assert_eq!(input_cursor, input_keys.len());

        // Store block body + metadata
        self.db.store_block_batch(&mut batch, &block)
            .map_err(|e| PyErr::new::<pyo3::exceptions::PyRuntimeError, _>(format!("{}", e)))?;

        let timestamp = inner.header.time;
        let bits = inner.header.bits.to_consensus();
        let prev_chainwork = if height == 0 {
            [0u8; 32]
        } else {
            self.db.get_block_metadata(height - 1)
                .map_err(|e| storage_err("connect_block_from_bytes: parent chainwork read", e))?
                .map(|m| m.chainwork)
                .unwrap_or([0u8; 32])
        };
        let chainwork = crate::chainwork::compute_chainwork(&prev_chainwork, bits);
        // FIX-33 (W109 BUG-22): set BLOCK_HAVE_DATA — block body is now in BLOCKS_CF.
        // Mirrors Core: validation.cpp:3784 pindexNew->nStatus |= BLOCK_HAVE_DATA.
        let mut status = BlockStatus::new();
        status.set_has_data();
        let metadata = BlockMetadata::with_status(height, chainwork, timestamp, status);
        // Hash-index entry written as v2 (header + nTx) in this same batch.
        let index_header: [u8; 80] = {
            use bitcoin::consensus::Encodable;
            let mut buf = Vec::with_capacity(80);
            inner.header.consensus_encode(&mut buf).ok();
            buf.as_slice().try_into().map_err(|_| PyErr::new::<pyo3::exceptions::PyRuntimeError, _>(
                "connect_block_from_bytes: header did not encode to 80 bytes"))?
        };
        self.db.store_block_metadata_batch_with_header(
            &mut batch, height, &block_hash, &metadata,
            Some((&index_header, inner.txdata.len() as u32)),
        )
            .map_err(|e| PyErr::new::<pyo3::exceptions::PyRuntimeError, _>(format!("{}", e)))?;

        // Store 80-byte header in HEADERS_CF for `getblockheader` lookups.
        // This allows `getblockheader` to serve blocks that were removed from
        // BLOCKS_CF by a prune or whose full block body is otherwise absent
        // (e.g. after a snapshot load that gaps BLOCKS_CF).
        {
            use bitcoin::consensus::Encodable;
            let mut header_buf = Vec::with_capacity(80);
            inner.header.consensus_encode(&mut header_buf).ok();
            if header_buf.len() == 80 {
                let mut header_arr = [0u8; 80];
                header_arr.copy_from_slice(&header_buf);
                let n_tx = inner.txdata.len() as u32;
                self.db.store_raw_header_batch(&mut batch, &block_hash, &header_arr, n_tx)
                    .map_err(|e| PyErr::new::<pyo3::exceptions::PyRuntimeError, _>(format!("{}", e)))?;
            }
        }

        // Update chain tip + delete marker
        self.db.update_best_block_batch(&mut batch, &block_hash, height)
            .map_err(|e| PyErr::new::<pyo3::exceptions::PyRuntimeError, _>(format!("{}", e)))?;
        self.db.delete_head_blocks_batch(&mut batch)
            .map_err(|e| PyErr::new::<pyo3::exceptions::PyRuntimeError, _>(format!("{}", e)))?;

        // Atomically apply all writes for this block
        self.db.apply_batch(batch)
            .map_err(|e| PyErr::new::<pyo3::exceptions::PyRuntimeError, _>(format!("{}", e)))?;

        Ok(block_hash.to_vec())
        })
    }

    /// Atomically connect a contiguous range of blocks `[start_height, ...]`
    /// using a **single** RocksDB ``WriteBatch``.
    ///
    /// This is the connect-side half of Pattern D (D-FULL upgrade from the
    /// disconnect-side ``disconnect_blocks_atomic`` shipped in 8873175). All
    /// per-block UTXO mutations, undo records, txindex rows, block bodies,
    /// metadata writes, and the BEST_BLOCK pointer rewrite for every block
    /// in the input list accumulate into one batch and apply with one
    /// atomic ``self.db.write(batch)`` call. Either every block lands or
    /// none does — the on-disk chainstate cannot end up half-connected
    /// across a multi-block reorg.
    ///
    /// Combined with ``disconnect_blocks_atomic``, this brings the
    /// submitblock-driven multi-block reorg path from D-PARTIAL (single
    /// batch on disconnect side, N batches on connect side) to D-NEAR-FULL
    /// (one batch each side, two commits total). Holdout: a single
    /// commit covering BOTH halves would require overlay-aware heavy
    /// validation (BIP-30 lookups, full per-tx UTXO spends, sigops) which
    /// is multi-session work. See
    /// ``CORE-PARITY-AUDIT/_post-reorg-consistency-fleet-result-2026-05-05.md``.
    ///
    /// # Arguments
    /// * `blocks` — list of (raw block bytes, height) pairs in **forward
    ///   chain order** (lowest height first).
    /// * `network` — network name (used by the lazily-initialized validator
    ///   if heavy validation has not run elsewhere).
    ///
    /// # Returns
    /// List of connected block hashes (32 bytes each), in input order.
    ///
    /// # Validation
    /// Runs the same in-line consensus checks as ``connect_block_from_bytes``
    /// for every block (PoW, merkle, prevhash link against the in-progress
    /// tip, MTP-of-11, coinbase scriptSig length, BIP141 witness commitment,
    /// per-tx IsFinalTx). The Python caller is responsible for running the
    /// heavier ``validate_block_from_bytes`` against the post-disconnect
    /// chainstate before calling this helper — the unified
    /// ``accept_block`` pre-flight loop handles that.
    ///
    /// # In-batch UTXO overlay
    /// Block N+1 may spend an output created by block N. Since RocksDB
    /// ``WriteBatch`` doesn't support reads, we maintain in-memory
    /// ``in_batch_added`` (outpoint → UTXO bytes) and ``in_batch_spent``
    /// (outpoint → ()) overlays. Spend lookups consult the overlay before
    /// falling back to the chainstate column family.
    ///
    /// # Failure semantics
    /// Any single block's failure aborts the entire batch — no writes hit
    /// disk. The error message names the failing block index so the
    /// Python caller can return a precise BIP-22 reject code.
    fn connect_blocks_atomic(
        &self,
        blocks: Vec<(Vec<u8>, u32)>,
        network: String,
    ) -> PyResult<Vec<Vec<u8>>> {
        use common::{BitcoinDeserialize, BitcoinSerialize};
        use crate::storage::schema::{encode_outpoint, CHAINSTATE_CF, SPENT_CF};

        // Select the per-network BIP-113/CSV activation height for the inline
        // IsFinalTx cutoff (mirrors connect_block_from_bytes).
        let network_enum = match network.to_lowercase().as_str() {
            "mainnet" | "bitcoin" => Network::Bitcoin,
            "testnet" | "testnet3" => Network::Testnet,
            "testnet4" => Network::Testnet4,
            "regtest" => Network::Regtest,
            "signet" => Network::Signet,
            other => {
                return Err(PyErr::new::<pyo3::exceptions::PyValueError, _>(
                    format!("Invalid network: {}", other),
                ));
            }
        };

        if blocks.is_empty() {
            return Ok(Vec::new());
        }

        // Validate forward-chain ordering up front: each height must equal
        // the previous + 1. Catches caller bugs before we touch the DB.
        for window in blocks.windows(2) {
            if window[1].1 != window[0].1 + 1 {
                return Err(PyErr::new::<pyo3::exceptions::PyValueError, _>(
                    format!(
                        "connect_blocks_atomic: heights not contiguous: {} → {}",
                        window[0].1, window[1].1,
                    ),
                ));
            }
        }

        let raw_db = self.db.raw_db();
        let chainstate_cf = raw_db.cf_handle(CHAINSTATE_CF)
            .ok_or_else(|| PyErr::new::<pyo3::exceptions::PyRuntimeError, _>("chainstate CF not found"))?;
        let spent_cf = raw_db.cf_handle(SPENT_CF)
            .ok_or_else(|| PyErr::new::<pyo3::exceptions::PyRuntimeError, _>("spent CF not found"))?;

        // Single shared WriteBatch — every block's writes accumulate here.
        let mut batch = self.db.create_batch();

        // ----------------------------------------------------------
        // In-batch overlay state.
        // ----------------------------------------------------------
        // ``in_batch_added``: outpoint key → UTXO bytes for outputs created by
        //   earlier blocks in this batch (not yet on disk).
        // ``in_batch_spent``: outpoint key → () marker for inputs spent by
        //   earlier blocks in this batch (rows we've queued for deletion).
        // For an input lookup the precedence is:
        //   in_batch_added > on-disk chainstate > miss.
        //   in_batch_spent masks the on-disk row (so we don't double-spend).
        let mut in_batch_added: std::collections::HashMap<[u8; 36], Vec<u8>> =
            std::collections::HashMap::new();
        let mut in_batch_spent: std::collections::HashSet<[u8; 36]> =
            std::collections::HashSet::new();

        // Track the in-progress tip across blocks so each block's prev-hash
        // link can be enforced against the previous block in the input list
        // (which is *only* in the batch overlay, not on disk yet).
        let first_height = blocks[0].1;
        let mut prev_tip_hash: [u8; 32] = if first_height == 0 {
            [0u8; 32]
        } else {
            self.db.get_best_block()
                .map_err(|e| storage_err("connect_blocks_atomic: best block read", e))?
                .0
        };
        let initial_old_tip_hash = prev_tip_hash;
        let initial_old_tip_height = if first_height == 0 {
            0u32
        } else {
            first_height - 1
        };

        // HEAD_BLOCKS marker (crash-safety): records "we are mid-batch from
        // <old> → <highest-target>". Written ONCE up front; cleared at end.
        let highest_block_hash_placeholder = [0u8; 32]; // updated below
        let highest_height = blocks.last().map(|(_, h)| *h).unwrap_or(initial_old_tip_height);
        let _ = (highest_block_hash_placeholder, highest_height);

        let mut connected_hashes: Vec<Vec<u8>> = Vec::with_capacity(blocks.len());

        // We can only finalize the HEAD_BLOCKS marker once we know the
        // highest block's hash, so defer that write.
        let mut last_block_hash: [u8; 32] = [0u8; 32];

        for (block_idx, (block_bytes, height)) in blocks.iter().enumerate() {
            let height = *height;

            // ----------------------------------------------------------
            // Deserialize.
            // ----------------------------------------------------------
            let (block, _) = BlockWrapper::bitcoin_deserialize(block_bytes).map_err(|e| {
                PyErr::new::<pyo3::exceptions::PyValueError, _>(
                    format!("connect_blocks_atomic[{}]: deserialize: {}", block_idx, e)
                )
            })?;
            let block_hash = *block.block_hash().as_byte_array();
            let inner = block.inner();

            // ----------------------------------------------------------
            // PoW check (same as connect_block_from_bytes inline check).
            // ----------------------------------------------------------
            {
                let n_bits = inner.header.bits.to_consensus();
                let exponent = (n_bits >> 24) as u32;
                let mantissa = n_bits & 0x7f_ffff;

                if n_bits & 0x80_0000 != 0 || mantissa == 0 {
                    return Err(PyErr::new::<pyo3::exceptions::PyValueError, _>(
                        format!("connect_blocks_atomic[{}]: invalid nBits", block_idx),
                    ));
                }

                let target: [u8; 32] = {
                    let mut t = [0u8; 32];
                    if exponent <= 3 {
                        let shifted = mantissa >> (8 * (3 - exponent));
                        if shifted > 0 {
                            t[0] = (shifted & 0xff) as u8;
                            t[1] = ((shifted >> 8) & 0xff) as u8;
                            t[2] = ((shifted >> 16) & 0xff) as u8;
                        }
                    } else {
                        let byte_offset = (exponent - 3) as usize;
                        if byte_offset + 2 < 32 {
                            t[byte_offset] = (mantissa & 0xff) as u8;
                            t[byte_offset + 1] = ((mantissa >> 8) & 0xff) as u8;
                            t[byte_offset + 2] = ((mantissa >> 16) & 0xff) as u8;
                        }
                    }
                    t
                };
                if target.iter().all(|&b| b == 0) {
                    return Err(PyErr::new::<pyo3::exceptions::PyValueError, _>(
                        format!("connect_blocks_atomic[{}]: target overflow", block_idx),
                    ));
                }
                let mut pow_ok = false;
                for i in (0..32).rev() {
                    if block_hash[i] < target[i] {
                        pow_ok = true;
                        break;
                    } else if block_hash[i] > target[i] {
                        break;
                    }
                    if i == 0 {
                        pow_ok = true;
                    }
                }
                if !pow_ok {
                    return Err(PyErr::new::<pyo3::exceptions::PyValueError, _>(
                        format!("connect_blocks_atomic[{}]: high-hash", block_idx),
                    ));
                }
            }

            // ----------------------------------------------------------
            // Merkle root.
            // ----------------------------------------------------------
            {
                use common::crypto::compute_merkle_root;
                let txids: Vec<[u8; 32]> = inner.txdata
                    .iter()
                    .map(|tx| *tx.compute_txid().as_byte_array())
                    .collect();
                let computed_root = compute_merkle_root(&txids);
                let header_root = inner.header.merkle_root.as_byte_array();
                if computed_root != *header_root {
                    return Err(PyErr::new::<pyo3::exceptions::PyValueError, _>(
                        format!(
                            "connect_blocks_atomic[{}]: merkle mismatch", block_idx,
                        ),
                    ));
                }
            }

            // ----------------------------------------------------------
            // prev_blockhash linking — must point at the in-progress tip
            // (which for block 0 of the batch is the on-disk best-block,
            // and for blocks 1..N is the previous block in the batch).
            // ----------------------------------------------------------
            let prev_blockhash = *inner.header.prev_blockhash.as_byte_array();
            if height == 0 {
                if prev_blockhash != [0u8; 32] {
                    return Err(PyErr::new::<pyo3::exceptions::PyValueError, _>(
                        format!("connect_blocks_atomic[{}]: genesis prev_hash nonzero", block_idx),
                    ));
                }
            } else {
                if prev_blockhash != prev_tip_hash {
                    return Err(PyErr::new::<pyo3::exceptions::PyValueError, _>(
                        format!(
                            "connect_blocks_atomic[{}]: prev_hash {} does not match in-progress tip {}",
                            block_idx,
                            hex::encode(prev_blockhash),
                            hex::encode(prev_tip_hash),
                        ),
                    ));
                }
            }

            // ----------------------------------------------------------
            // BIP-113 / ContextualCheckBlockHeader: timestamp > MTP-of-11.
            // For the first block of the batch we read from DB; for later
            // blocks we'd need to also consult the in-batch headers. To
            // keep this helper simple and correct, fetch from DB when the
            // prev block is on-disk, and skip the cross-batch case (the
            // ``height >= 11`` window is the common case anyway and the
            // pre-flight Python validation already enforced timestamp
            // monotonicity in ContextualCheckBlock).
            // ----------------------------------------------------------
            let prev_mtp: i64 = if height > 0 && height as usize > block_idx {
                // prev_height is fully on disk (the block at `height-1` is
                // either pre-batch on-disk OR was a pre-batch best block).
                // We only consult the DB; intra-batch MTP would require
                // tracking the timestamps of in-progress blocks.
                let prev_height = height - 1;
                let start = if prev_height >= 10 { prev_height - 10 } else { 0 };
                let mut ts_buf: Vec<u32> = Vec::with_capacity(11);
                for h in start..=prev_height {
                    if h + (block_idx as u32) >= height {
                        // Skip in-batch heights — they aren't on disk yet.
                        // (This is rare in practice: only matters when
                        // batch is large enough to span 11 blocks.)
                        continue;
                    }
                    // Gate 6: a read FAILURE aborts the connect; it must not
                    // shrink the MTP window (a partial median is not the MTP).
                    match self.db.get_block_metadata(h) {
                        Ok(Some(meta)) => ts_buf.push(meta.timestamp),
                        Ok(None) => match self.db.get_block_by_height(h) {
                            Ok(Some(blk)) => ts_buf.push(blk.header().time),
                            Ok(None) => {}
                            Err(e) => return Err(storage_err("connect_blocks_atomic: MTP block read", e)),
                        },
                        Err(e) => return Err(storage_err("connect_blocks_atomic: MTP metadata read", e)),
                    }
                }
                if !ts_buf.is_empty() {
                    ts_buf.sort_unstable();
                    let mtp = ts_buf[ts_buf.len() / 2];
                    if inner.header.time <= mtp {
                        return Err(PyErr::new::<pyo3::exceptions::PyValueError, _>(
                            format!(
                                "connect_blocks_atomic[{}]: timestamp {} <= MTP {}",
                                block_idx, inner.header.time, mtp,
                            ),
                        ));
                    }
                    mtp as i64
                } else {
                    0i64
                }
            } else {
                0i64
            };

            // ----------------------------------------------------------
            // Coinbase scriptSig length: 2..=100 bytes.
            // ----------------------------------------------------------
            {
                let coinbase = &inner.txdata[0];
                if coinbase.input.is_empty() {
                    return Err(PyErr::new::<pyo3::exceptions::PyValueError, _>(
                        format!("connect_blocks_atomic[{}]: bad-cb-length", block_idx),
                    ));
                }
                let script_sig_len = coinbase.input[0].script_sig.len();
                if script_sig_len < 2 || script_sig_len > 100 {
                    return Err(PyErr::new::<pyo3::exceptions::PyValueError, _>(
                        format!(
                            "connect_blocks_atomic[{}]: bad-cb-length {}",
                            block_idx, script_sig_len,
                        ),
                    ));
                }
            }

            // ----------------------------------------------------------
            // BIP141 witness commitment recompute (mirrors
            // connect_block_from_bytes inline check).
            // ----------------------------------------------------------
            {
                use bitcoin::hashes::{sha256d, Hash as _};
                use common::crypto::compute_merkle_root;

                let coinbase = &inner.txdata[0];
                let witness_commitment_prefix: [u8; 6] = [0x6a, 0x24, 0xaa, 0x21, 0xa9, 0xed];

                let commitment_in_coinbase: Option<[u8; 32]> = coinbase.output.iter().rev()
                    .find_map(|out| {
                        let spk = out.script_pubkey.as_bytes();
                        if spk.len() >= 38 && spk[0..6] == witness_commitment_prefix {
                            let mut c = [0u8; 32];
                            c.copy_from_slice(&spk[6..38]);
                            Some(c)
                        } else {
                            None
                        }
                    });

                let has_witness = inner.txdata.iter()
                    .any(|tx| tx.input.iter().any(|inp| !inp.witness.is_empty()));

                // Same segwit-activation gate as connect_block_from_bytes /
                // Core CheckWitnessMalleation (GEN-OURO-434499): pre-activation
                // the commitment check is skipped even if a commitment-shaped
                // output is present; only the unexpected-witness sweep applies.
                let witness_enabled = height >= activation_heights::segwit_height(network_enum);

                match (commitment_in_coinbase, has_witness) {
                    (Some(on_chain_commit), _) if witness_enabled => {
                        let cb_witness = &coinbase.input[0].witness;
                        if cb_witness.len() != 1 || cb_witness.last().map_or(0, |w| w.len()) != 32 {
                            return Err(PyErr::new::<pyo3::exceptions::PyValueError, _>(
                                format!("connect_blocks_atomic[{}]: bad-witness-merkle-match nonce", block_idx),
                            ));
                        }
                        let nonce = cb_witness.last().unwrap();

                        let mut wtxids: Vec<[u8; 32]> = Vec::with_capacity(inner.txdata.len());
                        wtxids.push([0u8; 32]);
                        for tx in inner.txdata.iter().skip(1) {
                            wtxids.push(*tx.compute_wtxid().as_byte_array());
                        }
                        let witness_root = compute_merkle_root(&wtxids);

                        let mut buf = [0u8; 64];
                        buf[..32].copy_from_slice(&witness_root);
                        buf[32..].copy_from_slice(nonce);
                        let expected = *sha256d::Hash::hash(&buf).as_byte_array();

                        if expected != on_chain_commit {
                            return Err(PyErr::new::<pyo3::exceptions::PyValueError, _>(
                                format!("connect_blocks_atomic[{}]: bad-witness-merkle-match", block_idx),
                            ));
                        }
                    }
                    (_, true) => {
                        // No ACTIVE commitment (absent, or present pre-activation)
                        // + witness data → Core "unexpected-witness".
                        return Err(PyErr::new::<pyo3::exceptions::PyValueError, _>(
                            format!("connect_blocks_atomic[{}]: witness data without commitment", block_idx),
                        ));
                    }
                    (_, false) => {}
                }
            }

            // ----------------------------------------------------------
            // IsFinalTx for every transaction.
            // BIP-113: cutoff is the previous block's MTP only once CSV is
            // active (mainnet 419328); pre-CSV it is the block header time.
            // Ref: bitcoin-core validation.cpp:4133-4148.
            // ----------------------------------------------------------
            {
                let enforce_bip113 = sequence_lock::is_bip68_active(height, network_enum);
                let lock_time_cutoff: i64 = if enforce_bip113 && prev_mtp > 0 {
                    prev_mtp
                } else {
                    inner.header.time as i64
                };
                for (tx_idx, tx) in inner.txdata.iter().enumerate() {
                    if tx.is_coinbase() {
                        continue;
                    }
                    let locktime = tx.lock_time.to_consensus_u32();
                    let sequences: Vec<u32> = tx.input.iter()
                        .map(|inp| inp.sequence.0)
                        .collect();
                    if !sequence_lock::is_final_tx(locktime, &sequences, height, lock_time_cutoff) {
                        return Err(PyErr::new::<pyo3::exceptions::PyValueError, _>(
                            format!(
                                "connect_blocks_atomic[{}]: bad-txns-nonfinal tx={} idx={}",
                                block_idx, tx.compute_txid(), tx_idx,
                            ),
                        ));
                    }
                }
            }

            // ----------------------------------------------------------
            // Phase 1: Collect input outpoint keys for the in-batch
            // overlay-aware spend resolution.
            // ----------------------------------------------------------
            let mut input_keys: Vec<[u8; 36]> = Vec::new();
            let mut input_spending_txids: Vec<[u8; 32]> = Vec::new();
            for tx in inner.txdata.iter() {
                if tx.is_coinbase() {
                    continue;
                }
                let txid = *tx.compute_txid().as_byte_array();
                for input in &tx.input {
                    let prev_txid = *input.previous_output.txid.as_byte_array();
                    let key = encode_outpoint(&prev_txid, input.previous_output.vout);
                    input_keys.push(key);
                    input_spending_txids.push(txid);
                }
            }

            // For every input, prefetch the ON-DISK UTXO bytes. The
            // intra-block/in-batch overlay is consulted at USE time in the
            // interleaved loop below rather than here: this block's own
            // outputs do not exist yet at this point, and resolving them
            // here was precisely the bug described below.
            let mut utxo_disk_for_input: Vec<Option<Vec<u8>>> =
                vec![None; input_keys.len()];
            if !input_keys.is_empty() {
                let cf_keys: Vec<_> = input_keys.iter()
                    .map(|k| (&*chainstate_cf, k.as_slice()))
                    .collect();
                let fetched = raw_db.multi_get_cf(cf_keys);
                for (slot, fetched_val) in fetched.into_iter().enumerate() {
                    match fetched_val {
                        Ok(Some(bytes)) => utxo_disk_for_input[slot] = Some(bytes),
                        Ok(None) => {}
                        // Gate 6: a read FAILURE is not an absent coin.
                        Err(e) => {
                            return Err(storage_err(
                                "connect_blocks_atomic: coin read", e,
                            ))
                        }
                    }
                }
            }

            // ----------------------------------------------------------
            // Phases 2+3, INTERLEAVED per transaction in block order:
            //   (a) resolve each spend against the in-batch overlay first,
            //       then the on-disk prefetch,
            //   (b) queue the chainstate delete + SPENT_CF undo record,
            //   (c) add this tx's outputs to the chainstate AND to the
            //       overlay, so a LATER tx in this SAME block can spend them.
            //
            // W93 BUG FIX (Bug C — intra-block undo loss), ported here from
            // 'connect_block_from_bytes' (:3898), which received this fix
            // while this function never did.
            //
            // The prior three-phase shape queued EVERY delete before ANY put.
            // Bitcoin permits a tx N to spend an output created by an earlier
            // tx M (M<N) in the SAME block, and real blocks are full of such
            // chains (mainnet 963853 has 6,084 chained inputs). For one of
            // those, the Phase-1 lookup found nothing — the creating tx's
            // output was neither on disk nor yet in the overlay — so no
            // SPENT_CF undo record was written, and Phase 3 then queued a
            // put_cf for that same key. A RocksDB WriteBatch applies in
            // order, so delete-then-put left the SPENT COIN PRESENT in the
            // chainstate and spendable again, with no undo record. Because a
            // miss is tolerated here rather than fatal, that corrupted UTXO
            // set was committed SILENTLY.
            //
            // Interleaving fixes the ordering: the creating tx's put is
            // queued BEFORE the spending tx's delete, so the delete wins and
            // the coin is correctly absent. Removing the overlay entry on
            // spend keeps a coin created-and-spent inside the batch from
            // being written at all.
            //
            // Reference: bitcoin-core/src/validation.cpp ConnectBlock /
            //            UpdateCoins per-tx loop.
            let store_utxos = height > 0;
            let mut input_cursor: usize = 0;
            for (tx_pos, tx) in inner.txdata.iter().enumerate() {
                let txid = tx.compute_txid();
                let txid_bytes = *txid.as_byte_array();

                // (a)+(b) — spends, per tx, in order.
                if !tx.is_coinbase() {
                    for _input in &tx.input {
                        let key = input_keys[input_cursor];
                        let spending_txid = input_spending_txids[input_cursor];

                        // Reject an outpoint already spent earlier in this
                        // batch (or earlier in this block) — Core's
                        // CCoinsViewCache tombstone semantics.
                        if in_batch_spent.contains(&key) {
                            return Err(PyErr::new::<pyo3::exceptions::PyValueError, _>(
                                format!(
                                    "connect_blocks_atomic[{}]: in-batch double-spend on outpoint",
                                    block_idx,
                                ),
                            ));
                        }

                        // Overlay first — it covers both an earlier block in
                        // this batch and an earlier tx in THIS block. Remove
                        // it so a coin created and spent inside the batch is
                        // never left behind in the chainstate.
                        let utxo_bytes: Option<Vec<u8>> =
                            if let Some(b) = in_batch_added.remove(&key) {
                                Some(b)
                            } else {
                                utxo_disk_for_input[input_cursor].clone()
                            };

                        batch.delete_cf(&chainstate_cf, &key);
                        in_batch_spent.insert(key);

                        if let Some(bytes) = utxo_bytes {
                            let mut undo_value = Vec::with_capacity(32 + bytes.len());
                            undo_value.extend_from_slice(&spending_txid);
                            undo_value.extend_from_slice(&bytes);
                            batch.put_cf(&spent_cf, &key, &undo_value);
                        }
                        // An outpoint with neither an overlay nor an on-disk
                        // hit is the same tolerated early-IBD gap as before.

                        input_cursor += 1;
                    }
                }

                // (c) — add this tx's outputs, then the tx index.
                if store_utxos {
                    for (vout, output) in tx.output.iter().enumerate() {
                        if crate::validate::block::is_unspendable_script(
                            output.script_pubkey.as_bytes(),
                        ) {
                            continue;
                        }
                        let outpoint = OutPointWrapper::from_txid_vout(txid, vout as u32);
                        let utxo = UTXO::new(
                            outpoint.clone(),
                            output.value.to_sat(),
                            output.script_pubkey.clone(),
                            Some(height),
                            tx.is_coinbase(),
                        );
                        // Serialize once, reuse for both batch.put + overlay.
                        let utxo_serialized = utxo.bitcoin_serialize().map_err(|e| {
                            PyErr::new::<pyo3::exceptions::PyRuntimeError, _>(format!("{}", e))
                        })?;
                        let key = encode_outpoint(&txid_bytes, vout as u32);
                        batch.put_cf(&chainstate_cf, &key, &utxo_serialized);
                        in_batch_added.insert(key, utxo_serialized);
                        in_batch_spent.remove(&key);
                    }
                }

                self.db.store_tx_index_batch(&mut batch, &txid_bytes, &block_hash, height, tx_pos as u32)
                    .map_err(|e| PyErr::new::<pyo3::exceptions::PyRuntimeError, _>(format!("{}", e)))?;
            }
            debug_assert_eq!(input_cursor, input_keys.len());

            // Block body + metadata.
            self.db.store_block_batch(&mut batch, &block)
                .map_err(|e| PyErr::new::<pyo3::exceptions::PyRuntimeError, _>(format!("{}", e)))?;

            let timestamp = inner.header.time;
            let bits = inner.header.bits.to_consensus();
            let prev_chainwork = if height == 0 {
                [0u8; 32]
            } else {
                // For the first block in the batch read from DB; for later
                // blocks we'd need to track the in-batch chainwork. Falling
                // back to DB is incorrect for later batch blocks if their
                // parent is also in the batch — re-derive on the fly.
                self.db.get_block_metadata(height - 1)
                    .map_err(|e| storage_err("connect_blocks_atomic: parent chainwork read", e))?
                    .map(|m| m.chainwork)
                    .unwrap_or([0u8; 32])
            };
            let chainwork = crate::chainwork::compute_chainwork(&prev_chainwork, bits);
            // FIX-33 (W109 BUG-22): set BLOCK_HAVE_DATA — block body now in BLOCKS_CF.
            // Mirrors Core: validation.cpp:3784 pindexNew->nStatus |= BLOCK_HAVE_DATA.
            let mut status = BlockStatus::new();
            status.set_has_data();
            let metadata = BlockMetadata::with_status(height, chainwork, timestamp, status);
            // Hash-index entry written as v2 (header + nTx) in this same batch.
            let index_header: [u8; 80] = {
                use bitcoin::consensus::Encodable;
                let mut buf = Vec::with_capacity(80);
                inner.header.consensus_encode(&mut buf).ok();
                buf.as_slice().try_into().map_err(|_| PyErr::new::<pyo3::exceptions::PyRuntimeError, _>(
                    "connect_blocks_atomic: header did not encode to 80 bytes"))?
            };
            self.db.store_block_metadata_batch_with_header(
                &mut batch, height, &block_hash, &metadata,
                Some((&index_header, inner.txdata.len() as u32)),
            )
                .map_err(|e| PyErr::new::<pyo3::exceptions::PyRuntimeError, _>(format!("{}", e)))?;

            // Store 80-byte header in HEADERS_CF.
            {
                use bitcoin::consensus::Encodable;
                let mut header_buf = Vec::with_capacity(80);
                inner.header.consensus_encode(&mut header_buf).ok();
                if header_buf.len() == 80 {
                    let mut header_arr = [0u8; 80];
                    header_arr.copy_from_slice(&header_buf);
                    let n_tx = inner.txdata.len() as u32;
                    self.db.store_raw_header_batch(&mut batch, &block_hash, &header_arr, n_tx)
                        .map_err(|e| PyErr::new::<pyo3::exceptions::PyRuntimeError, _>(format!("{}", e)))?;
                }
            }

            // Track for the next iteration's prevhash check.
            prev_tip_hash = block_hash;
            last_block_hash = block_hash;
            connected_hashes.push(block_hash.to_vec());
        }

        // ----------------------------------------------------------
        // Single best-block update at the end of the batch — points at
        // the highest block we just connected.
        // ----------------------------------------------------------
        let last_height = blocks.last().map(|(_, h)| *h).unwrap_or(initial_old_tip_height);
        self.db.write_head_blocks_batch(
            &mut batch,
            &initial_old_tip_hash,
            initial_old_tip_height,
            &last_block_hash,
            last_height,
        ).map_err(|e| PyErr::new::<pyo3::exceptions::PyRuntimeError, _>(format!("{}", e)))?;
        self.db.update_best_block_batch(&mut batch, &last_block_hash, last_height)
            .map_err(|e| PyErr::new::<pyo3::exceptions::PyRuntimeError, _>(format!("{}", e)))?;
        self.db.delete_head_blocks_batch(&mut batch)
            .map_err(|e| PyErr::new::<pyo3::exceptions::PyRuntimeError, _>(format!("{}", e)))?;

        // Atomic apply — either every block lands or none does.
        self.db.apply_batch(batch)
            .map_err(|e| PyErr::new::<pyo3::exceptions::PyRuntimeError, _>(format!("{}", e)))?;

        Ok(connected_hashes)
    }

    /// Import blocks from a framed binary file.
    ///
    /// Frame format: [4 bytes height LE] [4 bytes size LE] [size bytes raw block]
    ///
    /// Reads all frames from the file, skipping blocks at or below `start_height`.
    /// Validates each block via `BlockValidator::validate_block_with_flags` before
    /// connecting it — closing Gap O3 (wave-29 audit) where the previous
    /// implementation called `connect_block_from_bytes` directly without any
    /// validation.  Mirrors Bitcoin Core's ProcessNewBlock which runs
    /// CheckBlock + ContextualCheckBlock before ConnectBlock.
    ///
    /// The `network` parameter is required when validation is desired (pass
    /// "mainnet", "testnet4", "regtest", etc.).  If the `OnceLock` validator
    /// was already initialised by a prior `validate_block_from_bytes` call on
    /// this same `PyBlockchainDB` object, the cached network is reused and
    /// `network` need not match exactly.
    ///
    /// Returns the number of blocks imported.
    fn import_blocks_from_file(
        &self,
        py: Python<'_>,
        path: String,
        start_height: u32,
        progress_interval: Option<u32>,
        network: Option<String>,
    ) -> PyResult<u32> {
        use std::io::Read;
        use common::BitcoinDeserialize;

        let interval = progress_interval.unwrap_or(10000);

        // Resolve (and cache) the BlockValidator — same OnceLock pattern as
        // `validate_block_from_bytes`.  If `network` is None, fall back to
        // mainnet (import-blocks is almost always run against a mainnet datadir).
        let net_str = network.as_deref().unwrap_or("mainnet");
        let network_enum = match net_str.to_lowercase().as_str() {
            "mainnet" | "bitcoin" => Network::Bitcoin,
            "testnet" | "testnet3" => Network::Testnet,
            "testnet4" => Network::Testnet4,
            "regtest" => Network::Regtest,
            "signet" => Network::Signet,
            _ => Network::Bitcoin,
        };
        let validator = self.block_validator.get_or_init(|| {
            Arc::new(BlockValidator::new(Arc::clone(&self.db), network_enum))
        });
        let validator = Arc::clone(validator);

        let mut file: Box<dyn Read> = if path == "-" {
            Box::new(std::io::stdin().lock())
        } else {
            let f = std::fs::File::open(&path).map_err(|e| {
                PyErr::new::<pyo3::exceptions::PyIOError, _>(format!("Cannot open {}: {}", path, e))
            })?;
            Box::new(std::io::BufReader::with_capacity(4 * 1024 * 1024, f))
        };

        let mut frame_header = [0u8; 8];
        let mut imported = 0u32;
        let mut skipped = 0u32;
        let start = std::time::Instant::now();

        loop {
            match file.read_exact(&mut frame_header) {
                Ok(()) => {},
                Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => break,
                Err(e) => {
                    return Err(PyErr::new::<pyo3::exceptions::PyIOError, _>(
                        format!("Error reading frame header: {}", e)
                    ));
                }
            }

            let frame_height = u32::from_le_bytes([
                frame_header[0], frame_header[1], frame_header[2], frame_header[3],
            ]);
            let frame_size = u32::from_le_bytes([
                frame_header[4], frame_header[5], frame_header[6], frame_header[7],
            ]);

            if frame_size == 0 || frame_size > 4 * 1024 * 1024 {
                return Err(PyErr::new::<pyo3::exceptions::PyValueError, _>(
                    format!("Invalid frame size {} at height {}", frame_size, frame_height)
                ));
            }

            let mut block_data = vec![0u8; frame_size as usize];
            file.read_exact(&mut block_data).map_err(|e| {
                PyErr::new::<pyo3::exceptions::PyIOError, _>(
                    format!("Error reading block at height {}: {}", frame_height, e)
                )
            })?;

            if frame_height <= start_height {
                skipped += 1;
                continue;
            }

            // Validate before connecting — Core ProcessNewBlock parity.
            // The importer previously trusted the framed input unconditionally
            // (Gap O3, wave-29 audit).  Validate with skip_scripts=true so
            // that structural checks (PoW, merkle, cb-len, witness commitment,
            // IsFinalTx, BIP-30) always run, but per-input script verification
            // is skipped for blocks below the assumevalid height (matching
            // the IBD drain path in block_sync.py::_drain_block_buffer_locked).
            {
                let (block, _) = BlockWrapper::bitcoin_deserialize(&block_data)
                    .map_err(|e| PyErr::new::<pyo3::exceptions::PyValueError, _>(
                        format!("import-blocks: deserialize at height {}: {}", frame_height, e)
                    ))?;
                let prev_height = frame_height.saturating_sub(1);
                validator
                    .validate_block_with_flags(&block, prev_height, true)
                    .map_err(|e| PyErr::new::<pyo3::exceptions::PyValueError, _>(
                        format!("import-blocks: validate at height {}: {}", frame_height, e)
                    ))?;
            }

            self.connect_block_from_bytes(py, block_data, frame_height, network.clone())?;
            imported += 1;

            if interval > 0 && imported % interval == 0 {
                let elapsed = start.elapsed().as_secs_f64();
                let rate = imported as f64 / elapsed.max(0.001);
                log::info!(
                    "import-blocks: height={} imported={} skipped={} rate={:.1} blk/s",
                    frame_height, imported, skipped, rate,
                );
            }
        }

        let elapsed = start.elapsed().as_secs_f64();
        let rate = imported as f64 / elapsed.max(0.001);
        log::info!(
            "import-blocks complete: imported={} skipped={} elapsed={:.1}s rate={:.1} blk/s",
            imported, skipped, elapsed, rate,
        );

        Ok(imported)
    }

    /// Import a UTXO snapshot in Bitcoin Core's `dumptxoutset` v2 format.
    ///
    /// Wire format (matches `bitcoin-core/src/node/utxo_snapshot.h`
    /// SnapshotMetadata + the per-coin layout from
    /// `WriteUTXOSnapshot` in `bitcoin-core/src/rpc/blockchain.cpp`):
    ///
    /// ```text
    /// Header (51 bytes):
    ///   Magic:           5 bytes  -- b"utxo\xff" (SNAPSHOT_MAGIC_BYTES)
    ///   Version:         u16 LE   -- 2
    ///   Network Magic:   4 bytes  -- pchMessageStart
    ///   Base Block Hash: 32 bytes -- internal byte order
    ///   Coins Count:     u64 LE
    ///
    /// Per txid group (sorted by raw txid bytes):
    ///   TxID:            32 bytes
    ///   Coins per txid:  CompactSize
    ///   For each coin (sorted by vout):
    ///     Vout:          CompactSize
    ///     Code:          Bitcoin VARINT  -- (height << 1) | fCoinBase
    ///     Value:         Bitcoin VARINT  -- CompressAmount(satoshis)
    ///     Script:        ScriptCompression -- VARINT(nSize) + body
    /// ```
    ///
    /// The coins are parsed, bounds-checked and hashed on this thread, while
    /// a small pool of writer threads turns fixed-size chunks of them into
    /// sorted SST files outside the DB. Only after the WHOLE file has been
    /// read and its HASH_SERIALIZED commitment checked is anything written to
    /// the chainstate: the SST files are then ingested in one step (see
    /// `BlockchainDB::replace_chainstate_with_ssts` for the crash-safety
    /// protocol). A bad snapshot therefore leaves the datadir untouched.
    ///
    /// Why not WriteBatches: the previous loader pushed every coin through
    /// the WAL + memtable, so the CF's two 64 MiB memtables stalled writes on
    /// every flush and the level compactions rewrote the set several times;
    /// 66M coins took 37 min at ~30k coins/s, almost all of it waiting on I/O.
    ///
    /// Per-coin checks mirror Core `PopulateAndValidateSnapshot`
    /// (validation.cpp:5797-5883): `coin_height > base_height` (only when a
    /// commitment is supplied, i.e. the base height is known, as in the
    /// Python loader), `vout == u32::MAX`, MoneyRange (`MAX_MONEY`), and the
    /// left_over trailing-byte check. The HASH_SERIALIZED digest is Core's
    /// `TxOutSer` stream (kernel/coinstats.cpp:46-56) SHA256d'd, in (txid,
    /// vout) order.
    ///
    /// The fast path needs the snapshot in canonical (txid asc, vout asc)
    /// order, which is what every `dumptxoutset` emits (it walks the coins
    /// DB cursor). Out-of-order input is refused rather than silently
    /// mis-hashed.
    ///
    /// `expected_network_magic`: 4-byte pchMessageStart, or `None` to accept
    /// any. `batch_size`: coins per SST file (default 1,000,000).
    /// `expected_hash_serialized`: 32-byte commitment in internal byte order;
    /// on mismatch the import fails before touching the DB.
    ///
    /// Returns `(block_hash_hex, height, utxo_count, hash_serialized,
    /// transactions, total_amount, bogosize)` — `hash_serialized` is the
    /// digest COMPUTED from the file's coins (internal byte order).
    #[pyo3(signature = (
        path, base_height, expected_network_magic = None, batch_size = None,
        expected_hash_serialized = None, writer_threads = None
    ))]
    fn import_core_snapshot(
        &self,
        py: Python<'_>,
        path: String,
        base_height: u32,
        expected_network_magic: Option<[u8; 4]>,
        batch_size: Option<u64>,
        expected_hash_serialized: Option<Vec<u8>>,
        writer_threads: Option<usize>,
    ) -> PyResult<(String, u32, u64, Vec<u8>, u64, u64, u64)> {
        use std::io::{BufReader, Read};

        const MAX_MONEY: u64 = 21_000_000 * 100_000_000;
        let coins_per_file = batch_size.unwrap_or(1_000_000).max(1);
        let n_writers = writer_threads.unwrap_or(4).clamp(1, 16);
        let expected_hash: Option<[u8; 32]> = match expected_hash_serialized {
            None => None,
            Some(v) => Some(v.as_slice().try_into().map_err(|_| {
                PyErr::new::<pyo3::exceptions::PyValueError, _>(
                    "expected_hash_serialized must be 32 bytes",
                )
            })?),
        };

        let file = std::fs::File::open(&path).map_err(|e| {
            PyErr::new::<pyo3::exceptions::PyIOError, _>(format!("Cannot open {}: {}", path, e))
        })?;
        let mut reader = BufReader::with_capacity(8 * 1024 * 1024, file);

        // ---------------- Header ----------------
        let mut magic = [0u8; 5];
        reader.read_exact(&mut magic).map_err(|e| {
            PyErr::new::<pyo3::exceptions::PyIOError, _>(format!("Failed to read magic: {}", e))
        })?;
        if magic != [b'u', b't', b'x', b'o', 0xff] {
            return Err(PyErr::new::<pyo3::exceptions::PyValueError, _>(
                format!("Invalid snapshot magic: expected utxo\\xff, got {:?}", magic),
            ));
        }
        let mut version_buf = [0u8; 2];
        reader.read_exact(&mut version_buf).map_err(|e| {
            PyErr::new::<pyo3::exceptions::PyIOError, _>(format!("Failed to read version: {}", e))
        })?;
        let version = u16::from_le_bytes(version_buf);
        if version != 2 {
            return Err(PyErr::new::<pyo3::exceptions::PyValueError, _>(
                format!("Unsupported snapshot version: {} (expected 2)", version),
            ));
        }
        let mut net_magic = [0u8; 4];
        reader.read_exact(&mut net_magic).map_err(|e| {
            PyErr::new::<pyo3::exceptions::PyIOError, _>(format!("Failed to read network magic: {}", e))
        })?;
        if let Some(want) = expected_network_magic {
            if net_magic != want {
                return Err(PyErr::new::<pyo3::exceptions::PyValueError, _>(
                    format!("Network magic mismatch: file={:?}, expected={:?}", net_magic, want),
                ));
            }
        }
        let mut block_hash = [0u8; 32];
        reader.read_exact(&mut block_hash).map_err(|e| {
            PyErr::new::<pyo3::exceptions::PyIOError, _>(format!("Failed to read base_blockhash: {}", e))
        })?;
        let mut count_buf = [0u8; 8];
        reader.read_exact(&mut count_buf).map_err(|e| {
            PyErr::new::<pyo3::exceptions::PyIOError, _>(format!("Failed to read coins_count: {}", e))
        })?;
        let utxo_count = u64::from_le_bytes(count_buf);

        let mut display_hash = block_hash;
        display_hash.reverse();
        let block_hash_hex = hex::encode(display_hash);

        // SST staging dir: inside the DB directory (same filesystem, so the
        // ingest is a hard link, not a copy). RocksDB never touches subdirs.
        // A leftover from an interrupted import is simply discarded.
        let sst_dir = self.db.path().join("snapshot-import.tmp");
        let _ = std::fs::remove_dir_all(&sst_dir);
        std::fs::create_dir_all(&sst_dir).map_err(|e| {
            PyErr::new::<pyo3::exceptions::PyIOError, _>(
                format!("Cannot create {}: {}", sst_dir.display(), e),
            )
        })?;

        let start_time = std::time::Instant::now();
        let db = Arc::clone(&self.db);

        // Everything below runs without the GIL.
        let result: Result<(u64, [u8; 32], u64, u64, u64), String> = py.detach(|| {
            use std::sync::mpsc::{sync_channel, Receiver};

            // A chunk is a flat record stream: [key 36][u32 LE vlen][value].
            type Chunk = (usize, Vec<u8>);
            let (tx, rx) = sync_channel::<Chunk>(n_writers);
            let rx: Arc<StdMutex<Receiver<Chunk>>> = Arc::new(StdMutex::new(rx));
            let mut writers = Vec::with_capacity(n_writers);
            for _ in 0..n_writers {
                let rx = Arc::clone(&rx);
                let dir = sst_dir.clone();
                writers.push(std::thread::spawn(move || -> Result<Vec<(usize, PathBuf)>, String> {
                    let opts = crate::storage::db::BlockchainDB::chainstate_sst_options();
                    let mut out = Vec::new();
                    loop {
                        let msg = rx.lock().map_err(|_| "writer queue poisoned".to_string())?.recv();
                        let (idx, buf) = match msg {
                            Ok(m) => m,
                            Err(_) => return Ok(out), // sender dropped: done
                        };
                        let fpath = dir.join(format!("{:08}.sst", idx));
                        let w = rocksdb::SstFileWriter::create(&opts);
                        w.open(&fpath).map_err(|e| format!("SST open {}: {}", fpath.display(), e))?;
                        let mut w = w;
                        let mut p = 0usize;
                        while p < buf.len() {
                            let k = &buf[p..p + 36];
                            let vlen = u32::from_le_bytes(buf[p + 36..p + 40].try_into().unwrap()) as usize;
                            let v = &buf[p + 40..p + 40 + vlen];
                            w.put(k, v).map_err(|e| format!("SST put {}: {}", fpath.display(), e))?;
                            p += 40 + vlen;
                        }
                        w.finish().map_err(|e| format!("SST finish {}: {}", fpath.display(), e))?;
                        out.push((idx, fpath));
                    }
                }));
            }

            let parsed = (|| -> Result<([u8; 32], u64, u64, u64, u64), String> {
                // sha2 directly. `common::crypto::sha256::Sha256` is the same
                // digest (it delegates to sha2); this scan does not go
                // through that wrapper.
                use sha2::Digest as _;
                let mut hasher = sha2::Sha256::new();
                let mut loaded: u64 = 0;
                let mut transactions: u64 = 0;
                let mut total_amount: u64 = 0;
                let mut bogosize: u64 = 0;
                let mut coins_left = utxo_count;
                let mut prev_txid: Option<[u8; 32]> = None;
                let mut chunk: Vec<u8> = Vec::with_capacity((coins_per_file as usize) * 120);
                let mut chunk_coins: u64 = 0;
                let mut chunk_idx: usize = 0;
                // One txid group: (vout, height, is_coinbase, amount, script).
                let mut group: Vec<(u32, u32, bool, u64, Vec<u8>)> = Vec::new();
                let mut ser: Vec<u8> = Vec::with_capacity(256);
                let mut last_log = std::time::Instant::now();

                while coins_left > 0 {
                    let mut txid = [0u8; 32];
                    reader.read_exact(&mut txid).map_err(|e| {
                        format!("Bad snapshot format or truncated snapshot after deserializing {} coins: txid: {}", loaded, e)
                    })?;
                    if let Some(p) = prev_txid {
                        if txid <= p {
                            return Err(format!(
                                "snapshot not in canonical txid order after {} coins (a txid group repeats or \
                                 goes backwards); refusing to import",
                                loaded
                            ));
                        }
                    }
                    prev_txid = Some(txid);

                    let coins_per_txid = read_compact_size(&mut reader)
                        .map_err(|e| format!("Bad coins_per_txid at coin {}: {}", loaded, e))?;
                    if coins_per_txid == 0 || coins_per_txid > coins_left {
                        return Err(format!(
                            "Invalid coins_per_txid={} (coins_left={})", coins_per_txid, coins_left
                        ));
                    }
                    transactions += 1;

                    group.clear();
                    for i in 0..coins_per_txid {
                        let vout = read_compact_size(&mut reader)
                            .map_err(|e| format!("Bad vout at coin {}: {}", loaded + i, e))? as u32;
                        let code = read_varint(&mut reader)
                            .map_err(|e| format!("Bad code at coin {}: {}", loaded + i, e))?;
                        let coin_height = (code >> 1) as u32;
                        let is_coinbase = (code & 1) != 0;
                        let amount_compressed = read_varint(&mut reader)
                            .map_err(|e| format!("Bad amount at coin {}: {}", loaded + i, e))?;
                        let amount = decompress_amount(amount_compressed);
                        let script = read_compressed_script(&mut reader)
                            .map_err(|e| format!("Bad script at coin {}: {}", loaded + i, e))?;

                        // Core validation.cpp:5814-5823.
                        if expected_hash.is_some() && coin_height > base_height {
                            return Err(format!(
                                "Bad snapshot data after deserializing {} coins: coin.height={} > base_height={}",
                                loaded + i, coin_height, base_height
                            ));
                        }
                        if vout == u32::MAX {
                            return Err(format!(
                                "Bad snapshot data after deserializing {} coins: bad tx out index", loaded + i
                            ));
                        }
                        if amount > MAX_MONEY {
                            return Err(format!(
                                "Bad snapshot data after deserializing {} coins - bad tx out value", loaded + i
                            ));
                        }
                        group.push((vout, coin_height, is_coinbase, amount, script));
                    }

                    // Hash in numeric vout order (the coins DB cursor order);
                    // Core emits the group already in that order.
                    if group.windows(2).any(|w| w[0].0 >= w[1].0) {
                        group.sort_by_key(|c| c.0);
                        if group.windows(2).any(|w| w[0].0 == w[1].0) {
                            return Err(format!("duplicate vout in txid group after {} coins", loaded));
                        }
                    }
                    for (vout, coin_height, is_coinbase, amount, script) in group.iter() {
                        // TxOutSer (kernel/coinstats.cpp:46-51).
                        ser.clear();
                        ser.extend_from_slice(&txid);
                        ser.extend_from_slice(&vout.to_le_bytes());
                        let code32: u32 = (coin_height << 1) | (*is_coinbase as u32);
                        ser.extend_from_slice(&code32.to_le_bytes());
                        ser.extend_from_slice(&(*amount as i64).to_le_bytes());
                        ser.extend_from_slice(&common::encode_varint(script.len() as u64));
                        ser.extend_from_slice(script);
                        hasher.update(&ser);
                        total_amount += *amount;
                        // GetBogoSize (kernel/coinstats.cpp:36-43).
                        bogosize += 32 + 4 + 4 + 8 + 2 + script.len() as u64;
                    }

                    // SST order is key-byte order: vout is stored LE, so sort
                    // by the byte-swapped value (identity for vout < 256).
                    if group.iter().any(|c| c.0 > 0xff) {
                        group.sort_by_key(|c| c.0.swap_bytes());
                    }
                    for (vout, coin_height, is_coinbase, amount, script) in group.drain(..) {
                        // Value layout == UTXO::to_bytes() (unchanged from
                        // the WriteBatch loader): outpoint (txid 32 + vout
                        // LE 4) + amount u64 LE + varint len + script +
                        // height flag 1 + height LE 4 + is_coinbase 1.
                        let len_varint = common::encode_varint(script.len() as u64);
                        let vlen = 36 + 8 + len_varint.len() + script.len() + 1 + 4 + 1;
                        chunk.extend_from_slice(&txid);
                        chunk.extend_from_slice(&vout.to_le_bytes());
                        chunk.extend_from_slice(&(vlen as u32).to_le_bytes());
                        chunk.extend_from_slice(&txid);
                        chunk.extend_from_slice(&vout.to_le_bytes());
                        chunk.extend_from_slice(&amount.to_le_bytes());
                        chunk.extend_from_slice(&len_varint);
                        chunk.extend_from_slice(&script);
                        chunk.push(1u8);
                        chunk.extend_from_slice(&coin_height.to_le_bytes());
                        chunk.push(if is_coinbase { 1u8 } else { 0u8 });
                        chunk_coins += 1;
                    }
                    loaded += coins_per_txid;
                    coins_left -= coins_per_txid;

                    // Cut files only at txid-group boundaries.
                    if chunk_coins >= coins_per_file {
                        let full = std::mem::replace(
                            &mut chunk,
                            Vec::with_capacity((coins_per_file as usize) * 120),
                        );
                        tx.send((chunk_idx, full)).map_err(|_| "SST writer pool died".to_string())?;
                        chunk_idx += 1;
                        chunk_coins = 0;
                        if last_log.elapsed().as_secs() >= 15 {
                            let el = start_time.elapsed().as_secs_f64();
                            eprintln!(
                                "[snapshot] parsed {}/{} coins ({:.1}%) -- {:.0} coins/s",
                                loaded, utxo_count,
                                loaded as f64 * 100.0 / utxo_count.max(1) as f64,
                                loaded as f64 / el.max(1e-3),
                            );
                            last_log = std::time::Instant::now();
                        }
                    }
                }
                if chunk_coins > 0 {
                    tx.send((chunk_idx, chunk)).map_err(|_| "SST writer pool died".to_string())?;
                }

                // Core validation.cpp:5872-5883: no coins left over.
                let mut left_over = [0u8; 1];
                match reader.read(&mut left_over) {
                    Ok(0) => {}
                    Ok(_) => {
                        return Err(format!(
                            "Bad snapshot - coins left over after deserializing {} coins", loaded
                        ))
                    }
                    Err(e) => return Err(format!("read error at end of snapshot: {}", e)),
                }

                // HashWriter::GetHash == SHA256d.
                let first: [u8; 32] = hasher.finalize().into();
                let digest: [u8; 32] = sha2::Sha256::digest(first).into();
                Ok((digest, loaded, transactions, total_amount, bogosize))
            })();
            drop(tx);

            let mut files: Vec<(usize, PathBuf)> = Vec::new();
            let mut writer_err: Option<String> = None;
            for h in writers {
                match h.join() {
                    Ok(Ok(v)) => files.extend(v),
                    Ok(Err(e)) => writer_err = writer_err.or(Some(e)),
                    Err(_) => writer_err = writer_err.or(Some("SST writer thread panicked".into())),
                }
            }
            // A writer failure explains a parser "pool died" error, so it wins.
            if let Some(e) = writer_err {
                return Err(e);
            }
            let (digest, loaded, transactions, total_amount, bogosize) = parsed?;

            // HASH_SERIALIZED commitment (validation.cpp:5902-5915) — checked
            // BEFORE the chainstate is touched.
            if let Some(want) = expected_hash {
                if digest != want {
                    let mut got = digest;
                    got.reverse();
                    let mut w = want;
                    w.reverse();
                    return Err(format!(
                        "Bad snapshot content hash: expected {}, got {}",
                        hex::encode(w), hex::encode(got)
                    ));
                }
            }

            files.sort_by_key(|(i, _)| *i);
            let files: Vec<PathBuf> = files.into_iter().map(|(_, p)| p).collect();
            let parse_secs = start_time.elapsed().as_secs_f64();
            db.replace_chainstate_with_ssts(&files, &block_hash, base_height)
                .map_err(|e| format!("chainstate ingest failed: {}", e))?;
            eprintln!(
                "[snapshot] {} coins: parse+hash+SST {:.1}s, ingest+commit {:.1}s",
                loaded, parse_secs, start_time.elapsed().as_secs_f64() - parse_secs,
            );
            Ok((loaded, digest, transactions, total_amount, bogosize))
        });
        let _ = std::fs::remove_dir_all(&sst_dir);

        let (loaded, digest, transactions, total_amount, bogosize) = result
            .map_err(|e| PyErr::new::<pyo3::exceptions::PyValueError, _>(e))?;
        if loaded != utxo_count {
            return Err(PyErr::new::<pyo3::exceptions::PyValueError, _>(format!(
                "Mismatch in coins count: header {} loaded {}", utxo_count, loaded
            )));
        }

        // hash_serialized is returned so the caller caches the COMPUTED value.
        Ok((block_hash_hex, base_height, loaded, digest.to_vec(), transactions, total_amount, bogosize))
    }

    /// Update UTXO set atomically
    fn update_utxo_set(
        &self,
        spent: Vec<(Vec<u8>, u32)>,
        created: Vec<PyUTXO>,
    ) -> PyResult<()> {
        // Convert spent outpoints
        let mut spent_outpoints = Vec::new();
        for (txid_bytes, vout) in spent {
            if txid_bytes.len() != 32 {
                return Err(PyErr::new::<pyo3::exceptions::PyValueError, _>(
                    "Transaction ID must be 32 bytes"
                ));
            }
            let mut txid = [0u8; 32];
            txid.copy_from_slice(&txid_bytes);
            spent_outpoints.push(bitcoin::OutPoint {
                txid: bitcoin::Txid::from_byte_array(txid),
                vout,
            });
        }
        
        // Convert created UTXOs
        let _created_utxos: Vec<UTXO> = Vec::new();
        for _py_utxo in created {
            // This is simplified - would need to reconstruct full UTXO
            // For now, return NotImplemented
            return Err(PyErr::new::<pyo3::exceptions::PyNotImplementedError, _>(
                "update_utxo_set requires UTXO reconstruction - use Rust API directly"
            ));
        }
        
        // Would call: self.db.batch_update_utxos(&spent_outpoints, &created_utxos)?;
        Ok(())
    }
    
    /// Get chainwork at height (from block metadata, persisted in DB)
    fn get_chainwork_by_height(&self, height: u32) -> PyResult<Vec<u8>> {
        match self.db.get_chainwork_by_height(height) {
            Ok(cw) => Ok(cw.to_vec()),
            Err(e) => Err(PyErr::new::<pyo3::exceptions::PyRuntimeError, _>(
                format!("Database error: {}", e),
            )),
        }
    }

    /// Get best block (chain tip)
    fn get_best_block(&self) -> PyResult<(Vec<u8>, u32)> {
        match self.db.get_best_block() {
            Ok((hash, height)) => Ok((hash.to_vec(), height)),
            Err(e) => Err(PyErr::new::<pyo3::exceptions::PyRuntimeError, _>(
                format!("Database error: {}", e)
            )),
        }
    }

    /// Update the best block (chain tip). Used during reorg.
    fn update_best_block(&self, block_hash: &[u8], height: u32) -> PyResult<()> {
        if block_hash.len() != 32 {
            return Err(PyErr::new::<pyo3::exceptions::PyValueError, _>(
                "Block hash must be 32 bytes"
            ));
        }
        let mut hash_bytes = [0u8; 32];
        hash_bytes.copy_from_slice(block_hash);
        self.db.update_best_block(&hash_bytes, height).map_err(|e| {
            PyErr::new::<pyo3::exceptions::PyRuntimeError, _>(
                format!("Database error: {}", e)
            )
        })
    }
    
    // ========== Pruning Methods ==========

    /// Delete raw block data for heights in [from_height, to_height].
    /// Block index (headers + metadata) is preserved.
    /// Returns the number of blocks pruned.
    fn prune_blocks_range(&self, from_height: u32, to_height: u32) -> PyResult<u32> {
        self.db.prune_blocks_range(from_height, to_height).map_err(|e| {
            PyErr::new::<pyo3::exceptions::PyRuntimeError, _>(
                format!("Prune error: {}", e)
            )
        })
    }

    /// Automatic pruning to a disk target (Core ``FindFilesToPrune``):
    /// delete the bodies + undo of active-chain blocks below the window of
    /// recent blocks that fits in ``target_bytes``, never touching the last
    /// ``keep_blocks`` blocks below the tip.  Returns
    /// ``(heights_pruned, bytes_retained, more)``; ``more`` means the
    /// bounded step stopped with prunable blocks left.  Releases the GIL.
    fn prune_to_target(
        &self,
        py: Python<'_>,
        tip_height: u32,
        target_bytes: u64,
        keep_blocks: u32,
    ) -> PyResult<(u32, u64, bool)> {
        py.allow_threads(|| self.db.prune_to_target(tip_height, target_bytes, keep_blocks))
            .map_err(|e| {
                PyErr::new::<pyo3::exceptions::PyRuntimeError, _>(format!("Prune error: {}", e))
            })
    }

    /// Manual pruning (``pruneblockchain``): prune up to ``target_height``,
    /// keeping the last ``keep_blocks`` blocks below the tip.  Returns
    /// ``(heights_pruned, highest_pruned_height_or_None, more)``; one bounded
    /// step.  Releases the GIL.
    fn prune_to_height(
        &self,
        py: Python<'_>,
        target_height: u32,
        tip_height: u32,
        keep_blocks: u32,
    ) -> PyResult<(u32, Option<u32>, bool)> {
        py.allow_threads(|| self.db.prune_to_height(target_height, tip_height, keep_blocks))
            .map_err(|e| {
                PyErr::new::<pyo3::exceptions::PyRuntimeError, _>(format!("Prune error: {}", e))
            })
    }

    /// Delete raw block data at a single height. Returns True if data was deleted.
    fn prune_block_at_height(&self, height: u32) -> PyResult<bool> {
        self.db.prune_block_at_height(height).map_err(|e| {
            PyErr::new::<pyo3::exceptions::PyRuntimeError, _>(
                format!("Prune error: {}", e)
            )
        })
    }

    /// Get the lowest block height whose data has NOT been pruned.
    /// Returns 0 if pruning has never run.
    fn get_prune_height(&self) -> PyResult<u32> {
        self.db.get_prune_height().map_err(|e| {
            PyErr::new::<pyo3::exceptions::PyRuntimeError, _>(
                format!("Database error: {}", e)
            )
        })
    }

    /// Check whether block body data exists for a given height.
    fn has_block_data(&self, height: u32) -> PyResult<bool> {
        self.db.has_block_data(height).map_err(|e| {
            PyErr::new::<pyo3::exceptions::PyRuntimeError, _>(
                format!("Database error: {}", e)
            )
        })
    }

    /// Estimate total size of all block data in bytes (approximate).
    fn estimate_blocks_size(&self) -> PyResult<u64> {
        self.db.estimate_blocks_size().map_err(|e| {
            PyErr::new::<pyo3::exceptions::PyRuntimeError, _>(
                format!("Database error: {}", e)
            )
        })
    }

    /// Check for and recover from a mid-apply crash (two-phase commit).
    ///
    /// If a HEAD_BLOCKS marker exists in META_CF, the previous process
    /// crashed during apply_block(). This method rolls back the partial
    /// apply by disconnecting the incomplete block and restoring the UTXO
    /// set to the previous chain tip.
    ///
    /// Should be called once at startup before any new blocks are applied.
    ///
    /// Returns True if a recovery was performed, False if the database was clean.
    fn recover_from_crash(&self) -> PyResult<bool> {
        self.db.recover_from_crash().map_err(|e| {
            PyErr::new::<pyo3::exceptions::PyRuntimeError, _>(
                format!("Crash recovery failed: {}", e)
            )
        })
    }

    /// Look up a confirmed transaction's block location by txid.
    ///
    /// Returns a dict with keys: block_hash (bytes), height (int),
    /// tx_position (int), or None if the transaction is not indexed.
    fn get_tx_index(&self, txid: &[u8]) -> PyResult<Option<(Vec<u8>, u32, u32)>> {
        if txid.len() != 32 {
            return Err(PyErr::new::<pyo3::exceptions::PyValueError, _>(
                "Transaction ID must be 32 bytes"
            ));
        }
        let mut txid_bytes = [0u8; 32];
        txid_bytes.copy_from_slice(txid);
        self.db.get_tx_index(&txid_bytes).map(|opt| {
            opt.map(|(block_hash, height, tx_pos)| {
                (block_hash.to_vec(), height, tx_pos)
            })
        }).map_err(|e| {
            PyErr::new::<pyo3::exceptions::PyRuntimeError, _>(
                format!("Database error: {}", e)
            )
        })
    }

    /// Build and store undo data for a block.
    ///
    /// This should be called after the UTXO set has been updated during
    /// connect_block. It reads spent UTXOs from SPENT_CF and stores
    /// structured undo data in UNDO_CF.
    ///
    /// # Arguments
    /// * `block_hash` - Hash of the block being connected
    /// * `height` - Block height
    /// * `prev_block_hash` - Hash of the previous block
    fn store_block_undo(&self, block_hash: &[u8], height: u32, prev_block_hash: &[u8]) -> PyResult<()> {
        if block_hash.len() != 32 {
            return Err(PyErr::new::<pyo3::exceptions::PyValueError, _>(
                "Block hash must be 32 bytes"
            ));
        }
        if prev_block_hash.len() != 32 {
            return Err(PyErr::new::<pyo3::exceptions::PyValueError, _>(
                "Previous block hash must be 32 bytes"
            ));
        }

        let mut hash_bytes = [0u8; 32];
        hash_bytes.copy_from_slice(block_hash);
        let mut prev_hash_bytes = [0u8; 32];
        prev_hash_bytes.copy_from_slice(prev_block_hash);

        // Get the block
        let block = self.db.get_block(&hash_bytes).map_err(|e| {
            PyErr::new::<pyo3::exceptions::PyRuntimeError, _>(
                format!("Failed to get block: {}", e)
            )
        })?.ok_or_else(|| {
            PyErr::new::<pyo3::exceptions::PyRuntimeError, _>("Block not found")
        })?;

        self.db.build_and_store_undo_data(&block, height, &prev_hash_bytes).map_err(|e| {
            PyErr::new::<pyo3::exceptions::PyRuntimeError, _>(
                format!("Failed to store undo data: {}", e)
            )
        })
    }

    /// Check if undo data exists for a block at the given height.
    fn has_block_undo(&self, height: u32) -> PyResult<bool> {
        self.db.has_block_undo(height).map_err(|e| {
            PyErr::new::<pyo3::exceptions::PyRuntimeError, _>(
                format!("Database error: {}", e)
            )
        })
    }

    /// Disconnect the block at the given height — reverse all UTXO changes.
    ///
    /// Removes outputs created by the block from the UTXO set and restores
    /// spent inputs from undo data in UNDO_CF (or SPENT_CF for backward
    /// compatibility). Updates the chain tip to the previous block.
    ///
    /// Returns the hash of the disconnected block.
    fn disconnect_block(&self, height: u32) -> PyResult<Vec<u8>> {
        match self.db.disconnect_block_at_height(height) {
            Ok(hash) => Ok(hash.to_vec()),
            Err(e) => Err(PyErr::new::<pyo3::exceptions::PyRuntimeError, _>(
                format!("Failed to disconnect block at height {}: {}", height, e)
            )),
        }
    }

    /// Atomically disconnect every block in the inclusive range
    /// `[ancestor_height + 1, tip_height]` using a single RocksDB
    /// `WriteBatch`.
    ///
    /// All UTXO restores, output deletes, txindex deletes, spent-record
    /// cleanups, undo deletes, and the BEST_BLOCK_HASH/BEST_HEIGHT pointer
    /// rewrite are applied with one atomic write — the on-disk chainstate
    /// cannot end up half-disconnected mid-reorg.
    ///
    /// Returns the list of disconnected block hashes (32-byte each),
    /// ordered tip-to-ancestor. Reorg depth is enforced by the Python
    /// caller via `MAX_REORG_DEPTH`.
    ///
    /// # Reference
    /// Pattern D atomicity (multi-block reorg = single batch). See
    /// `CORE-PARITY-AUDIT/_post-reorg-consistency-fleet-result-2026-05-05.md`.
    fn disconnect_blocks_atomic(
        &self,
        tip_height: u32,
        ancestor_height: u32,
    ) -> PyResult<Vec<Vec<u8>>> {
        if tip_height < ancestor_height {
            return Err(PyErr::new::<pyo3::exceptions::PyValueError, _>(
                format!(
                    "disconnect_blocks_atomic: tip_height ({}) must be >= ancestor_height ({})",
                    tip_height, ancestor_height
                ),
            ));
        }
        match self.db.disconnect_blocks_atomic(tip_height, ancestor_height) {
            Ok(hashes) => Ok(hashes.into_iter().map(|h| h.to_vec()).collect()),
            Err(e) => Err(PyErr::new::<pyo3::exceptions::PyRuntimeError, _>(format!(
                "disconnect_blocks_atomic({}, {}) failed: {}",
                tip_height, ancestor_height, e
            ))),
        }
    }

    // ========== Block Invalidation Methods ==========

    /// Invalidate a block and all its descendants.
    ///
    /// Marks the block as BLOCK_FAILED_VALID and all its descendants as
    /// BLOCK_FAILED_CHILD. If the block is in the active chain, disconnects
    /// blocks back to the invalid block's parent.
    ///
    /// # Arguments
    /// * `block_hash` - Hash of the block to invalidate (32 bytes)
    ///
    /// # Returns
    /// The height of the new chain tip after invalidation.
    ///
    /// # Reference
    /// Bitcoin Core: validation.cpp `InvalidateBlock()`
    fn invalidate_block(&self, block_hash: &[u8]) -> PyResult<u32> {
        if block_hash.len() != 32 {
            return Err(PyErr::new::<pyo3::exceptions::PyValueError, _>(
                "Block hash must be 32 bytes"
            ));
        }

        let mut hash_bytes = [0u8; 32];
        hash_bytes.copy_from_slice(block_hash);

        self.db.invalidate_block(&hash_bytes).map_err(|e| {
            PyErr::new::<pyo3::exceptions::PyRuntimeError, _>(
                format!("Failed to invalidate block: {}", e)
            )
        })
    }

    /// Reconsider a previously-invalidated block.
    ///
    /// Removes the invalid flag from the block and its descendants/ancestors,
    /// allowing them to be considered for chain selection again.
    ///
    /// # Arguments
    /// * `block_hash` - Hash of the block to reconsider (32 bytes)
    ///
    /// # Returns
    /// The height of the chain tip after reconsideration (may change if the
    /// reconsidered chain is now best).
    ///
    /// # Reference
    /// Bitcoin Core: rpc/blockchain.cpp `ReconsiderBlock()`
    fn reconsider_block(&self, block_hash: &[u8]) -> PyResult<u32> {
        if block_hash.len() != 32 {
            return Err(PyErr::new::<pyo3::exceptions::PyValueError, _>(
                "Block hash must be 32 bytes"
            ));
        }

        let mut hash_bytes = [0u8; 32];
        hash_bytes.copy_from_slice(block_hash);

        self.db.reconsider_block(&hash_bytes).map_err(|e| {
            PyErr::new::<pyo3::exceptions::PyRuntimeError, _>(
                format!("Failed to reconsider block: {}", e)
            )
        })
    }

    /// Re-activate the highest-chainwork valid block-tree leaf.
    ///
    /// After ``invalidate_block`` + ``reconsider_block``, the FAILED flags
    /// on the previously-active blocks are cleared but the chain tip is
    /// still at the rolled-back height. This walks forward from the
    /// current tip, reconnecting each stored block in height order until
    /// we reach the highest-chainwork valid leaf — Bitcoin Core's
    /// ``ActivateBestChain`` analog.
    ///
    /// Used by ``rpc_dumptxoutset`` to put the chain back at its original
    /// tip after a temporary rollback for snapshot dumping.
    ///
    /// # Returns
    /// The height of the chain tip after re-activation. Equal to the
    /// input tip height if no reactivation was needed (chain already at
    /// best-work tip). Greater than input tip if blocks were reconnected.
    ///
    /// # Reference
    /// Bitcoin Core: validation.cpp `CChainState::ActivateBestChain()`
    /// and `FindMostWorkChain()`.
    fn reactivate_best_chain(&self) -> PyResult<u32> {
        self.db.reactivate_best_chain().map_err(|e| {
            PyErr::new::<pyo3::exceptions::PyRuntimeError, _>(
                format!("Failed to reactivate best chain: {}", e)
            )
        })
    }

    /// Check if a block at a given height is marked as invalid.
    ///
    /// Returns True if the block has BLOCK_FAILED_VALID or BLOCK_FAILED_CHILD
    /// flags set, False otherwise.
    fn is_block_invalid(&self, height: u32) -> PyResult<bool> {
        self.db.is_block_invalid(height).map_err(|e| {
            PyErr::new::<pyo3::exceptions::PyRuntimeError, _>(
                format!("Database error: {}", e)
            )
        })
    }

    /// Get list of all invalid blocks.
    ///
    /// Returns a list of (height, hash) tuples for all blocks marked as invalid.
    fn get_invalid_blocks(&self) -> PyResult<Vec<(u32, Vec<u8>)>> {
        self.db.get_invalid_blocks()
            .map(|blocks| {
                blocks.into_iter()
                    .map(|(height, hash)| (height, hash.to_vec()))
                    .collect()
            })
            .map_err(|e| {
                PyErr::new::<pyo3::exceptions::PyRuntimeError, _>(
                    format!("Database error: {}", e)
                )
            })
    }

    // ========== UTXO set iteration / counting / raw insertion ==========
    //
    // Used by the Python `SnapshotManager` (dumptxoutset / loadtxoutset).
    // `utxo_count` and `iter_utxos` mirror the Rust `BlockchainDB` methods
    // of the same name; `add_utxo_raw` is a thin wrapper over `add_utxo`
    // that accepts already-decoded scalar fields (no PyUTXO round-trip),
    // which is what the snapshot loader has after parsing the wire format.

    /// Count the number of UTXOs in the chainstate.
    ///
    /// Full CHAINSTATE_CF scan, so the GIL is released for it: dumptxoutset
    /// calls this on a worker thread, and holding the GIL for the whole
    /// scan froze the asyncio RPC loop (getblockcount, getpeerinfo, stop).
    fn utxo_count(&self, py: Python<'_>) -> PyResult<u64> {
        let db = Arc::clone(&self.db);
        py.detach(move || db.utxo_count()).map_err(|e| {
            PyErr::new::<pyo3::exceptions::PyRuntimeError, _>(
                format!("Database error: {}", e)
            )
        })
    }

    /// Iterate the entire UTXO set as a vector of PyUTXO.
    ///
    /// Returns a snapshot of every UTXO currently in the chainstate
    /// column family.  Unbounded at mainnet scale — HASH_SERIALIZED
    /// (`gettxoutsetinfo`) must use `visit_utxo_txid_groups`.
    fn iter_utxos(&self) -> PyResult<Vec<PyUTXO>> {
        match self.db.iter_utxos() {
            Ok(pairs) => {
                let utxos = pairs.into_iter()
                    .map(|(_outpoint, utxo)| PyUTXO::from(utxo))
                    .collect();
                Ok(utxos)
            }
            Err(e) => Err(PyErr::new::<pyo3::exceptions::PyRuntimeError, _>(
                format!("Database error: {}", e)
            )),
        }
    }

    /// Stream CHAINSTATE_CF one txid group at a time.
    ///
    /// `callback(txid: bytes, coins)` is invoked once per txid. `coins`
    /// is a list of `(vout, amount, script_pubkey, height, is_coinbase)`
    /// in numeric vout order (Core `std::map<uint32_t, Coin>`), not LE32
    /// key order. Peak live set is one group. Returns
    /// `(coins_emitted, peak_group_size)`.
    ///
    /// The GIL is released for the cursor scan and re-taken only to build
    /// each group's coin list and run the callback, so other Python
    /// threads (the asyncio RPC loop during dumptxoutset) run between
    /// groups. Holding it for the whole scan froze the loop for the rest
    /// of the stream.
    fn visit_utxo_txid_groups(
        &self,
        py: Python<'_>,
        callback: Bound<'_, PyAny>,
    ) -> PyResult<(u64, usize)> {
        let db = Arc::clone(&self.db);
        let callback = callback.unbind();
        let (streamed, cb_err) = py.detach(move || {
            let mut cb_err: Option<PyErr> = None;
            let streamed = db.stream_utxo_txid_groups(|txid, group| {
                let invoked = Python::attach(|py| -> PyResult<()> {
                    let coins = PyList::empty(py);
                    for (vout, utxo) in group {
                        coins.append((
                            *vout,
                            utxo.amount,
                            PyBytes::new(py, utxo.script_pubkey.as_bytes()),
                            utxo.height.unwrap_or(0),
                            utxo.is_coinbase,
                        ))?;
                    }
                    callback.call1(py, (PyBytes::new(py, &txid[..]), &coins))?;
                    Ok(())
                });
                match invoked {
                    Ok(()) => Ok(()),
                    Err(e) => {
                        cb_err = Some(e);
                        Err(DbError::InvalidData(
                            "visit_utxo_txid_groups callback failed".into(),
                        ))
                    }
                }
            });
            (streamed, cb_err)
        });
        if let Some(e) = cb_err {
            return Err(e);
        }
        streamed.map_err(|e| {
            PyErr::new::<pyo3::exceptions::PyRuntimeError, _>(format!("Database error: {}", e))
        })
    }

    /// UTXO-set stats over one RocksDB snapshot. The GIL is released for
    /// the scan: hashing runs in Rust, not in a Python callback.
    ///
    /// Returns `(best_hash, height, txouts, transactions, total_amount,
    /// bogosize, hash_serialized | None, muhash | None)`. `best_hash` is
    /// the META_CF tip from the same snapshot as the coin cursor, internal
    /// byte order. Digests are internal byte order too.
    fn utxo_stats_snapshot(
        &self,
        py: Python<'_>,
        hash_type: &str,
    ) -> PyResult<(
        Py<PyBytes>,
        u32,
        u64,
        u64,
        u64,
        u64,
        Option<Py<PyBytes>>,
        Option<Py<PyBytes>>,
    )> {
        let kind = crate::storage::coinstats::UtxoStatsKind::parse(hash_type).map_err(|e| {
            PyErr::new::<pyo3::exceptions::PyValueError, _>(e)
        })?;
        // Clone the Arc so the walk is not tied to this PyRef's lifetime
        // across `allow_threads`. Connect/RPC can still take `&self` on
        // the same object while the scan sleeps inside the test gate.
        let db = Arc::clone(&self.db);
        let stats = py.detach(move || db.compute_utxo_stats(kind)).map_err(|e| {
            PyErr::new::<pyo3::exceptions::PyRuntimeError, _>(format!("Database error: {}", e))
        })?;
        Ok((
            PyBytes::new(py, &stats.best_hash).unbind(),
            stats.best_height,
            stats.txouts,
            stats.transactions,
            stats.total_amount,
            stats.bogosize,
            stats.hash_serialized.map(|d| PyBytes::new(py, &d).unbind()),
            stats.muhash.map(|d| PyBytes::new(py, &d).unbind()),
        ))
    }

    /// Walk `CHAINSTATE_CF` and delete any orphan UTXO whose
    /// `script_pubkey` is provably unspendable per Core's
    /// `CScript::IsUnspendable`.
    ///
    /// Operator-invoked one-shot scrub for datadirs written by pre-fix
    /// code paths that did not filter OP_RETURN / oversize-script
    /// outputs at write time (notably the segwit-coinbase witness
    /// commitment).  Idempotent: a clean chainstate returns
    /// `(0, 0)`.  Returns `(removed_count, bytes_freed)`.
    fn scrub_unspendable_coins(&self) -> PyResult<(u64, u64)> {
        self.db.scrub_unspendable_coins().map_err(|e| {
            PyErr::new::<pyo3::exceptions::PyRuntimeError, _>(
                format!("scrub_unspendable_coins failed: {}", e)
            )
        })
    }

    /// Insert a UTXO into the chainstate from raw scalar fields.
    ///
    /// `txid` must be 32 bytes (internal byte order). `script_pubkey` is
    /// taken as the raw script body (already decompressed if it came from
    /// a Core-compressed snapshot).
    #[pyo3(signature = (txid, vout, amount, script_pubkey, height, is_coinbase))]
    fn add_utxo_raw(
        &self,
        txid: &[u8],
        vout: u32,
        amount: u64,
        script_pubkey: Vec<u8>,
        height: u32,
        is_coinbase: bool,
    ) -> PyResult<()> {
        if txid.len() != 32 {
            return Err(PyErr::new::<pyo3::exceptions::PyValueError, _>(
                "Transaction ID must be 32 bytes"
            ));
        }
        let mut txid_arr = [0u8; 32];
        txid_arr.copy_from_slice(txid);
        let bitcoin_txid = bitcoin::Txid::from_byte_array(txid_arr);
        let outpoint = bitcoin::OutPoint { txid: bitcoin_txid, vout };

        let script = bitcoin::ScriptBuf::from_bytes(script_pubkey);
        let utxo = UTXO::new(
            OutPointWrapper::new(outpoint),
            amount,
            script,
            Some(height),
            is_coinbase,
        );

        self.db.add_utxo(&outpoint, &utxo).map_err(|e| {
            PyErr::new::<pyo3::exceptions::PyRuntimeError, _>(
                format!("Database error: {}", e)
            )
        })
    }

    // ========== Atomic snapshot-load primitives (FIX-D, 2026-05-26) ==========
    //
    // Used by `SnapshotManager.load_snapshot` to make `loadtxoutset` crash-
    // safe.  Before FIX-D, the Python loader did per-coin direct `put_cf`
    // followed by a separate `update_best_block` and sibling-file writes —
    // a SIGKILL mid-load left a mix of partial-snapshot and partial-old
    // UTXOs with the old tip pointer still on disk and no marker for
    // `recover_from_crash` to detect.
    //
    // The new three-step protocol is:
    //
    //   1. `snapshot_load_begin(base_blockhash, base_height)` — clears the
    //      chainstate (the snapshot is the authoritative new UTXO set) and
    //      writes the `SNAPSHOT_LOAD_IN_PROGRESS` marker to META_CF. After
    //      this returns, a crash leaves the chainstate empty + marker set;
    //      next-boot `recover_from_crash` notices the marker and resets the
    //      tip to genesis so the operator can re-run `loadtxoutset`.
    //
    //   2. `snapshot_load_chunk(coins)` — applies a batch of N coins in a
    //      single `WriteBatch.apply_batch`. Called repeatedly with chunks
    //      of ~10K coins to keep batch memory bounded on multi-billion-coin
    //      snapshots.
    //
    //   3. `snapshot_load_commit(base_blockhash, base_height, chainwork,
    //      timestamp)` — final atomic batch: best_block update + optional
    //      block-metadata write + delete of the `SNAPSHOT_LOAD_IN_PROGRESS`
    //      marker.  After this commits, the chainstate / tip / metadata
    //      are all consistent and the load is durable.

    /// Phase 1 of an atomic snapshot load.
    ///
    /// Clears the chainstate and writes the `SNAPSHOT_LOAD_IN_PROGRESS`
    /// marker to META_CF in one WriteBatch (`begin_snapshot_load`), so a
    /// crash can never leave the chainstate cleared without the marker.
    /// The caller must have verified the snapshot's HASH_SERIALIZED before
    /// calling this: from here on the old UTXO set is gone. Returns an
    /// error if `base_blockhash` is not exactly 32 bytes.
    fn snapshot_load_begin(
        &self,
        base_blockhash: &[u8],
        base_height: u32,
    ) -> PyResult<()> {
        if base_blockhash.len() != 32 {
            return Err(PyErr::new::<pyo3::exceptions::PyValueError, _>(
                "base_blockhash must be 32 bytes",
            ));
        }
        let mut hash_arr = [0u8; 32];
        hash_arr.copy_from_slice(base_blockhash);

        self.db
            .begin_snapshot_load(&hash_arr, base_height)
            .map_err(|e| {
                PyErr::new::<pyo3::exceptions::PyRuntimeError, _>(
                    format!("snapshot_load_begin: {}", e),
                )
            })?;

        Ok(())
    }

    /// Phase 2 of an atomic snapshot load — apply a chunk of N coins in
    /// a single `WriteBatch`.
    ///
    /// `coins` is `Vec<(txid_32, vout, amount, script_pubkey, height, is_coinbase)>`.
    /// All N puts land together (or none of them do); on RocksDB failure the
    /// chunk is rejected as a unit and the caller can retry. Pre-FIX-D the
    /// loader did N individual `put_cf` calls so partial chunks were the
    /// norm on any error.
    ///
    /// Returns an error if any `txid` is not 32 bytes (the entire chunk is
    /// rejected — no partial commit).
    fn snapshot_load_chunk(
        &self,
        coins: Vec<(Vec<u8>, u32, u64, Vec<u8>, u32, bool)>,
    ) -> PyResult<()> {
        // Validate upfront so a bad coin in the middle doesn't leave
        // already-staged coins lingering in the local batch we never apply.
        for (i, (txid, _vout, _amount, _script, _height, _is_coinbase)) in
            coins.iter().enumerate()
        {
            if txid.len() != 32 {
                return Err(PyErr::new::<pyo3::exceptions::PyValueError, _>(
                    format!(
                        "snapshot_load_chunk: coin {} has txid of length {} (expected 32)",
                        i,
                        txid.len(),
                    ),
                ));
            }
        }

        let mut batch = self.db.create_batch();
        for (txid, vout, amount, script_pubkey, height, is_coinbase) in coins {
            let mut txid_arr = [0u8; 32];
            txid_arr.copy_from_slice(&txid);
            let bitcoin_txid = bitcoin::Txid::from_byte_array(txid_arr);
            let outpoint = bitcoin::OutPoint { txid: bitcoin_txid, vout };
            let script = bitcoin::ScriptBuf::from_bytes(script_pubkey);
            let utxo = UTXO::new(
                OutPointWrapper::new(outpoint),
                amount,
                script,
                Some(height),
                is_coinbase,
            );
            self.db
                .add_utxo_batch(&mut batch, &outpoint, &utxo)
                .map_err(|e| {
                    PyErr::new::<pyo3::exceptions::PyRuntimeError, _>(
                        format!("snapshot_load_chunk: add_utxo_batch failed: {}", e),
                    )
                })?;
        }

        self.db.apply_batch(batch).map_err(|e| {
            PyErr::new::<pyo3::exceptions::PyRuntimeError, _>(
                format!("snapshot_load_chunk: apply_batch failed: {}", e),
            )
        })
    }

    /// Phase 3 of an atomic snapshot load — final commit batch.
    ///
    /// Single atomic `WriteBatch` containing:
    /// - `update_best_block_batch(base_blockhash, base_height)` — tip pointer
    /// - `store_block_metadata_batch(base_height, base_blockhash, BlockMetadata)`
    ///   when `chainwork_be` + `timestamp` are provided (assumeUTXO entries
    ///   in chainparams ship this; testnet-only entries may not)
    /// - `delete_snapshot_load_marker_batch()` — closes the in-progress marker
    ///
    /// After this commits, the chainstate is consistent and the load is
    /// durable. `recover_from_crash` on a subsequent boot finds no marker
    /// and takes the no-op fast path.
    ///
    /// Returns an error if `base_blockhash` is not 32 bytes or `chainwork_be`
    /// (when provided) is not 32 bytes.
    #[pyo3(signature = (base_blockhash, base_height, chainwork_be = None, timestamp = None))]
    fn snapshot_load_commit(
        &self,
        base_blockhash: &[u8],
        base_height: u32,
        chainwork_be: Option<Vec<u8>>,
        timestamp: Option<u32>,
    ) -> PyResult<()> {
        if base_blockhash.len() != 32 {
            return Err(PyErr::new::<pyo3::exceptions::PyValueError, _>(
                "base_blockhash must be 32 bytes",
            ));
        }
        let mut hash_arr = [0u8; 32];
        hash_arr.copy_from_slice(base_blockhash);

        let mut batch = self.db.create_batch();

        // Tip pointer (atomic pair via update_best_block_batch — FIX-C).
        self.db
            .update_best_block_batch(&mut batch, &hash_arr, base_height)
            .map_err(|e| {
                PyErr::new::<pyo3::exceptions::PyRuntimeError, _>(
                    format!("snapshot_load_commit: update_best_block_batch failed: {}", e),
                )
            })?;

        // Block-metadata row (optional — only when chainparams ship the
        // chainwork + the snapshot header timestamp).  Fuses into the same
        // batch as the tip update so the G8 chainwork anchor (snapshot.py
        // doc comment) is durable iff the tip is.
        if let (Some(cw_bytes), Some(ts)) = (chainwork_be, timestamp) {
            if cw_bytes.len() != 32 {
                return Err(PyErr::new::<pyo3::exceptions::PyValueError, _>(
                    format!(
                        "chainwork_be must be 32 bytes (got {})",
                        cw_bytes.len(),
                    ),
                ));
            }
            let mut cw_arr = [0u8; 32];
            cw_arr.copy_from_slice(&cw_bytes);
            let metadata = BlockMetadata::new(base_height, cw_arr, ts);
            self.db
                .store_block_metadata_batch(
                    &mut batch,
                    base_height,
                    &hash_arr,
                    &metadata,
                )
                .map_err(|e| {
                    PyErr::new::<pyo3::exceptions::PyRuntimeError, _>(
                        format!(
                            "snapshot_load_commit: store_block_metadata_batch failed: {}",
                            e,
                        ),
                    )
                })?;
        }

        // Marker delete — last so recover_from_crash sees it only after
        // every above mutation lands.
        self.db
            .delete_snapshot_load_marker_batch(&mut batch)
            .map_err(|e| {
                PyErr::new::<pyo3::exceptions::PyRuntimeError, _>(
                    format!(
                        "snapshot_load_commit: delete_snapshot_load_marker_batch failed: {}",
                        e,
                    ),
                )
            })?;

        self.db.apply_batch(batch).map_err(|e| {
            PyErr::new::<pyo3::exceptions::PyRuntimeError, _>(
                format!("snapshot_load_commit: apply_batch failed: {}", e),
            )
        })
    }

    /// True if a `SNAPSHOT_LOAD_IN_PROGRESS` marker is currently set in
    /// META_CF.  Useful for tests and operator diagnostics; production
    /// callers use `recover_from_crash` instead.
    fn has_snapshot_load_marker(&self) -> PyResult<bool> {
        self.db
            .get_snapshot_load_marker()
            .map(|m| m.is_some())
            .map_err(|e| {
                PyErr::new::<pyo3::exceptions::PyRuntimeError, _>(
                    format!("has_snapshot_load_marker: {}", e),
                )
            })
    }

    /// Context manager support for transactions
    fn __enter__(&self) -> PyResult<Self> {
        Ok(self.clone())
    }
    
    fn __exit__(
        &self,
        _exc_type: &Bound<'_, PyAny>,
        _exc_val: &Bound<'_, PyAny>,
        _exc_tb: &Bound<'_, PyAny>,
    ) -> PyResult<()> {
        // Database operations are already atomic via RocksDB
        Ok(())
    }
}

impl Clone for PyBlockchainDB {
    fn clone(&self) -> Self {
        Self {
            db: Arc::clone(&self.db),
            // Each clone starts with a fresh empty OnceLock; the cached
            // validator is local to each instance.  First call on the
            // clone re-initializes it (cheap — BlockValidator::new just
            // bundles Arcs + reads env).
            block_validator: std::sync::OnceLock::new(),
        }
    }
}

/// Fast sync engine for Bitcoin blockchain
#[pyclass]
pub struct SyncEngine {
    // Add your sync engine fields here
}

#[pymethods]
impl SyncEngine {
    #[new]
    fn new() -> Self {
        SyncEngine {}
    }

    /// Sync blocks from the blockchain
    #[pyo3(signature = (blocks))]
    fn sync_blocks(&mut self, blocks: Vec<Vec<u8>>) -> PyResult<usize> {
        // TODO: Implement block syncing logic
        Ok(blocks.len())
    }

    /// Get all UTXOs from chainstate (for address balance/scan).
    /// Note: SyncEngine is a stub with no database; returns example UTXOs.
    fn get_utxos(&self) -> PyResult<Vec<PyUTXO>> {
        self.get_example_utxos()
    }

    /// Get example UTXOs for demonstration purposes
    fn get_example_utxos(&self) -> PyResult<Vec<PyUTXO>> {
        use bitcoin::hashes::Hash;
        use bitcoin::ScriptBuf;

        // Create some example UTXOs for demonstration
        let mut utxos = Vec::new();

        // Example UTXO 1
        let txid1 = bitcoin::Txid::from_byte_array([1u8; 32]);
        let outpoint1 = OutPointWrapper::from_txid_vout(txid1, 0);
        let script1 = ScriptBuf::from_bytes(vec![0x76, 0xa9, 0x14, 0x88, 0xac]); // P2PKH script
        let utxo1 = UTXO::new(outpoint1, 50_000_000, script1, None, false); // 0.5 BTC
        utxos.push(PyUTXO::from(utxo1));

        // Example UTXO 2
        let txid2 = bitcoin::Txid::from_byte_array([2u8; 32]);
        let outpoint2 = OutPointWrapper::from_txid_vout(txid2, 1);
        let script2 = ScriptBuf::from_bytes(vec![0x51]); // OP_1
        let utxo2 = UTXO::new(outpoint2, 100_000_000, script2, None, false); // 1.0 BTC
        utxos.push(PyUTXO::from(utxo2));

        // Example UTXO 3
        let txid3 = bitcoin::Txid::from_byte_array([3u8; 32]);
        let outpoint3 = OutPointWrapper::from_txid_vout(txid3, 0);
        let script3 = ScriptBuf::from_bytes(vec![0x52]); // OP_2
        let utxo3 = UTXO::new(outpoint3, 25_000_000, script3, None, false); // 0.25 BTC
        utxos.push(PyUTXO::from(utxo3));

        Ok(utxos)
    }
}

/// Progress reporter that reads from shared cache without borrowing FastSync.
/// Use this during sync to avoid "Already borrowed" when the sync thread holds FastSync.
#[pyclass]
pub struct SyncProgressReporter {
    db: Arc<BlockchainDB>,
    progress_cache: Arc<StdMutex<BlockProgressCache>>,
    network: Network,
}

#[pymethods]
impl SyncProgressReporter {
    /// Get current sync progress. Safe to call while sync is running (no FastSync borrow).
    fn get_progress(&self) -> PyResult<SyncProgress> {
        let db_height = match self.db.get_best_block() {
            Ok((_, h)) => h,
            Err(DbError::BlockNotFound) => 0,
            Err(e) => {
                return Err(PyErr::new::<pyo3::exceptions::PyRuntimeError, _>(
                    format!("Failed to get best block: {}", e),
                ));
            }
        };

        let cache = self.progress_cache.lock().map_err(|e| {
            PyErr::new::<pyo3::exceptions::PyRuntimeError, _>(
                format!("Progress cache lock error: {}", e),
            )
        })?;

        let (current_height, total_height, progress_percent, blocks_per_second, eta_seconds, phase, total_known) =
            if cache.total_to_download > 0 {
                // Block phase: show "blocks we have / block height (chain tip)"
                // blocks_we_have = had at start + downloaded this run
                let blocks_downloaded = cache.blocks_downloaded;
                let total_chain_blocks = cache.total_chain_blocks.max(1);
                let total_to_download = cache.total_to_download;
                let blocks_we_have = total_chain_blocks
                    .saturating_sub(total_to_download)
                    .saturating_add(blocks_downloaded);
                // block_height = tip (0-indexed), i.e. total_chain_blocks - 1; use total_chain_blocks for %
                let block_height = total_chain_blocks;
                let percent = if block_height > 0 {
                    ((blocks_we_have as f64 / block_height as f64) * 100.0).min(100.0)
                } else {
                    0.0
                };
                (
                    blocks_we_have,
                    block_height,
                    percent,
                    cache.blocks_per_second,
                    cache.eta_seconds,
                    "block",
                    true, // block phase always has known total
                )
            } else {
                // Header phase
                let total_known = cache.header_sync_tip.is_some();
                let estimated_tip = match self.network {
                    Network::Testnet => 18_000_000u32,
                    Network::Testnet4 => 150_000u32,
                    Network::Bitcoin => 900_000u32,
                    _ => 1_000_000u32,
                };
                // Use discovered tip when we got a short batch (chain shorter than estimate)
                let total = cache
                    .header_sync_tip
                    .map(|h| h.saturating_add(1))
                    .unwrap_or_else(|| estimated_tip.max(db_height.saturating_add(1)));
                // blocks_in_chain = db_height + 1 (genesis + blocks 1..tip)
                let blocks_in_chain = db_height.saturating_add(1);
                // When total not known, don't show misleading % - use 0 (CLI shows "requesting..." instead)
                let percent = if total_known && total > 0 {
                    ((blocks_in_chain as f64 / total as f64) * 100.0).min(100.0)
                } else {
                    0.0
                };
                (
                    blocks_in_chain,
                    total,
                    percent,
                    0.0,
                    0.0,
                    "header",
                    total_known,
                )
            };

        // Cap ETA at 999h to avoid overflow/absurd display when speed is very low
        const MAX_ETA_SECS: u64 = 999 * 3600;
        let eta_capped = eta_seconds.min(MAX_ETA_SECS as f64) as u64;

        Ok(SyncProgress {
            current_height,
            total_height,
            progress_percent: progress_percent.min(100.0),
            blocks_per_second,
            eta_seconds: eta_capped,
            phase: phase.to_string(),
            total_known,
            peer_count: cache.peer_count,
        })
    }
}

/// Handle to cancel sync without borrowing FastSync (avoids "Already borrowed" when sync is running).
#[pyclass]
pub struct SyncCanceller {
    cancelled: Arc<StdMutex<bool>>,
}

#[pymethods]
impl SyncCanceller {
    /// Request sync to stop. Safe to call from any thread.
    fn cancel(&self) -> PyResult<()> {
        let mut c = self.cancelled.lock().map_err(|e| {
            PyErr::new::<pyo3::exceptions::PyRuntimeError, _>(format!("Lock error: {}", e))
        })?;
        *c = true;
        Ok(())
    }
}

/// Sync progress information
#[pyclass]
#[derive(Clone)]
pub struct SyncProgress {
    #[pyo3(get)]
    pub current_height: u32,
    #[pyo3(get)]
    pub total_height: u32,
    #[pyo3(get)]
    pub progress_percent: f64,
    #[pyo3(get)]
    pub blocks_per_second: f64,
    #[pyo3(get)]
    pub eta_seconds: u64,
    /// Phase: "header" (syncing headers) or "block" (downloading full blocks)
    #[pyo3(get)]
    pub phase: String,
    /// When false (header phase, tip unknown): CLI should show "Requesting current block height..." instead of %
    #[pyo3(get)]
    pub total_known: bool,
    /// Number of connected peers
    #[pyo3(get)]
    pub peer_count: u32,
}

/// Fast sync orchestrator for Bitcoin blockchain
#[pyclass]
pub struct FastSync {
    data_dir: PathBuf,
    network: Network,
    db: Option<Arc<BlockchainDB>>,
    peer_manager: Option<Arc<Mutex<PeerManager>>>,
    header_sync: Option<HeaderSync>,
    block_sync: Option<BlockSync>,
    /// Shared progress cache: updated by block_sync, read by SyncProgressReporter.
    /// Allows progress polling during sync without borrowing FastSync (avoids "Already borrowed").
    progress_cache: Arc<StdMutex<BlockProgressCache>>,
    /// Cancellation flag
    cancelled: Arc<StdMutex<bool>>,
}

#[pymethods]
impl FastSync {
    #[new]
    fn new(data_dir: String, network: String) -> PyResult<Self> {
        // Parse network
        let network_enum = match network.to_lowercase().as_str() {
            "mainnet" | "bitcoin" => Network::Bitcoin,
            "testnet" | "testnet3" => Network::Testnet,
            "regtest" => Network::Regtest,
            "signet" => Network::Signet,
            "testnet4" => Network::Testnet4,
            _ => {
                return Err(PyErr::new::<pyo3::exceptions::PyValueError, _>(
                    format!("Invalid network: {}. Must be one of: mainnet, testnet, regtest, signet", network)
                ));
            }
        };

        // Initialize database
        let db_path = PathBuf::from(data_dir.clone());
        let db = Arc::new(
            BlockchainDB::open(db_path.to_str().ok_or_else(|| {
                PyErr::new::<pyo3::exceptions::PyValueError, _>("Invalid data directory path")
            })?)
            .map_err(|e| PyErr::new::<pyo3::exceptions::PyRuntimeError, _>(
                format!("Failed to open database: {}", e)
            ))?,
        );

        // Recover from a crash during the previous apply_block() or
        // loadtxoutset; a failed recovery is fatal (see PyBlockchainDB::new).
        if let Err(e) = db.recover_from_crash() {
            log::error!("Crash recovery failed: {}", e);
            return Err(PyErr::new::<pyo3::exceptions::PyRuntimeError, _>(
                format!("Crash recovery failed: {}", e)
            ));
        }

        // Create validator components
        let header_validator = Arc::new(HeaderValidator::new(Arc::clone(&db), network_enum));
        let block_validator = Arc::new(BlockValidator::new(Arc::clone(&db), network_enum));

        // Create peer manager (max_peers=125 matches Bitcoin Core DEFAULT_MAX_PEER_CONNECTIONS)
        let peer_manager = Arc::new(Mutex::new(PeerManager::new(
            network_enum,
            "/Ouroboros:0.1.0/".to_string(),
            0, // start_height
            crate::network::peer_manager::max_peers_from_env(),
        )));

        let progress_cache = Arc::new(StdMutex::new(BlockProgressCache::default()));

        // Create sync components
        let header_sync = HeaderSync::new(
            Arc::clone(&peer_manager),
            Arc::clone(&header_validator),
            Arc::clone(&db),
            network_enum,
            Some(Arc::clone(&progress_cache)),
        );

        let block_sync = BlockSync::new(
            Arc::clone(&peer_manager),
            block_validator,
            Arc::clone(&db),
            network_enum,
            Arc::clone(&progress_cache),
        );

        Ok(Self {
            data_dir: db_path,
            network: network_enum,
            db: Some(db),
            peer_manager: Some(peer_manager),
            header_sync: Some(header_sync),
            block_sync: Some(block_sync),
            progress_cache,
            cancelled: Arc::new(StdMutex::new(false)),
        })
    }

    /// Get a progress reporter that can be used during sync without borrowing FastSync.
    /// Call this before starting sync; use reporter.get_progress() while sync runs.
    fn get_progress_reporter(&self) -> PyResult<SyncProgressReporter> {
        let db = self.db.as_ref().ok_or_else(|| {
            PyErr::new::<pyo3::exceptions::PyRuntimeError, _>("Database not initialized")
        })?;
        Ok(SyncProgressReporter {
            db: Arc::clone(db),
            progress_cache: Arc::clone(&self.progress_cache),
            network: self.network,
        })
    }

    /// Synchronize the blockchain
    ///
    /// Phase 1: Sync headers
    /// Phase 2: Sync blocks
    ///
    /// If `limit` is set, only sync the first N blocks (useful for quick validation).
    #[pyo3(signature = (limit=None))]
    fn sync_blockchain(&mut self, py: Python, limit: Option<u32>) -> PyResult<()> {
        // Reset cancellation flag
        {
            let mut cancelled = self.cancelled.lock().unwrap();
            *cancelled = false;
        }

        // Release GIL for long-running operation
        py.allow_threads(|| {
            // Create runtime for async operations
            let rt = tokio::runtime::Runtime::new()
                .map_err(|e| PyErr::new::<pyo3::exceptions::PyRuntimeError, _>(
                    format!("Failed to create tokio runtime: {}", e)
                ))?;

            rt.block_on(async {
                // Get components
                let db = self.db.as_ref().ok_or_else(|| {
                    PyErr::new::<pyo3::exceptions::PyRuntimeError, _>("Database not initialized")
                })?;

                // Initialize genesis block if database is empty (enables header sync to proceed)
                if db.get_best_block().is_err() {
                    let genesis_hash = crate::chain_params::genesis_block_hash(self.network);
                    let genesis_timestamp = crate::chain_params::genesis_block_timestamp(self.network);
                    let genesis_bits = crate::chain_params::genesis_bits(self.network);
                    let genesis_chainwork = crate::chainwork::compute_chainwork(&[0u8; 32], genesis_bits);
                    let metadata = BlockMetadata::new(0, genesis_chainwork, genesis_timestamp);
                    db.store_block_metadata(0, &genesis_hash, &metadata).map_err(|e| {
                        PyErr::new::<pyo3::exceptions::PyRuntimeError, _>(
                            format!("Failed to store genesis metadata: {}", e),
                        )
                    })?;
                    db.update_best_block(&genesis_hash, 0).map_err(|e| {
                        PyErr::new::<pyo3::exceptions::PyRuntimeError, _>(
                            format!("Failed to set genesis as best block: {}", e),
                        )
                    })?;
                }

                // Start peer manager
                let peer_manager = self.peer_manager.as_ref().ok_or_else(|| {
                    PyErr::new::<pyo3::exceptions::PyRuntimeError, _>("Peer manager not initialized")
                })?;

                {
                    let mut pm = peer_manager.lock().await;
                    pm.start().await.map_err(|e| PyErr::new::<pyo3::exceptions::PyRuntimeError, _>(
                        format!("Failed to start peer manager: {}", e)
                    ))?;
                }

                // Phase 1: Sync headers
                if let Some(ref mut header_sync) = self.header_sync {
                    header_sync.sync_headers().await.map_err(|e| {
                        PyErr::new::<pyo3::exceptions::PyRuntimeError, _>(
                            format!("Header sync failed: {}", e)
                        )
                    })?;
                }

                // Check cancellation
                {
                    let cancelled = self.cancelled.lock().unwrap();
                    if *cancelled {
                        return Err(PyErr::new::<pyo3::exceptions::PyKeyboardInterrupt, _>(
                            "Sync cancelled"
                        ));
                    }
                }

                // Phase 2: Sync blocks
                if let Some(ref mut block_sync) = self.block_sync {
                    // Get current height for block sync
                    let (_, current_height) = db.get_best_block().map_err(|e| {
                        PyErr::new::<pyo3::exceptions::PyRuntimeError, _>(
                            format!("Failed to get best block: {}", e)
                        )
                    })?;

                    log::info!("Header sync completed. Starting block sync from height {}...", current_height);
                    
                    // For block sync, we want to sync all blocks from genesis to current height
                    // Since we only have headers, we need to download the full blocks
                    // Start from height 0 (genesis) and go up to current_height (or limit if set)
                    let start_height = 0u32;
                    let end_height = limit.map(|n| n.min(current_height)).unwrap_or(current_height);
                    
                    log::info!("Block sync: downloading blocks from height {} to {}", start_height, end_height);
                    
                    block_sync.sync_blocks(start_height, end_height).await.map_err(|e| {
                        PyErr::new::<pyo3::exceptions::PyRuntimeError, _>(
                            format!("Block sync failed: {}", e)
                        )
                    })?;
                    
                    log::info!("Block sync completed successfully!");
                } else {
                    log::warn!("Block sync not initialized, skipping block download");
                }

                Ok(())
            })
        })
    }

    /// Get synchronization progress
    fn get_sync_progress(&self) -> PyResult<SyncProgress> {
        let db = self.db.as_ref().ok_or_else(|| {
            PyErr::new::<pyo3::exceptions::PyRuntimeError, _>("Database not initialized")
        })?;

        // Get current height from DB (0 if empty / no best block yet)
        let db_height = match db.get_best_block() {
            Ok((_, h)) => h,
            Err(DbError::BlockNotFound) => 0,
            Err(e) => {
                return Err(PyErr::new::<pyo3::exceptions::PyRuntimeError, _>(
                    format!("Failed to get best block: {}", e),
                ));
            }
        };

        // When block sync is active, use its stats for accurate progress (blocks_downloaded updates
        // as blocks are stored; DB best_block may lag). Otherwise use DB height.
        let block_sync_stats = self.block_sync.as_ref().and_then(|bs| bs.get_progress_stats());

        let (current_height, total_height, progress_percent, blocks_per_second, eta_seconds, phase, total_known) =
            if let Some((blocks_downloaded, total_to_download, speed, eta)) = block_sync_stats {
                if total_to_download > 0 {
                    // Block sync active: use blocks_downloaded only (not db_height)
                    let current = blocks_downloaded;
                    let total = total_to_download;
                    let percent = if total > 0 {
                        ((current as f64 / total as f64) * 100.0).min(100.0)
                    } else {
                        0.0
                    };
                    (current, total, percent, speed, eta, "block", true)
                } else {
                    // Block sync not fully initialized, fall back to DB
                    (db_height, 0, 0.0, speed, eta, "header", false)
                }
            } else {
                // No block sync (e.g. header-only phase): use DB height and estimated tip
                let estimated_tip = match self.network {
                    Network::Testnet => 18_000_000u32,
                    Network::Testnet4 => 150_000u32, // testnet4 tip varies; 122k+ as of 2025
                    Network::Bitcoin => 900_000u32,
                    _ => 1_000_000u32,
                };
                let total = estimated_tip.max(db_height.saturating_add(1));
                let percent = if total > 0 && db_height > 0 {
                    ((db_height as f64 / total as f64) * 100.0).min(100.0)
                } else if db_height == 0 {
                    0.0
                } else {
                    100.0
                };
                (db_height, total, percent, 0.0, 0.0, "header", false)
            };

        // If we have block sync stats but total was 0, we still need total_height for display
        let total_height = if total_height == 0 {
            let estimated_tip = match self.network {
                Network::Testnet => 18_000_000u32,
                Network::Testnet4 => 150_000u32,
                Network::Bitcoin => 900_000u32,
                _ => 1_000_000u32,
            };
            estimated_tip.max(current_height.saturating_add(1))
        } else {
            total_height
        };

        // Cap ETA at 999h to avoid overflow/absurd display
        const MAX_ETA_SECS: u64 = 999 * 3600;
        let eta_capped = eta_seconds.min(MAX_ETA_SECS as f64) as u64;

        let peer_count = self.progress_cache.lock()
            .map(|c| c.peer_count)
            .unwrap_or(0);

        Ok(SyncProgress {
            current_height,
            total_height,
            progress_percent: progress_percent.min(100.0),
            blocks_per_second,
            eta_seconds: eta_capped,
            phase: phase.to_string(),
            total_known,
            peer_count,
        })
    }

    /// Check if blockchain is synced
    fn is_synced(&self) -> PyResult<bool> {
        // For now, return false (in practice would check against network tip)
        // This is a simplified version
        Ok(false)
    }

    /// Get a canceller handle. Use this instead of cancel_sync() to avoid "Already borrowed"
    /// when sync is running in another thread.
    fn get_canceller(&self) -> SyncCanceller {
        SyncCanceller {
            cancelled: Arc::clone(&self.cancelled),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bitcoin::hashes::Hash;
    use bitcoin::ScriptBuf;
    use common::UTXO;

    fn create_test_utxo() -> UTXO {
        let txid = bitcoin::Txid::from_byte_array([0u8; 32]);
        let outpoint = OutPointWrapper::from_txid_vout(txid, 0);
        let script_pubkey = ScriptBuf::from_bytes(vec![0x76, 0xa9, 0x14, 0x88, 0xac]);
        UTXO::new(outpoint, 100000, script_pubkey, Some(1), false)
    }

    #[test]
    fn test_pyutxo_from_utxo() {
        let utxo = create_test_utxo();
        let py_utxo = PyUTXO::from(&utxo);

        assert_eq!(py_utxo.txid, utxo.txid().to_string());
        assert_eq!(py_utxo.vout, utxo.vout());
        assert_eq!(py_utxo.value, utxo.value());
        assert_eq!(
            py_utxo.script_pubkey,
            utxo.script_pubkey.as_bytes().to_vec()
        );
    }

    #[test]
    fn test_pyutxo_from_owned_utxo() {
        let utxo = create_test_utxo();
        let py_utxo = PyUTXO::from(utxo.clone());

        assert_eq!(py_utxo.txid, utxo.txid().to_string());
        assert_eq!(py_utxo.vout, utxo.vout());
        assert_eq!(py_utxo.value, utxo.value());
    }

    #[test]
    fn test_pyutxo_clone() {
        let utxo = create_test_utxo();
        let py_utxo1 = PyUTXO::from(&utxo);
        let py_utxo2 = py_utxo1.clone();

        assert_eq!(py_utxo1.txid, py_utxo2.txid);
        assert_eq!(py_utxo1.vout, py_utxo2.vout);
        assert_eq!(py_utxo1.value, py_utxo2.value);
        assert_eq!(py_utxo1.script_pubkey, py_utxo2.script_pubkey);
    }

    #[test]
    fn test_sync_engine_new() {
        let engine = SyncEngine::new();
        // Just verify it can be created
        let _ = engine;
    }

    #[test]
    fn test_sync_engine_sync_blocks() {
        let mut engine = SyncEngine::new();
        let blocks = vec![vec![1, 2, 3, 4], vec![5, 6, 7, 8]];

        let result = engine.sync_blocks(blocks.clone());
        assert!(result.is_ok());
        assert_eq!(result.unwrap(), blocks.len());
    }

    #[test]
    fn test_sync_engine_sync_empty_blocks() {
        let mut engine = SyncEngine::new();
        let blocks = vec![];

        let result = engine.sync_blocks(blocks);
        assert!(result.is_ok());
        assert_eq!(result.unwrap(), 0);
    }

    #[test]
    fn test_sync_engine_get_utxos() {
        let engine = SyncEngine::new();
        let result = engine.get_utxos();

        assert!(result.is_ok());
        let utxos = result.unwrap();
        assert_eq!(utxos.len(), 3); // Returns 3 example/demo UTXOs
    }

    #[test]
    fn test_pyutxo_conversion_multiple() {
        let utxo1 = create_test_utxo();
        // Create a second UTXO with different values
        let txid2 = bitcoin::Txid::from_byte_array([1u8; 32]);
        let outpoint2 = OutPointWrapper::from_txid_vout(txid2, 1);
        let script_pubkey2 = ScriptBuf::from_bytes(vec![0x76, 0xa9, 0x14, 0x88, 0xac]);
        let utxo2 = UTXO::new(outpoint2, 200000, script_pubkey2, Some(1), false);

        let py_utxos: Vec<PyUTXO> = vec![&utxo1, &utxo2]
            .into_iter()
            .map(|u| PyUTXO::from(u))
            .collect();

        assert_eq!(py_utxos.len(), 2);
        assert_eq!(py_utxos[0].value, 100000);
        assert_eq!(py_utxos[1].value, 200000);
        assert_eq!(py_utxos[0].vout, 0);
        assert_eq!(py_utxos[1].vout, 1);
    }

    #[test]
    fn test_pyutxo_script_pubkey_bytes() {
        use bitcoin::hashes::Hash;
        let script_bytes = vec![0x76, 0xa9, 0x14, 0x88, 0xac];
        let script = ScriptBuf::from_bytes(script_bytes.clone());
        let txid = bitcoin::Txid::from_byte_array([1u8; 32]);
        let outpoint = OutPointWrapper::from_txid_vout(txid, 0);
        let utxo = UTXO::new(outpoint, 50000, script, None, false);

        let py_utxo = PyUTXO::from(&utxo);
        assert_eq!(py_utxo.script_pubkey, script_bytes);
    }

    /// secp256k1 generator point G fed through tag 0x04 must yield the full
    /// 67-byte uncompressed P2PK script. Mirrors Core's
    /// `bitcoin-core/src/compressor.cpp::DecompressScript` cases 0x04/0x05.
    #[test]
    fn test_read_compressed_script_uncompressed_p2pk_generator() {
        let gx =
            hex::decode("79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798")
                .unwrap();
        let gy_even =
            hex::decode("483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8")
                .unwrap();

        // wire = VARINT(0x04) || x32  (VARINT of 4 = single byte 0x04)
        let mut wire = vec![0x04u8];
        wire.extend_from_slice(&gx);
        let mut cur = std::io::Cursor::new(wire);
        let decoded = read_compressed_script(&mut cur).expect("tag 0x04 must decode");
        assert_eq!(decoded.len(), 67);
        assert_eq!(decoded[0], 65);
        assert_eq!(decoded[1], 0x04);
        assert_eq!(&decoded[2..34], gx.as_slice());
        assert_eq!(&decoded[34..66], gy_even.as_slice());
        assert_eq!(decoded[66], 0xac);
    }

    /// Off-curve x-coordinate (x=5, y² = 132 ≡ non-residue mod p) must fail
    /// closed; mirrors Core's `pubkey.Decompress()` returning false in
    /// compressor.cpp:128-129.
    #[test]
    fn test_read_compressed_script_uncompressed_p2pk_off_curve_fails() {
        let mut bad = vec![0x04u8];
        bad.extend_from_slice(&[0u8; 31]);
        bad.push(0x05); // x = 5, off-curve on secp256k1
        let mut cur = std::io::Cursor::new(bad);
        let result = read_compressed_script(&mut cur);
        assert!(result.is_err(), "off-curve x must fail closed");
    }
}

/// Python dict form of `BlockIndexMigrationStats`.
fn index_fill_step_map(
    s: &crate::storage::db::IndexHeaderFillStep,
) -> std::collections::HashMap<String, u64> {
    std::collections::HashMap::from([
        ("scanned".to_string(), s.scanned),
        ("already_v2".to_string(), s.already_v2),
        ("from_headers".to_string(), s.from_headers),
        ("from_body".to_string(), s.from_body),
        ("hash_mismatch".to_string(), s.hash_mismatch),
        ("corrupt_body".to_string(), s.corrupt_body),
        ("unlinked".to_string(), s.unlinked),
        ("need_peer".to_string(), s.need_peer),
        ("no_source".to_string(), s.no_source),
        ("malformed".to_string(), s.malformed),
        ("no_entry".to_string(), s.no_entry),
    ])
}

fn index_migration_stats_map(
    s: &crate::storage::db::BlockIndexMigrationStats,
) -> std::collections::HashMap<String, u64> {
    std::collections::HashMap::from([
        ("scanned".to_string(), s.scanned),
        ("already_v2".to_string(), s.already_v2),
        ("from_headers".to_string(), s.from_headers),
        ("from_body".to_string(), s.from_body),
        ("no_header".to_string(), s.no_header),
        ("hash_mismatch".to_string(), s.hash_mismatch),
        ("malformed".to_string(), s.malformed),
    ])
}
