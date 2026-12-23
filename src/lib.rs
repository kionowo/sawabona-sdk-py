//! Native PyO3 extension for the Sawabona Python SDK.
//!
//! Binds the shared `sawabona-proof` kernel — the same crate the server and the
//! Rust SDK use — so the geometric proof is byte-identical by construction. The
//! Python layer keeps the HTTP/cache logic; only the cryptographic proof is
//! computed here.

use base64::{engine::general_purpose, Engine};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;

use sawabona_proof::crypto::{derive_key, hmac_sha256, sha256_hex as kernel_sha256_hex};
use sawabona_proof::proof::{
    derive_target_set,
    build_tile, compute_gpv, compute_proof as compute_gpv_proof, derive_figure_index,
    derive_geo_params, derive_proof_key, figure_descriptor,
};
use sawabona_proof::targets::resolve_collection;

/// Client-facing geometric operation (`{op_type, params}`). `BTreeMap` keeps the
/// serialized key order deterministic and byte-identical to the server.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct GeometricOp {
    op_type: String,
    params: BTreeMap<String, serde_json::Value>,
}

/// Convert a `GeometricOp` into the engine format (`{type, ...params}`) the tile
/// builder expects. Mirrors the server's `geometric_op_to_engine_op`.
fn op_to_engine_value(op: &GeometricOp) -> serde_json::Value {
    let mut map = serde_json::Map::new();
    map.insert("type".to_string(), serde_json::Value::String(op.op_type.clone()));
    for (k, v) in &op.params {
        map.insert(k.clone(), v.clone());
    }
    serde_json::Value::Object(map)
}

/// SHA-256 → hex. Exposed so the Python layer derives the device hash through
/// the same primitive as everything else.
#[pyfunction]
fn sha256_hex(data: &[u8]) -> String {
    kernel_sha256_hex(data)
}

/// Compute the geometric proof for a challenge, driving the single canonical
/// protocol via the kernel. `ops_json` is the JSON array of `{op_type, params}`
/// operations exactly as returned by the challenge endpoint.
///
/// Returns `(proof_b64, gpv_proof_b64_or_none)`.
#[pyfunction]
#[pyo3(signature = (license_key, device_hash, challenge_id, seed, ops_json, proof_version, require_gpv))]
#[allow(clippy::too_many_arguments)]
fn compute_proof(
    license_key: &str,
    device_hash: &str,
    challenge_id: &str,
    seed: u64,
    ops_json: &str,
    proof_version: u8,
    require_gpv: bool,
) -> PyResult<(String, Option<String>)> {
    if proof_version != 1 {
        return Err(PyValueError::new_err(format!(
            "unsupported proof protocol version: {proof_version}. Please upgrade your client."
        )));
    }

    let ops: Vec<GeometricOp> = serde_json::from_str(ops_json)
        .map_err(|e| PyValueError::new_err(format!("invalid ops JSON: {e}")))?;

    // 1. Bootstrap secret — identical derivation to the server.
    let code_hash = kernel_sha256_hex(b"geometric_proof_core");
    let info = format!("{device_hash}:{code_hash}:{challenge_id}");
    let bootstrap = derive_key(license_key.as_bytes(), info.as_bytes(), 32)
        .map_err(|e| PyValueError::new_err(format!("HKDF derivation failed: {e}")))?;

    // 2. Which family, then which figure — both from the bootstrap secret.
    //
    // The family used to arrive in the challenge and be passed in here. It is
    // derived now: a name on the wire told anyone watching which of the three
    // collections the proof would be computed against, and the unknown stayed
    // one figure in twenty-four however many families existed.
    let target_set = derive_target_set(&bootstrap, challenge_id);
    let collection = resolve_collection(target_set)
        .ok_or_else(|| PyValueError::new_err(format!("unknown target set: {target_set}")))?;
    let figure_index = derive_figure_index(&bootstrap, challenge_id, collection.count());
    let descriptor = figure_descriptor(collection.as_ref(), figure_index).ok_or_else(|| {
        PyValueError::new_err(format!(
            "figure index {figure_index} out of bounds for target set {target_set}"
        ))
    })?;
    let proof_key = derive_proof_key(&bootstrap, challenge_id, &descriptor);

    // 3. HMAC proof under the descriptor-bound key.
    let mut proof_data: Vec<u8> = Vec::new();
    proof_data.extend_from_slice(&seed.to_le_bytes());
    proof_data.extend_from_slice(challenge_id.as_bytes());
    for op in &ops {
        let op_json = serde_json::to_string(op)
            .map_err(|e| PyValueError::new_err(format!("op serialization failed: {e}")))?;
        let op_sig = hmac_sha256(&proof_key, op_json.as_bytes());
        proof_data.extend_from_slice(&op_sig);
    }
    let final_proof = hmac_sha256(&proof_key, &proof_data);
    let proof_b64 = general_purpose::STANDARD.encode(&final_proof);

    // 4. GPV second factor — only when the challenge requires it.
    let gpv_proof = if require_gpv {
        let engine_ops: Vec<serde_json::Value> = ops.iter().map(op_to_engine_value).collect();
        let geo_params = derive_geo_params(&proof_key, challenge_id);
        let tile = build_tile(seed, collection.as_ref(), &engine_ops, figure_index, &geo_params)
            .map_err(|e| PyValueError::new_err(format!("tile build failed: {e}")))?;
        let gpv = compute_gpv(&tile);
        let gpv_bytes = compute_gpv_proof(&gpv, challenge_id, &proof_key)
            .map_err(|e| PyValueError::new_err(format!("GPV proof failed: {e}")))?;
        Some(general_purpose::STANDARD.encode(&gpv_bytes))
    } else {
        None
    };

    Ok((proof_b64, gpv_proof))
}

#[pymodule]
fn _native(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(compute_proof, m)?)?;
    m.add_function(wrap_pyfunction!(sha256_hex, m)?)?;
    Ok(())
}
