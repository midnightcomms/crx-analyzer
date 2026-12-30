//! Lossless storage of repeated caller-route diagnostics. Native proof and the
//! independent caller-authorization fields are never moved into this pool.
use base64::Engine;
use flate2::{read::MultiGzDecoder, write::GzEncoder, Compression};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::io::{Read, Write};

const REFERENCE: &str = "source-evidence-ref-v1";
const MIN_FRAGMENT: usize = 256;
const MAX_NODES: usize = 200_000;
const MAX_DEPTH: usize = 64;
const GZIP: &str = "source-evidence-gzip-v1";
const MAX_FRAGMENT_BYTES: usize = 850_000;
const MAX_EXPANDED_BYTES: usize = 8 * 1024 * 1024;

pub(crate) fn compressed(value: &Value) -> Option<(String, Value, Value)> {
    if !portable_numbers(value) {
        return None;
    }
    let raw = serde_json::to_vec(value).ok()?;
    if raw.len() < MIN_FRAGMENT || raw.len() > MAX_FRAGMENT_BYTES {
        return None;
    }
    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(&raw).ok()?;
    let gzip = encoder.finish().ok()?;
    let key = format!("{:x}", Sha256::digest(&raw));
    let stored = json!({"model_version":GZIP,"uncompressed_bytes":raw.len(),"data":base64::engine::general_purpose::STANDARD.encode(gzip)});
    let reference = json!({"model_version":REFERENCE,"sha256":key});
    (serde_json::to_vec(&stored).ok()?.len()
        + serde_json::to_vec(&reference).ok()?.len()
        + key.len()
        + 36
        < raw.len())
    .then_some((key, stored, reference))
}
fn stored_fragment(stored: &Value) -> Result<Value, String> {
    if stored["model_version"] != GZIP {
        return Ok(stored.clone());
    }
    if stored.as_object().is_none_or(|o| o.len() != 3) {
        return Err("Malformed compressed source evidence".into());
    }
    let expected = stored["uncompressed_bytes"]
        .as_u64()
        .filter(|n| *n <= MAX_FRAGMENT_BYTES as u64)
        .ok_or("Compressed source evidence size exceeds limit")?;
    let data = stored["data"]
        .as_str()
        .filter(|s| s.len() <= MAX_FRAGMENT_BYTES * 2)
        .ok_or("Compressed source evidence data exceeds limit")?;
    let encoded = base64::engine::general_purpose::STANDARD
        .decode(data)
        .map_err(|_| "Invalid compressed source evidence encoding")?;
    let mut raw = Vec::new();
    MultiGzDecoder::new(encoded.as_slice())
        .take(expected + 1)
        .read_to_end(&mut raw)
        .map_err(|_| "Invalid compressed source evidence stream")?;
    if raw.len() as u64 != expected {
        return Err("Compressed source evidence length mismatch".into());
    }
    let value: Value =
        serde_json::from_slice(&raw).map_err(|_| "Invalid compressed source evidence JSON")?;
    if !portable_numbers(&value) || serde_json::to_vec(&value).map_err(|e| e.to_string())? != raw {
        return Err("Noncanonical compressed source evidence".into());
    }
    Ok(value)
}

fn control(observation: &Value) -> Option<&Value> {
    observation
        .get("validation")?
        .get("caller_trust")?
        .get("routes")
}
fn control_mut(observation: &mut Value) -> Option<&mut Value> {
    observation
        .get_mut("validation")?
        .get_mut("caller_trust")?
        .get_mut("routes")
}
fn portable_numbers(value: &Value) -> bool {
    match value {
        Value::Number(n) => {
            n.as_u64().is_some_and(|n| n <= 9_007_199_254_740_991)
                || n.as_i64()
                    .is_some_and(|n| n.unsigned_abs() <= 9_007_199_254_740_991)
        }
        Value::Array(a) => a.iter().all(portable_numbers),
        Value::Object(o) => o.values().all(portable_numbers),
        _ => true,
    }
}
fn fragment(value: &Value) -> Option<(String, usize)> {
    if !portable_numbers(value)
        || !(value.is_object()
            || value.is_array()
            || value.as_str().is_some_and(|s| s.len() >= MIN_FRAGMENT))
    {
        return None;
    }
    let encoded = serde_json::to_vec(value).ok()?;
    (encoded.len() >= MIN_FRAGMENT)
        .then(|| (format!("{:x}", Sha256::digest(&encoded)), encoded.len()))
}
fn spend(remaining: &mut usize, depth: usize) -> Result<(), String> {
    if *remaining == 0 || depth > MAX_DEPTH {
        return Err("Source evidence expansion exceeded its work or nesting limit".into());
    }
    *remaining -= 1;
    Ok(())
}
fn children(value: &Value) -> Box<dyn Iterator<Item = &Value> + '_> {
    match value {
        Value::Array(a) => Box::new(a.iter()),
        Value::Object(o) => Box::new(o.values()),
        _ => Box::new(std::iter::empty()),
    }
}
fn tally(
    value: &Value,
    counts: &mut HashMap<String, (usize, usize)>,
    remaining: &mut usize,
    depth: usize,
) -> Result<(), String> {
    spend(remaining, depth)?;
    if let Some((key, size)) = fragment(value) {
        let entry = counts.entry(key).or_insert((0, size));
        entry.0 += 1;
    }
    for child in children(value) {
        tally(child, counts, remaining, depth + 1)?;
    }
    Ok(())
}
fn intern(
    value: &Value,
    counts: &HashMap<String, (usize, usize)>,
    pool: &mut Map<String, Value>,
    remaining: &mut usize,
    depth: usize,
) -> Result<Value, String> {
    spend(remaining, depth)?;
    if let Some((key, size)) = fragment(value) {
        let count = counts.get(&key).map_or(0, |x| x.0);
        let reference = json!({"model_version":REFERENCE,"sha256":key});
        let ref_bytes = serde_json::to_vec(&reference)
            .map_err(|e| e.to_string())?
            .len();
        if count > 1 && (count - 1) * size > count * ref_bytes + key.len() + 4 {
            // A flat, complete fragment keeps reconstruction independent of
            // compaction order. Refuse a conflicting pool entry.
            if pool.get(&key).is_none_or(|old| old == value) {
                pool.insert(key, value.clone());
                return Ok(reference);
            }
        }
    }
    match value {
        Value::Array(a) => a
            .iter()
            .map(|v| intern(v, counts, pool, remaining, depth + 1))
            .collect::<Result<Vec<_>, _>>()
            .map(Value::Array),
        Value::Object(o) => o
            .iter()
            .map(|(k, v)| Ok((k.clone(), intern(v, counts, pool, remaining, depth + 1)?)))
            .collect::<Result<Map<_, _>, String>>()
            .map(Value::Object),
        _ => Ok(value.clone()),
    }
}
/// Optional compaction. If it cannot finish or save bytes, leave the result
/// unchanged. The normal report output limit remains the final gate.
pub fn compact(result: &mut Value) {
    if !result["analysis"]["source_evidence_pool"].is_null() {
        return;
    }
    let Some(observations) = result["analysis"]["code_observations"].as_array() else {
        return;
    };
    let mut counts = HashMap::new();
    let mut remaining = MAX_NODES;
    for value in observations.iter().filter_map(control) {
        if tally(value, &mut counts, &mut remaining, 0).is_err() {
            return;
        }
    }
    let mut pool = Map::new();
    let mut replacements = vec![];
    let mut before = 0;
    let mut after = 0;
    let mut remaining = MAX_NODES;
    for (index, observation) in observations.iter().enumerate() {
        if let Some(value) = control(observation) {
            let replacement = if let Some((key, stored, reference)) = compressed(value) {
                pool.insert(key, stored);
                reference
            } else {
                let Ok(replacement) = intern(value, &counts, &mut pool, &mut remaining, 0) else {
                    return;
                };
                replacement
            };
            before += serde_json::to_vec(value).map_or(0, |v| v.len());
            after += serde_json::to_vec(&replacement).map_or(usize::MAX / 4, |v| v.len());
            replacements.push((index, replacement));
        }
    }
    let mut input_replacements = vec![];
    for (index, file) in result["analysis"]["owasp_data_flow"]
        .as_array()
        .into_iter()
        .flatten()
        .enumerate()
    {
        if let Some(value) = file.get("inputs") {
            if let Some((key, stored, reference)) = compressed(value) {
                before += serde_json::to_vec(value).map_or(0, |v| v.len());
                after += serde_json::to_vec(&reference).map_or(usize::MAX / 4, |v| v.len());
                pool.insert(key, stored);
                input_replacements.push((index, reference));
            }
        }
    }
    let mut audit_replacements = vec![];
    for (key, value) in result["analysis"]["reference_audits"]
        .as_object()
        .into_iter()
        .flat_map(|m| m.iter())
    {
        if let Some((hash, stored, reference)) = compressed(value) {
            before += serde_json::to_vec(value).map_or(0, |v| v.len());
            after += serde_json::to_vec(&reference).map_or(usize::MAX / 4, |v| v.len());
            pool.insert(hash, stored);
            audit_replacements.push((key.clone(), reference));
        }
    }
    let pool_size = serde_json::to_vec(&pool).map_or(usize::MAX / 4, |v| v.len());
    if pool.is_empty() || after + pool_size + 32 >= before {
        return;
    }
    let observations = result["analysis"]["code_observations"]
        .as_array_mut()
        .unwrap();
    for (index, value) in replacements {
        if let Some(target) = control_mut(&mut observations[index]) {
            *target = value;
        }
    }
    for (index, value) in input_replacements {
        result["analysis"]["owasp_data_flow"][index]["inputs"] = value;
    }
    for (key, value) in audit_replacements {
        result["analysis"]["reference_audits"][key] = value;
    }
    result["analysis"]["source_evidence_pool"] = Value::Object(pool);
}
fn restore(
    value: &Value,
    pool: &Map<String, Value>,
    active: &mut HashSet<String>,
    remaining: &mut usize,
    bytes_remaining: &mut usize,
    depth: usize,
) -> Result<Value, String> {
    spend(remaining, depth)?;
    let bytes = match value {
        Value::String(s) => s.len(),
        Value::Object(o) => o.keys().map(String::len).sum(),
        _ => 1,
    };
    *bytes_remaining = bytes_remaining
        .checked_sub(bytes)
        .ok_or("Source evidence expansion exceeded its byte limit")?;
    if value["model_version"] == REFERENCE {
        if value.as_object().is_none_or(|o| o.len() != 2) {
            return Err("Malformed source evidence reference".into());
        }
        let key = value["sha256"]
            .as_str()
            .filter(|k| k.len() == 64 && k.bytes().all(|b| b.is_ascii_hexdigit()))
            .ok_or("Malformed source evidence hash")?;
        if !active.insert(key.to_string()) {
            return Err("Cyclic source evidence reference".into());
        }
        let stored = stored_fragment(pool.get(key).ok_or("Missing source evidence fragment")?)?;
        let encoded = serde_json::to_vec(&stored).map_err(|e| e.to_string())?;
        if format!("{:x}", Sha256::digest(&encoded)) != key {
            return Err("Changed source evidence fragment".into());
        }
        let restored = restore(&stored, pool, active, remaining, bytes_remaining, depth + 1)?;
        active.remove(key);
        return Ok(restored);
    }
    match value {
        Value::Array(a) => a
            .iter()
            .map(|v| restore(v, pool, active, remaining, bytes_remaining, depth + 1))
            .collect::<Result<Vec<_>, _>>()
            .map(Value::Array),
        Value::Object(o) => o
            .iter()
            .map(|(k, v)| {
                Ok((
                    k.clone(),
                    restore(v, pool, active, remaining, bytes_remaining, depth + 1)?,
                ))
            })
            .collect::<Result<Map<_, _>, String>>()
            .map(Value::Object),
        _ => Ok(value.clone()),
    }
}
/// Verify every reference and commit atomically, before validation or rendering.
pub fn expand(result: &mut Value) -> Result<(), String> {
    let key = if result["analysis"]["code_observations"].is_array() {
        "code_observations"
    } else {
        "security_findings"
    };
    let Some(observations) = result["analysis"][key].as_array() else {
        return Ok(());
    };
    let empty = Map::new();
    let pool = if result["analysis"]["source_evidence_pool"].is_null() {
        &empty
    } else {
        result["analysis"]["source_evidence_pool"]
            .as_object()
            .ok_or("Malformed source evidence pool")?
    };
    let mut replacements = vec![];
    let mut remaining = MAX_NODES;
    let mut bytes_remaining = MAX_EXPANDED_BYTES;
    for (index, observation) in observations.iter().enumerate() {
        if let Some(value) = control(observation) {
            replacements.push((
                index,
                restore(
                    value,
                    pool,
                    &mut HashSet::new(),
                    &mut remaining,
                    &mut bytes_remaining,
                    0,
                )?,
            ));
        }
    }
    let mut input_replacements = vec![];
    for (index, file) in result["analysis"]["owasp_data_flow"]
        .as_array()
        .into_iter()
        .flatten()
        .enumerate()
    {
        if let Some(value) = file.get("inputs") {
            input_replacements.push((
                index,
                restore(
                    value,
                    pool,
                    &mut HashSet::new(),
                    &mut remaining,
                    &mut bytes_remaining,
                    0,
                )?,
            ));
        }
    }
    let mut audit_replacements = vec![];
    for (key, value) in result["analysis"]["reference_audits"]
        .as_object()
        .into_iter()
        .flat_map(|m| m.iter())
    {
        audit_replacements.push((
            key.clone(),
            restore(
                value,
                pool,
                &mut HashSet::new(),
                &mut remaining,
                &mut bytes_remaining,
                0,
            )?,
        ));
    }
    let observations = result["analysis"][key].as_array_mut().unwrap();
    for (index, value) in replacements {
        if let Some(target) = control_mut(&mut observations[index]) {
            *target = value;
        }
    }
    for (index, value) in input_replacements {
        result["analysis"]["owasp_data_flow"][index]["inputs"] = value;
    }
    for (key, value) in audit_replacements {
        result["analysis"]["reference_audits"][key] = value;
    }
    result["analysis"]
        .as_object_mut()
        .unwrap()
        .remove("source_evidence_pool");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    fn fixture() -> Value {
        let dependency = json!({"model_version":"computed-input-selection-v1","source":"local.js","location":{"line":0,"column":5},"scope":"A".repeat(600),"key_candidates":["first","second"]});
        let observation = json!({"validation":{"caller_trust":{"status":"unresolved","index_complete":true,"routes":{"input_control":{"computed_selections":[dependency.clone(),dependency],"truncated":false}}},"runtime_test":{"native_proof":"keep"}}});
        json!({"analysis":{"code_observations":[observation.clone(),observation,{"rule_id":"other"}]},"chrome_probe":{"native_records":[1,2,3]}})
    }
    #[test]
    fn input_ownership_ledgers_round_trip_and_damage_is_atomic() {
        let mut original = fixture();
        original["analysis"]["owasp_data_flow"] = json!([{"file":"renamed.js","inputs":[{"trace_id":"a".repeat(64),"gaps":["unresolved_receiver"],"ownership":{"sources":[{"kind":"caller_parameter","note":"scope-bound ".repeat(100)}]}}]}]);
        original["analysis"]["reference_audits"] = json!({"audit":{"model_version":"export-reference-audit-v1","namespace_reads":[],"note":"source-only ".repeat(200)}});
        let mut packed = original.clone();
        compact(&mut packed);
        assert_eq!(
            packed["analysis"]["owasp_data_flow"][0]["inputs"]["model_version"],
            REFERENCE
        );
        let mut restored = packed.clone();
        assert_eq!(
            packed["analysis"]["reference_audits"]["audit"]["model_version"],
            REFERENCE
        );
        expand(&mut restored).unwrap();
        assert_eq!(restored, original);
        let key = packed["analysis"]["owasp_data_flow"][0]["inputs"]["sha256"]
            .as_str()
            .unwrap()
            .to_owned();
        packed["analysis"]["source_evidence_pool"][key]["data"] = json!("damaged");
        let before = packed.clone();
        assert!(expand(&mut packed).is_err());
        assert_eq!(packed, before);
    }
    #[test]
    fn compaction_round_trips_without_changing_native_proof_or_questions() {
        let original = fixture();
        let mut value = original.clone();
        compact(&mut value);
        let compacted = value.clone();
        assert!(
            serde_json::to_vec(&value).unwrap().len()
                < serde_json::to_vec(&original).unwrap().len()
        );
        assert_eq!(value["chrome_probe"], original["chrome_probe"]);
        assert_eq!(
            value["analysis"]["code_observations"]
                .as_array()
                .unwrap()
                .len(),
            3
        );
        compact(&mut value);
        assert_eq!(value, compacted);
        expand(&mut value).unwrap();
        assert_eq!(value, original);
        compact(&mut value);
        assert_eq!(value, compacted);
    }
    #[test]
    fn changed_missing_and_malformed_fragments_fail_atomically() {
        let mut value = fixture();
        compact(&mut value);
        let key = value["analysis"]["source_evidence_pool"]
            .as_object()
            .unwrap()
            .keys()
            .next()
            .unwrap()
            .clone();
        for mode in ["changed", "missing", "bad_pool"] {
            let mut changed = value.clone();
            match mode {
                "changed" => {
                    changed["analysis"]["source_evidence_pool"][&key] = json!({"changed":true})
                }
                "missing" => {
                    changed["analysis"]["source_evidence_pool"]
                        .as_object_mut()
                        .unwrap()
                        .remove(&key);
                }
                _ => changed["analysis"]["source_evidence_pool"] = json!([]),
            }
            let before = changed.clone();
            assert!(expand(&mut changed).is_err());
            assert_eq!(changed, before);
        }
    }
    #[test]
    fn expansion_limits_cannot_turn_missing_values_into_complete_traces() {
        let stored = json!(vec![0; 512]);
        let key = format!("{:x}", Sha256::digest(serde_json::to_vec(&stored).unwrap()));
        let reference = json!({"model_version":REFERENCE,"sha256":key});
        let mut value = json!({"analysis":{"source_evidence_pool":{key:stored},"code_observations":[{"validation":{"caller_trust":{"routes":{"input_control":vec![reference;512]}}}}]}});
        let before = value.clone();
        assert!(expand(&mut value)
            .unwrap_err()
            .contains("work or nesting limit"));
        assert_eq!(value, before);
    }
    #[test]
    fn browser_fixture_has_the_same_canonical_hash_and_values() {
        let fixture: Value = serde_json::from_str(include_str!(
            "../tests/fixtures/source-evidence-reference.json"
        ))
        .unwrap();
        let mut packed = fixture["packed"].clone();
        expand(&mut packed).unwrap();
        assert_eq!(packed, fixture["expanded"]);
    }
    #[test]
    fn compressed_browser_fixture_and_damage_checks_round_trip_atomically() {
        let fixture: Value =
            serde_json::from_str(include_str!("../tests/fixtures/source-evidence-gzip.json"))
                .unwrap();
        let packed = fixture["packed"].clone();
        let mut value = packed.clone();
        expand(&mut value).unwrap();
        assert_eq!(value, fixture["expanded"]);
        let key = packed["analysis"]["source_evidence_pool"]
            .as_object()
            .unwrap()
            .keys()
            .next()
            .unwrap();
        for (field, replacement) in [
            ("data", json!("bad!")),
            ("uncompressed_bytes", json!(1)),
            ("uncompressed_bytes", json!(MAX_FRAGMENT_BYTES + 1)),
        ] {
            let mut value = packed.clone();
            value["analysis"]["source_evidence_pool"][key][field] = replacement;
            let original = value.clone();
            assert!(expand(&mut value).is_err());
            assert_eq!(value, original);
        }
    }
    #[test]
    fn compressed_reference_repetition_has_a_total_expanded_byte_limit() {
        let (key, stored, reference) = compressed(&json!("x".repeat(600_000))).unwrap();
        let mut result = json!({"analysis":{"code_observations":[{"validation":{"caller_trust":{"routes":{"input_control":vec![reference;16]}}}}],"source_evidence_pool":{key:stored}}});
        let original = result.clone();
        assert!(expand(&mut result).unwrap_err().contains("byte limit"));
        assert_eq!(result, original);
    }
    #[test]
    fn unsafe_browser_numbers_are_not_interned() {
        let mut value = fixture();
        for observation in value["analysis"]["code_observations"]
            .as_array_mut()
            .unwrap()
        {
            if let Some(control) = control_mut(observation) {
                control["fraction"] = json!(1.0);
                control["large_integer"] = json!(u64::MAX);
            }
        }
        let original = value.clone();
        compact(&mut value);
        assert!(value["analysis"]["source_evidence_pool"]
            .as_object()
            .unwrap()
            .values()
            .all(portable_numbers));
        expand(&mut value).unwrap();
        assert_eq!(value, original);
    }
    #[test]
    fn absent_caller_data_is_untouched() {
        let mut value = json!({"analysis":{"code_observations":[{"rule_id":"other"}]}});
        let original = value.clone();
        compact(&mut value);
        expand(&mut value).unwrap();
        assert_eq!(value, original);
    }
}
