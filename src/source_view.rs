use serde_json::{json, Value};
use sha2::{Digest, Sha256, Sha512};
use std::collections::HashSet;
use std::io::{Cursor, Read};
use zip::ZipArchive;

const MAX_CRX: usize = 100 * 1024 * 1024;
const MAX_FILES: usize = 5_000;
const MAX_PATH: usize = 256;
use crate::static_analysis::MAX_EXPANDED;
const PAGE_SIZE: usize = 1_000;
const CHUNK_SIZE: usize = 64 * 1024;
pub const HEX_PAGE_SIZE: usize = 4 * 1024;
pub const IMAGE_CHUNK_SIZE: usize = 256 * 1024;
pub const MAX_IMAGE_PREVIEW: u64 = 4 * 1024 * 1024;

pub fn image_mime(prefix: &[u8]) -> Option<&'static str> {
    if prefix.starts_with(b"\x89PNG\r\n\x1a\n") {
        Some("image/png")
    } else if prefix.starts_with(b"\xff\xd8\xff") {
        Some("image/jpeg")
    } else if prefix.starts_with(b"GIF87a") || prefix.starts_with(b"GIF89a") {
        Some("image/gif")
    } else if prefix.len() >= 12 && &prefix[..4] == b"RIFF" && &prefix[8..12] == b"WEBP" {
        Some("image/webp")
    } else if prefix.starts_with(b"BM") {
        Some("image/bmp")
    } else if prefix.starts_with(b"\0\0\x01\0") {
        Some("image/x-icon")
    } else {
        None
    }
}

fn hex_encode(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        output.push(DIGITS[(byte >> 4) as usize] as char);
        output.push(DIGITS[(byte & 15) as usize] as char);
    }
    output
}

fn safe_path(path: &str) -> bool {
    !path.is_empty()
        && path.len() <= MAX_PATH
        && !path.starts_with('/')
        && !path.contains("//")
        && !path.contains(['\\', '\0', ':'])
        && !path.chars().any(char::is_control)
        && path.split('/').all(|part| !matches!(part, "." | ".."))
}

fn verified_archive<'a>(crx: &'a [u8], id: &str) -> Result<ZipArchive<Cursor<&'a [u8]>>, String> {
    if crx.len() > MAX_CRX {
        return Err("CRX exceeds source viewer size limit".into());
    }
    let store_key = [crx3::WEBSTORE_PUBLISHER_KEY_HASH];
    let verified = crx3::verify(crx, &crx3::Policy::new().any_of(&store_key))
        .map_err(|e| format!("CRX signature verification failed: {e}"))?;
    if verified.id != id {
        return Err("Signed CRX extension ID does not match report".into());
    }
    if verified.diff {
        return Err("Differential CRX updates are not supported".into());
    }
    let offset = usize::try_from(verified.archive_offset).map_err(|_| "Invalid ZIP offset")?;
    let archive = crx.get(offset..).ok_or("Invalid ZIP offset")?;
    let zip =
        ZipArchive::new(Cursor::new(archive)).map_err(|e| format!("Invalid ZIP archive: {e}"))?;
    if zip.len() > MAX_FILES {
        return Err("Archive has too many entries".into());
    }
    Ok(zip)
}

fn checked_files(zip: &mut ZipArchive<Cursor<&[u8]>>) -> Result<Vec<(String, u64, usize)>, String> {
    let mut names = HashSet::new();
    let mut files = Vec::new();
    let mut expanded = 0u64;
    for index in 0..zip.len() {
        let entry = zip.by_index(index).map_err(|e| e.to_string())?;
        let path = entry
            .name()
            .map_err(|_| "Archive path is not valid UTF-8")?
            .to_string();
        if !safe_path(&path) || !names.insert(path.clone()) {
            return Err("Archive has unsafe or duplicate paths".into());
        }
        if entry.unix_mode().is_some_and(|mode| {
            let kind = mode & 0o170000;
            kind != 0 && kind != 0o100000 && kind != 0o040000
        }) {
            return Err("Archive contains an unsupported file type".into());
        }
        if entry.is_file() {
            expanded = expanded
                .checked_add(entry.size())
                .ok_or("Expanded size overflow")?;
            if expanded > MAX_EXPANDED {
                return Err("Archive expanded size exceeds limit".into());
            }
            files.push((path, entry.size(), index));
        }
    }
    Ok(files)
}

pub fn list(crx: &[u8], id: &str, offset: usize) -> Result<Value, String> {
    let mut zip = verified_archive(crx, id)?;
    let files = checked_files(&mut zip)?;
    if offset > files.len() {
        return Err("Invalid source page offset".into());
    }
    let page = files
        .iter()
        .skip(offset)
        .take(PAGE_SIZE)
        .map(|(path, bytes, _)| json!({"path":path,"bytes":bytes}))
        .collect::<Vec<_>>();
    Ok(json!({"files":page,"total":files.len(),"next_offset":
        if offset + page.len() < files.len() { Some(offset + page.len()) } else { None }}))
}

fn hash_reader(reader: &mut impl Read) -> Result<(String, String, u64), String> {
    let mut sha256 = Sha256::new();
    let mut sha512 = Sha512::new();
    let mut total = 0u64;
    let mut buffer = [0u8; 64 * 1024];
    loop {
        let read = reader
            .read(&mut buffer)
            .map_err(|e| format!("Cannot hash source file: {e}"))?;
        if read == 0 {
            break;
        }
        total = total
            .checked_add(read as u64)
            .ok_or("Source size overflow")?;
        if total > MAX_EXPANDED {
            return Err("Source exceeds expanded size limit".into());
        }
        sha256.update(&buffer[..read]);
        sha512.update(&buffer[..read]);
    }
    Ok((
        hex_encode(&sha256.finalize()),
        hex_encode(&sha512.finalize()),
        total,
    ))
}

pub fn file_hash(crx: &[u8], id: &str, path: &str) -> Result<Value, String> {
    if !safe_path(path) {
        return Err("Invalid source path".into());
    }
    let mut zip = verified_archive(crx, id)?;
    let files = checked_files(&mut zip)?;
    let (_, size, index) = files
        .iter()
        .find(|(name, _, _)| name == path)
        .ok_or("Source file not found")?;
    let mut entry = zip.by_index(*index).map_err(|e| e.to_string())?;
    let compressed_bytes = entry.compressed_size();
    let crc32 = entry.crc32();
    let compression = format!("{:?}", entry.compression());
    let (sha256, sha512, bytes) = hash_reader(&mut entry)?;
    if bytes != *size {
        return Err("Source file size changed during hashing".into());
    }
    Ok(
        json!({"path":path,"bytes":bytes,"compressed_bytes":compressed_bytes,
        "compression":compression,"crc32":format!("{crc32:08x}"),
        "sha256":sha256,"sha512":sha512}),
    )
}

pub fn chunk(crx: &[u8], id: &str, path: &str, offset: u64) -> Result<Value, String> {
    if !safe_path(path) {
        return Err("Invalid source path".into());
    }
    let mut zip = verified_archive(crx, id)?;
    let files = checked_files(&mut zip)?;
    let (_, size, index) = files
        .iter()
        .find(|(name, _, _)| name == path)
        .ok_or("Source file not found")?;
    if offset > *size {
        return Err("Invalid source offset".into());
    }
    let mut entry = zip.by_index(*index).map_err(|e| e.to_string())?;
    let skipped = std::io::copy(&mut entry.by_ref().take(offset), &mut std::io::sink())
        .map_err(|e| format!("Cannot read source file: {e}"))?;
    if skipped != offset {
        return Err("Source file ended before requested offset".into());
    }
    let remaining = *size - offset;
    let target = remaining.min((CHUNK_SIZE + 4) as u64) as usize;
    let mut bytes = vec![0u8; target];
    entry
        .read_exact(&mut bytes)
        .map_err(|e| format!("Cannot read source file: {e}"))?;
    let proposed = remaining.min(CHUNK_SIZE as u64) as usize;
    let end = if proposed == bytes.len() {
        proposed
    } else {
        (proposed..=bytes.len())
            .find(|&n| std::str::from_utf8(&bytes[..n]).is_ok())
            .ok_or("Source is not UTF-8 text; binary preview is disabled")?
    };
    let text = std::str::from_utf8(&bytes[..end])
        .map_err(|_| "Source is not UTF-8 text; binary preview is disabled")?;
    if text.contains('\0') {
        return Err("Source contains NUL bytes; binary preview is disabled".into());
    }
    let next = offset + end as u64;
    Ok(json!({"path":path,"offset":offset,"text":text,"bytes":size,
        "next_offset":if next < *size {Some(next)} else {None}}))
}

pub fn binary_chunk(
    crx: &[u8],
    id: &str,
    path: &str,
    offset: u64,
    image_mode: bool,
) -> Result<Value, String> {
    if !safe_path(path) {
        return Err("Invalid source path".into());
    }
    let mut zip = verified_archive(crx, id)?;
    let files = checked_files(&mut zip)?;
    let (_, size, index) = files
        .iter()
        .find(|(name, _, _)| name == path)
        .ok_or("Source file not found")?;
    if offset > *size {
        return Err("Invalid source offset".into());
    }
    let mut entry = zip.by_index(*index).map_err(|e| e.to_string())?;
    let mut prefix = [0u8; 16];
    let prefix_len = (*size).min(prefix.len() as u64) as usize;
    entry
        .read_exact(&mut prefix[..prefix_len])
        .map_err(|e| format!("Cannot read source file: {e}"))?;
    let mime = image_mime(&prefix[..prefix_len]);
    if image_mode && (mime.is_none() || *size > MAX_IMAGE_PREVIEW) {
        return Err("Image preview supports recognized raster files up to 4 MiB".into());
    }
    let skipped = std::io::copy(
        &mut entry
            .by_ref()
            .take(offset.saturating_sub(prefix_len as u64)),
        &mut std::io::sink(),
    )
    .map_err(|e| format!("Cannot read source file: {e}"))?;
    if skipped != offset.saturating_sub(prefix_len as u64) {
        return Err("Source file ended before requested offset".into());
    }
    // For page zero, the prefix was consumed for type detection and must be included in output.
    let page_size = if image_mode {
        IMAGE_CHUNK_SIZE
    } else {
        HEX_PAGE_SIZE
    };
    let target = (*size - offset).min(page_size as u64) as usize;
    let mut bytes = Vec::with_capacity(target);
    if offset < prefix_len as u64 {
        bytes.extend_from_slice(&prefix[offset as usize..prefix_len.min(offset as usize + target)]);
    }
    let remaining = target - bytes.len();
    if remaining > 0 {
        let mut tail = vec![0u8; remaining];
        entry
            .read_exact(&mut tail)
            .map_err(|e| format!("Cannot read source file: {e}"))?;
        bytes.extend_from_slice(&tail);
    }
    let next = offset + bytes.len() as u64;
    Ok(
        json!({"path":path,"offset":offset,"bytes":size,"hex":hex_encode(&bytes),
        "image_mime":mime,"next_offset":if next < *size {Some(next)} else {None}}),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rejects_unsafe_paths() {
        for path in ["../x.js", "/x.js", "x\\y.js", "x:js", "x//y.js"] {
            assert!(!safe_path(path));
        }
        assert!(safe_path("scripts/main.js"));
    }
    #[test]
    fn recognizes_only_raster_image_magic() {
        assert_eq!(image_mime(b"\x89PNG\r\n\x1a\nrest"), Some("image/png"));
        assert_eq!(image_mime(b"<svg xmlns=\"x\">"), None);
        assert_eq!(image_mime(b"not an image"), None);
        assert_eq!(hex_encode(&[0, 15, 255]), "000fff");
    }
    #[test]
    fn hashes_uncompressed_entry_bytes() {
        let (sha256, sha512, bytes) = hash_reader(&mut Cursor::new(b"abc")).unwrap();
        assert_eq!(bytes, 3);
        assert_eq!(
            sha256,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            sha512,
            concat!(
                "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a",
                "2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
            )
        );
    }
}
