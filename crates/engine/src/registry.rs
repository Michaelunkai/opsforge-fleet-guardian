//! Registry capture and the registry half of rollback.
//!
//! Addresses: `reg:<HIVE>\Path\To\Key` for the key itself and
//! `reg:<HIVE>\Path\To\Key:ValueName` for a value. The value name is taken
//! from the last `:`, which round-trips everything this product writes.

use std::borrow::Cow;
use std::ffi::c_void;

use winreg::enums::{
    HKEY_CLASSES_ROOT, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, HKEY_USERS, KEY_READ, KEY_WRITE,
    KEY_WOW64_64KEY, REG_BINARY, REG_DWORD, REG_DWORD_BIG_ENDIAN, REG_EXPAND_SZ, REG_MULTI_SZ,
    REG_NONE, REG_QWORD, REG_SZ,
};
use winreg::types::FromRegValue;
use winreg::{RegKey, RegValue};

use crate::error::{OfgError, Result};
use crate::model::{CapturedItem, ItemKind};

pub const MAX_ITEMS_PER_SPEC: usize = 20_000;
pub const MAX_RECURSION_DEPTH: usize = 8;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RegistrySpec {
    pub hive: &'static str,
    pub path: String,
    pub recursive: bool,
}

fn hive_key(name: &str) -> Option<(*mut c_void, &'static str)> {
    match name.to_ascii_uppercase().as_str() {
        "HKCU" | "HKEY_CURRENT_USER" => Some((HKEY_CURRENT_USER, "HKCU")),
        "HKLM" | "HKEY_LOCAL_MACHINE" => Some((HKEY_LOCAL_MACHINE, "HKLM")),
        "HKCR" | "HKEY_CLASSES_ROOT" => Some((HKEY_CLASSES_ROOT, "HKCR")),
        "HKU" | "HKEY_USERS" => Some((HKEY_USERS, "HKU")),
        _ => None,
    }
}

pub fn parse_spec(spec: &str) -> Result<RegistrySpec> {
    let trimmed = spec.trim();
    if trimmed.is_empty() {
        return Err(OfgError::invalid("registry spec is empty"));
    }
    let (body, recursive) = match trimmed.strip_suffix("\\**") {
        Some(rest) => (rest, true),
        None => (trimmed, false),
    };
    let (hive_raw, path) = body.split_once('\\').ok_or_else(|| {
        OfgError::invalid(format!("registry spec {spec:?} has no path below the hive"))
    })?;
    let (_, hive) = hive_key(hive_raw).ok_or_else(|| {
        OfgError::invalid(format!(
            "registry spec {spec:?} does not start with a known hive (HKCU, HKLM, HKCR, HKU)"
        ))
    })?;
    if path.trim().is_empty() {
        return Err(OfgError::invalid(format!("registry spec {spec:?} names no path")));
    }
    Ok(RegistrySpec {
        hive,
        path: path.to_string(),
        recursive,
    })
}

fn render(value: &RegValue) -> (String, &'static str) {
    match value.vtype {
        REG_SZ => (
            String::from_reg_value(value).unwrap_or_default(),
            "sz",
        ),
        REG_EXPAND_SZ => (
            String::from_reg_value(value).unwrap_or_default(),
            "expand-sz",
        ),
        REG_MULTI_SZ => (
            String::from_reg_value(value).unwrap_or_default(),
            "multi-sz",
        ),
        REG_DWORD => (
            u32::from_reg_value(value)
                .map(|v| v.to_string())
                .unwrap_or_default(),
            "dword",
        ),
        REG_DWORD_BIG_ENDIAN => (to_hex(&value.bytes), "dword-be"),
        REG_QWORD => (
            u64::from_reg_value(value)
                .map(|v| v.to_string())
                .unwrap_or_default(),
            "qword",
        ),
        REG_BINARY => (to_hex(&value.bytes), "binary"),
        REG_NONE => (String::new(), "none"),
        _ => (to_hex(&value.bytes), "other"),
    }
}

fn to_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

fn from_hex(text: &str) -> Result<Vec<u8>> {
    let cleaned: String = text.chars().filter(|c| !c.is_whitespace()).collect();
    if !cleaned.len().is_multiple_of(2) {
        return Err(OfgError::invalid("binary value has an odd number of hex digits"));
    }
    let mut out = Vec::with_capacity(cleaned.len() / 2);
    let bytes = cleaned.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let pair = std::str::from_utf8(&bytes[i..i + 2])
            .map_err(|_| OfgError::invalid("binary value is not valid hex"))?;
        out.push(
            u8::from_str_radix(pair, 16)
                .map_err(|_| OfgError::invalid("binary value is not valid hex"))?,
        );
        i += 2;
    }
    Ok(out)
}

fn utf16_bytes(units: &[u16]) -> Vec<u8> {
    let mut out = Vec::with_capacity(units.len() * 2);
    for unit in units {
        out.extend_from_slice(&unit.to_le_bytes());
    }
    out
}

fn sz_bytes(text: &str) -> Vec<u8> {
    let mut units: Vec<u16> = text.encode_utf16().collect();
    units.push(0);
    utf16_bytes(&units)
}

fn multi_sz_bytes(text: &str) -> Vec<u8> {
    let mut units: Vec<u16> = Vec::new();
    for part in text.split('\n') {
        units.extend(part.encode_utf16());
        units.push(0);
    }
    units.push(0);
    utf16_bytes(&units)
}

fn make_reg_value(text: &str, kind: &str) -> Result<RegValue<'static>> {
    let value = match kind {
        "dword" => RegValue {
            bytes: Cow::Owned(text.trim().parse::<u32>().map_err(|_| OfgError::invalid(format!("{text:?} is not a DWORD")))?.to_le_bytes().to_vec()),
            vtype: REG_DWORD,
        },
        "qword" => RegValue {
            bytes: Cow::Owned(text.trim().parse::<u64>().map_err(|_| OfgError::invalid(format!("{text:?} is not a QWORD")))?.to_le_bytes().to_vec()),
            vtype: REG_QWORD,
        },
        "expand-sz" => RegValue {
            bytes: Cow::Owned(sz_bytes(text)),
            vtype: REG_EXPAND_SZ,
        },
        "multi-sz" => RegValue {
            bytes: Cow::Owned(multi_sz_bytes(text)),
            vtype: REG_MULTI_SZ,
        },
        "binary" => RegValue {
            bytes: Cow::Owned(from_hex(text)?),
            vtype: REG_BINARY,
        },
        "none" => RegValue {
            bytes: Cow::Owned(Vec::new()),
            vtype: REG_NONE,
        },
        _ => RegValue {
            bytes: Cow::Owned(sz_bytes(text)),
            vtype: REG_SZ,
        },
    };
    Ok(value)
}

pub fn capture_spec(spec_text: &str) -> Result<Vec<CapturedItem>> {
    let spec = parse_spec(spec_text)?;
    let mut items = Vec::new();
    capture_one(&spec, "", 0, &mut items)?;
    Ok(items)
}

fn capture_one(
    spec: &RegistrySpec,
    relative: &str,
    depth: usize,
    items: &mut Vec<CapturedItem>,
) -> Result<()> {
    if items.len() >= MAX_ITEMS_PER_SPEC {
        return Err(OfgError::capture(
            "registry",
            format!("{} produced more than {MAX_ITEMS_PER_SPEC} items; narrow the spec", spec.path),
        ));
    }
    let full_path = if relative.is_empty() {
        spec.path.clone()
    } else {
        format!("{}\\{}", spec.path, relative)
    };
    let hive_raw = hive_key(spec.hive)
        .map(|h| h.0)
        .ok_or_else(|| OfgError::invalid("unknown hive"))?;
    let key = match RegKey::predef(hive_raw)
        .open_subkey_with_flags(&full_path, KEY_READ | KEY_WOW64_64KEY)
    {
        Ok(k) => k,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            items.push(CapturedItem::new(
                ItemKind::RegistryValue,
                format!("reg:{}\\{}", spec.hive, full_path),
            ));
            return Ok(());
        }
        Err(e) => {
            return Err(OfgError::capture(
                "registry",
                format!("{}\\{}: {e}", spec.hive, full_path),
            ))
        }
    };

    items.push(CapturedItem::present(
        ItemKind::RegistryValue,
        format!("reg:{}\\{}", spec.hive, full_path),
        "exists",
    ));

    for entry in key.enum_values() {
        let (name, value) = entry.map_err(|e| {
            OfgError::capture(
                "registry",
                format!("{}\\{}: cannot enumerate values: {e}", spec.hive, full_path),
            )
        })?;
        let (text, kind) = render(&value);
        let value_name = if name.is_empty() {
            "(default)".to_string()
        } else {
            name
        };
        items.push(
            CapturedItem::present(
                ItemKind::RegistryValue,
                format!("reg:{}\\{}:{}", spec.hive, full_path, value_name),
                text,
            )
            .with_meta("kind", kind),
        );
    }

    if spec.recursive {
        if depth >= MAX_RECURSION_DEPTH {
            return Err(OfgError::capture(
                "registry",
                format!("{} is deeper than {MAX_RECURSION_DEPTH} levels", spec.path),
            ));
        }
        for sub in key.enum_keys() {
            let sub = sub.map_err(|e| {
                OfgError::capture(
                    "registry",
                    format!("{}\\{}: cannot enumerate subkeys: {e}", spec.hive, full_path),
                )
            })?;
            let next = if relative.is_empty() {
                sub
            } else {
                format!("{relative}\\{sub}")
            };
            capture_one(spec, &next, depth + 1, items)?;
        }
    }
    Ok(())
}

pub fn split_address(address: &str) -> Result<(String, String, Option<String>)> {
    let body = address
        .strip_prefix("reg:")
        .ok_or_else(|| OfgError::invalid(format!("not a registry address: {address}")))?;
    let (path_part, value_name) = match body.rfind(':') {
        Some(idx) => (&body[..idx], Some(body[idx + 1..].to_string())),
        None => (body, None),
    };
    let (hive_raw, key_path) = path_part
        .split_once('\\')
        .ok_or_else(|| OfgError::invalid(format!("registry address {address} has no key path")))?;
    let (_, hive) = hive_key(hive_raw)
        .ok_or_else(|| OfgError::invalid(format!("unknown hive in {address}")))?;
    Ok((hive.to_string(), key_path.to_string(), value_name))
}

/// Open a key for writing, creating it (and its parents) when it is gone.
/// Rolling back a deleted value necessarily recreates its key.
fn open_write(hive: *mut c_void, path: &str) -> std::io::Result<RegKey> {
    let root = RegKey::predef(hive);
    match root.open_subkey_with_flags(path, KEY_WRITE | KEY_WOW64_64KEY) {
        Ok(key) => Ok(key),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => root
            .create_subkey_with_flags(path, KEY_WRITE | KEY_WOW64_64KEY)
            .map(|(key, _)| key),
        Err(e) => Err(e),
    }
}

pub fn apply_value(address: &str, value: Option<&str>, kind_hint: Option<&str>) -> Result<()> {
    let (hive, path, value_name) = split_address(address)?;
    let value_name = value_name
        .ok_or_else(|| OfgError::invalid(format!("{address} addresses a key, not a value")))?;
    let hive_raw = hive_key(&hive)
        .map(|h| h.0)
        .ok_or_else(|| OfgError::invalid("unknown hive"))?;
    let key = open_write(hive_raw, &path).map_err(|e| {
        OfgError::capture(
            "registry-write",
            format!("{hive} path {path}: {e} (machine-wide keys need an elevated shell)"),
        )
    })?;
    let name = if value_name == "(default)" {
        ""
    } else {
        value_name.as_str()
    };
    match value {
        None => key.delete_value(name).map_err(|e| {
            OfgError::capture("registry-write", format!("{address}: delete failed: {e}"))
        }),
        Some(text) => {
            let reg_value = make_reg_value(text, kind_hint.unwrap_or("sz"))?;
            key.set_raw_value(name, &reg_value).map_err(|e| {
                OfgError::capture("registry-write", format!("{address}: write failed: {e}"))
            })
        }
    }
}

pub fn read_address(address: &str) -> Result<Option<(String, String)>> {
    let (hive, path, value_name) = split_address(address)?;
    let hive_raw = hive_key(&hive)
        .map(|h| h.0)
        .ok_or_else(|| OfgError::invalid("unknown hive"))?;
    let key = match RegKey::predef(hive_raw).open_subkey_with_flags(&path, KEY_READ | KEY_WOW64_64KEY)
    {
        Ok(k) => k,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(OfgError::capture("registry", format!("{address}: {e}"))),
    };
    match value_name {
        None => Ok(Some(("exists".to_string(), "marker".to_string()))),
        Some(name) => {
            let name = if name == "(default)" { String::new() } else { name };
            match key.get_raw_value(&name) {
                Ok(raw) => {
                    let (text, kind) = render(&raw);
                    Ok(Some((text, kind.to_string())))
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
                Err(e) => Err(OfgError::capture("registry", format!("{address}: {e}"))),
            }
        }
    }
}

pub fn can_write_machine_registry() -> bool {
    RegKey::predef(HKEY_LOCAL_MACHINE)
        .open_subkey_with_flags(
            "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run",
            KEY_WRITE | KEY_READ | KEY_WOW64_64KEY,
        )
        .is_ok()
}

pub fn is_restorable_kind(kind: &str) -> bool {
    matches!(
        kind,
        "sz" | "expand-sz" | "multi-sz" | "dword" | "qword" | "binary" | "none"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spec_parsing_accepts_supported_spellings() {
        let s = parse_spec("HKCU\\Software\\OpsForge").expect("parse");
        assert_eq!(s.hive, "HKCU");
        assert_eq!(s.path, "Software\\OpsForge");
        assert!(!s.recursive);
        let r = parse_spec("HKLM\\SOFTWARE\\Vendor\\**").expect("parse");
        assert!(r.recursive);
        assert!(parse_spec("NOPE\\x").is_err());
        assert!(parse_spec("HKCU").is_err());
    }

    #[test]
    fn addresses_round_trip() {
        let (hive, path, value) =
            split_address("reg:HKCU\\Software\\OpsForge\\Sandbox:ValueA").expect("split");
        assert_eq!(hive, "HKCU");
        assert_eq!(path, "Software\\OpsForge\\Sandbox");
        assert_eq!(value.as_deref(), Some("ValueA"));
        let (_, _, none) = split_address("reg:HKCU\\Software\\OpsForge").expect("split");
        assert_eq!(none, None);
    }

    #[test]
    fn hex_round_trips_and_rejects_garbage() {
        let bytes = vec![0u8, 1, 171, 255];
        assert_eq!(from_hex(&to_hex(&bytes)).expect("hex"), bytes);
        assert!(from_hex("abc").is_err());
        assert!(from_hex("zz").is_err());
    }

    #[test]
    fn values_of_every_supported_kind_round_trip() {
        let cases = [
            ("hello", "sz"),
            ("%TEMP%\\x", "expand-sz"),
            ("one\ntwo", "multi-sz"),
            ("42", "dword"),
            ("9000000000", "qword"),
            ("00ff10", "binary"),
        ];
        for (text, kind) in cases {
            let value = make_reg_value(text, kind).expect("build value");
            let (rendered, rendered_kind) = render(&value);
            assert_eq!(rendered, text, "{kind}");
            assert_eq!(rendered_kind, kind, "{kind}");
        }
    }

    #[cfg(windows)]
    #[test]
    fn captures_a_real_user_key() {
        let items = capture_spec("HKCU\\Environment").expect("capture HKCU\\Environment");
        assert!(!items.is_empty());
    }

    #[cfg(windows)]
    #[test]
    fn missing_key_is_captured_as_absent() {
        let items = capture_spec("HKCU\\Software\\OpsForge\\DefinitelyNotThere").expect("capture");
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].value, None);
    }
}
