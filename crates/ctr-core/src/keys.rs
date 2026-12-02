//! Key management. No key material ships with this program: keys are loaded from the
//! user's own `boot9.bin`, `aes_keys.txt` and `seeddb.bin`.
use crate::crypto::{scramble, Key};
use crate::error::{Error, Result};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::path::{Path, PathBuf};

pub const SLOT_NCCH: u8 = 0x2C;
pub const SLOT_NCCH70: u8 = 0x25;
pub const SLOT_NCCH93: u8 = 0x18;
pub const SLOT_NCCH96: u8 = 0x1B;
pub const SLOT_COMMON: u8 = 0x3D;

const BOOT9_FULL_SHA256: &str = "2f88744feed717856386400a44bba4b9ca62e76a32c715d4f309c399bf28166f";
const BOOT9_PROT_SHA256: &str = "7331f7edece3dd33f2ab4bd0b3a5d607229fd19212c10b734cedcaf78c1a7b98";

#[derive(Default, Clone)]
pub struct KeyStore {
    key_x: HashMap<u8, Key>,
    key_y: HashMap<u8, Key>,
    normal: HashMap<u8, Key>,
    common_y: [Option<Key>; 6],
    seeds: HashMap<u64, Key>,
    pub sources: Vec<PathBuf>,
}

#[derive(Debug, Clone, Serialize)]
pub struct KeyStatus {
    /// Slot 0x2C: every encrypted NCCH (needed for any decryption).
    pub ncch: bool,
    /// Slot 0x25: titles using 7.x crypto.
    pub ncch70: bool,
    /// Slot 0x18: New 3DS titles (9.3 crypto).
    pub ncch93: bool,
    /// Slot 0x1B: New 3DS titles (9.6 crypto).
    pub ncch96: bool,
    /// Slot 0x3D KeyX + eShop common key Y: decrypting CIA contents.
    pub cia: bool,
    pub seeds: usize,
    pub sources: Vec<String>,
}

fn parse_hex_key(s: &str) -> Option<Key> {
    let s = s.trim();
    if s.len() != 32 { return None; }
    let mut k = [0u8; 16];
    for i in 0..16 {
        k[i] = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(k)
}

impl KeyStore {
    pub fn new() -> Self { Self::default() }

    pub fn set_key_x(&mut self, slot: u8, k: Key) { self.key_x.insert(slot, k); }
    pub fn set_key_y(&mut self, slot: u8, k: Key) { self.key_y.insert(slot, k); }
    pub fn set_common_y(&mut self, idx: usize, k: Key) { if idx < 6 { self.common_y[idx] = Some(k); } }
    pub fn add_seed(&mut self, title_id: u64, seed: Key) { self.seeds.insert(title_id, seed); }
    pub fn seed(&self, title_id: u64) -> Option<Key> { self.seeds.get(&title_id).copied() }
    pub fn has_key_x(&self, slot: u8) -> bool { self.key_x.contains_key(&slot) || self.normal.contains_key(&slot) }

    /// Parse an `aes_keys.txt` (Citra/Azahar format: `slot0x25KeyX=...`, `common0=...`).
    /// Returns the number of keys recognized.
    pub fn load_aes_keys_txt(&mut self, text: &str) -> usize {
        let mut n = 0;
        for line in text.lines() {
            let line = line.trim();
            if line.starts_with('#') || line.starts_with(';') { continue; }
            let Some((name, value)) = line.split_once('=') else { continue };
            let Some(key) = parse_hex_key(value) else { continue };
            let name = name.trim().to_ascii_lowercase();
            if let Some(rest) = name.strip_prefix("slot0x") {
                if rest.len() != 6 || &rest[2..5] != "key" { continue; }
                let Ok(slot) = u8::from_str_radix(&rest[..2], 16) else { continue };
                match &rest[5..] {
                    "x" => { self.key_x.insert(slot, key); }
                    "y" => { self.key_y.insert(slot, key); }
                    "n" => { self.normal.insert(slot, key); }
                    _ => continue,
                }
                n += 1;
            } else if let Some(idx) = name.strip_prefix("common") {
                if let Ok(i) = idx.parse::<usize>() {
                    if i < 6 { self.common_y[i] = Some(key); n += 1; }
                }
            }
        }
        n
    }

    /// Load KeyX for slots 0x2C and 0x3D from an ARM9 bootROM dump (full or protected half).
    pub fn load_boot9(&mut self, data: &[u8]) -> Result<()> {
        let hash = format!("{:x}", Sha256::digest(data));
        let base = match (data.len(), hash.as_str()) {
            (0x10000, BOOT9_FULL_SHA256) => 0x8000,
            (0x8000, BOOT9_PROT_SHA256) => 0,
            _ => return Err(Error::Invalid("boot9.bin", "unexpected size or hash".into())),
        };
        let blob = base + 0x5860;
        let k = |o: usize| -> Key { data[blob + o..blob + o + 16].try_into().unwrap() };
        self.key_x.insert(SLOT_NCCH, k(0x170));
        self.key_x.insert(SLOT_COMMON, k(0x1C0));
        Ok(())
    }

    /// Load a `seeddb.bin` (u32 count, 12 bytes padding, then 0x20-byte entries).
    pub fn load_seeddb(&mut self, data: &[u8]) -> Result<usize> {
        if data.len() < 0x10 { return Err(Error::Invalid("seeddb.bin", "too small".into())); }
        let count = u32::from_le_bytes(data[0..4].try_into().unwrap()) as usize;
        let mut n = 0;
        for i in 0..count {
            let o = 0x10 + i * 0x20;
            if o + 0x18 > data.len() { break; }
            let tid = u64::from_le_bytes(data[o..o + 8].try_into().unwrap());
            self.seeds.insert(tid, data[o + 8..o + 0x18].try_into().unwrap());
            n += 1;
        }
        Ok(n)
    }

    /// Normal key for an NCCH keyslot and a (possibly seeded) KeyY.
    pub fn ncch_key(&self, slot: u8, key_y: &Key) -> Result<Key> {
        match self.key_x.get(&slot) {
            Some(x) => Ok(scramble(x, key_y)),
            None => Err(Error::MissingKey(format!("slot 0x{slot:02X} KeyX"))),
        }
    }

    /// Normal key used to decrypt a ticket's title key.
    pub fn common_key(&self, index: u8) -> Result<Key> {
        if let Some(n) = self.normal.get(&SLOT_COMMON).filter(|_| index == 0) {
            return Ok(*n);
        }
        let x = self.key_x.get(&SLOT_COMMON).ok_or_else(|| Error::MissingKey("slot 0x3D KeyX".into()))?;
        let y = self.common_y.get(index as usize).copied().flatten()
            .ok_or_else(|| Error::MissingKey(format!("common key Y {index}")))?;
        Ok(scramble(x, &y))
    }

    pub fn status(&self) -> KeyStatus {
        KeyStatus {
            ncch: self.has_key_x(SLOT_NCCH),
            ncch70: self.has_key_x(SLOT_NCCH70),
            ncch93: self.has_key_x(SLOT_NCCH93),
            ncch96: self.has_key_x(SLOT_NCCH96),
            cia: self.common_key(0).is_ok(),
            seeds: self.seeds.len(),
            sources: self.sources.iter().map(|p| p.display().to_string()).collect(),
        }
    }

    /// Load a single file, guessing its kind from name/size.
    pub fn load_file(&mut self, path: &Path) -> Result<()> {
        let data = std::fs::read(path)?;
        let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("").to_ascii_lowercase();
        if name.contains("seeddb") {
            self.load_seeddb(&data)?;
        } else if data.len() == 0x10000 || data.len() == 0x8000 {
            self.load_boot9(&data)?;
        } else {
            let text = String::from_utf8_lossy(&data);
            if self.load_aes_keys_txt(&text) == 0 {
                return Err(Error::Invalid("key file", path.display().to_string()));
            }
        }
        if !self.sources.iter().any(|p| p == path) {
            self.sources.push(path.to_path_buf());
        }
        Ok(())
    }

    /// Directories searched for key files, in priority order.
    pub fn search_dirs(app_dir: Option<&Path>) -> Vec<PathBuf> {
        let mut dirs_ = Vec::new();
        if let Some(d) = app_dir { dirs_.push(d.to_path_buf()); }
        if let Some(home) = dirs::home_dir() { dirs_.push(home.join(".3ds")); }
        if let Some(data) = dirs::data_dir() {
            for emu in ["azahar-emu", "Azahar", "citra-emu", "Citra", "lime3ds-emu", "Lime3DS"] {
                dirs_.push(data.join(emu).join("sysdata"));
            }
        }
        dirs_
    }

    /// Look for `boot9.bin`, `boot9_prot.bin`, `aes_keys.txt` and `seeddb.bin` in the usual places.
    pub fn discover(app_dir: Option<&Path>) -> Self {
        let mut ks = KeyStore::new();
        for dir in Self::search_dirs(app_dir) {
            for f in ["boot9.bin", "boot9_prot.bin", "aes_keys.txt", "seeddb.bin"] {
                let p = dir.join(f);
                if p.is_file() {
                    let _ = ks.load_file(&p);
                }
            }
        }
        ks
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn parses_aes_keys_txt() {
        let mut ks = KeyStore::new();
        let txt = "slot0x2CKeyX=000102030405060708090A0B0C0D0E0F\n# c\ncommon0=FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF\nslot0x3DKeyX=00000000000000000000000000000001\nbad=zz";
        assert_eq!(ks.load_aes_keys_txt(txt), 3);
        let st = ks.status();
        assert!(st.ncch && st.cia && !st.ncch70);
    }
    #[test]
    fn parses_seeddb() {
        let mut d = vec![0u8; 0x30];
        d[0] = 1;
        d[0x10..0x18].copy_from_slice(&0x0004000000123400u64.to_le_bytes());
        d[0x18] = 0xAB;
        let mut ks = KeyStore::new();
        assert_eq!(ks.load_seeddb(&d).unwrap(), 1);
        assert_eq!(ks.seed(0x0004000000123400).unwrap()[0], 0xAB);
    }
}
