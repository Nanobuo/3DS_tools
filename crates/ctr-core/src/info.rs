//! Format detection and title information.
use crate::cia::{Cia, TYPE_ENCRYPTED};
use crate::crypto::CbcReader;
use crate::error::{Error, Result};
use crate::keys::KeyStore;
use crate::ncch::{self, NcchHeader};
use crate::ncsd::NcsdHeader;
use crate::smdh::{self, Smdh};
use crate::util::{read_at, u16le, SubReader};
use crate::z3ds;
use serde::{Deserialize, Serialize};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

pub trait ReadSeek: Read + Seek + Send {}
impl<T: Read + Seek + Send> ReadSeek for T {}

/// An opened input file, transparently decompressed if it is a Z3DS file.
pub struct Input {
    pub reader: Box<dyn ReadSeek>,
    /// Uncompressed length.
    pub len: u64,
    pub compressed: bool,
}

pub fn open_input(path: &Path) -> Result<Input> {
    let mut f = File::open(path)?;
    let len = f.metadata()?.len();
    let mut magic = [0u8; 4];
    if len >= 0x20 {
        f.read_exact(&mut magic)?;
        f.seek(SeekFrom::Start(0))?;
    }
    if &magic == z3ds::MAGIC {
        let r = z3ds::Reader::new(std::io::BufReader::with_capacity(1 << 20, f))?;
        let len = r.header.uncompressed_size;
        Ok(Input { reader: Box::new(r), len, compressed: true })
    } else {
        Ok(Input { reader: Box::new(f), len, compressed: false })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Format {
    /// NCSD cartridge image (.3ds / .cci)
    Cci,
    /// CTR Importable Archive
    Cia,
    /// Executable NCCH
    Cxi,
    /// Non-executable NCCH (manual, DLC, ...)
    Cfa,
}

impl Format {
    pub fn extension(self) -> &'static str {
        match self { Format::Cci => "cci", Format::Cia => "cia", Format::Cxi => "cxi", Format::Cfa => "cfa" }
    }

    /// Extension of the Z3DS-compressed variant used by Azahar.
    pub fn compressed_extension(self) -> &'static str {
        match self { Format::Cci => "zcci", Format::Cia => "zcia", Format::Cxi => "zcxi", Format::Cfa => "zcfa" }
    }

    /// Magic stored in the Z3DS header for this format.
    pub fn z3ds_magic(self) -> [u8; 4] {
        match self { Format::Cci => *b"NCSD", Format::Cia => *b"CIA\0", Format::Cxi | Format::Cfa => *b"NCCH" }
    }
}

pub fn detect<R: Read + Seek + ?Sized>(r: &mut R) -> Result<Format> {
    let len = r.seek(SeekFrom::End(0))?;
    let head = read_at(r, 0, (len.min(0x200)) as usize)?;
    if head.len() >= 0x200 && &head[0x100..0x104] == b"NCSD" { return Ok(Format::Cci); }
    if head.len() >= 0x200 && &head[0x100..0x104] == b"NCCH" {
        return Ok(if head[0x188 + 5] & 0x02 != 0 { Format::Cxi } else { Format::Cfa });
    }
    if Cia::is_cia(&head) { return Ok(Format::Cia); }
    Err(Error::UnknownFormat)
}

#[derive(Clone, Debug, Serialize)]
pub struct ContentInfo {
    pub index: u16,
    pub kind: String,
    pub size: u64,
    /// NCCH crypto ("none", "original", "7.x", ...), or "unknown" if it cannot be read.
    pub crypto: String,
    pub seed: bool,
    /// Encrypted with the CIA title key.
    pub cia_encrypted: bool,
}

#[derive(Clone, Debug, Serialize)]
pub struct GameInfo {
    pub path: String,
    pub format: Format,
    /// Size on disk.
    pub size: u64,
    /// Z3DS-compressed (.zcci/.zcia/.zcxi).
    pub compressed: bool,
    /// Size once decompressed.
    pub uncompressed_size: u64,
    pub title_id: String,
    pub title_type: String,
    pub product_code: String,
    pub version: Option<u16>,
    pub smdh: Option<Smdh>,
    pub encrypted: bool,
    pub contents: Vec<ContentInfo>,
    /// Problems preventing decryption with the current keys.
    pub missing: Vec<String>,
}

pub fn title_type(tid: u64) -> &'static str {
    match (tid >> 32) as u32 {
        0x0004_0000 => "game",
        0x0004_0002 => "demo",
        0x0004_000E => "update",
        0x0004_008C => "dlc",
        0x0004_0001 => "dlp-child",
        0x0004_0010 | 0x0004_0030 => "system-app",
        0x0004_001B | 0x0004_009B | 0x0004_00DB => "system-data",
        0x0004_0130 | 0x0004_0138 => "system-module",
        0x0004_8004 | 0x0004_8005 | 0x0004_800F => "dsiware",
        _ => "other",
    }
}

struct NcchSummary {
    header: NcchHeader,
    smdh: Option<Smdh>,
    version: Option<u16>,
    missing: Vec<String>,
}

fn summarize(r: &mut dyn ReadSeek, ks: &KeyStore, want_smdh: bool) -> Result<NcchSummary> {
    let head = read_at(r, 0, 0x200)?;
    let header = NcchHeader::parse(&head)?;
    let mut missing = Vec::new();
    if header.encrypted() {
        if let Err(e) = header.primary_key(ks) { missing.push(e.to_string()); }
        if let Err(e) = header.secondary_key(ks) {
            let s = e.to_string();
            if !missing.contains(&s) { missing.push(s); }
        }
    }
    let version = match ncch::read_exheader(r, &header, ks) {
        Ok(Some(exh)) => Some(u16le(&exh, 0x0E)),
        _ => None,
    };
    let smdh = if want_smdh {
        ncch::read_exefs_file(r, &header, ks, "icon").ok().flatten().and_then(|b| smdh::parse(&b))
    } else {
        None
    };
    Ok(NcchSummary { header, smdh, version, missing })
}

fn content_info(index: u16, size: u64, s: &NcchSummary, cia_encrypted: bool) -> ContentInfo {
    ContentInfo {
        index,
        kind: if s.header.is_executable() { "CXI" } else { "CFA" }.into(),
        size,
        crypto: s.header.crypto_name().into(),
        seed: s.header.uses_seed(),
        cia_encrypted,
    }
}

/// Inspect a file and describe its contents.
pub fn inspect(path: &Path, ks: &KeyStore) -> Result<GameInfo> {
    let size = std::fs::metadata(path)?.len();
    let Input { reader: mut f, len, compressed } = open_input(path)?;
    let format = detect(&mut f)?;
    let mut info = GameInfo {
        path: path.display().to_string(),
        format,
        size,
        compressed,
        uncompressed_size: len,
        title_id: String::new(),
        title_type: String::new(),
        product_code: String::new(),
        version: None,
        smdh: None,
        encrypted: false,
        contents: Vec::new(),
        missing: Vec::new(),
    };
    let tid;
    match format {
        Format::Cxi | Format::Cfa => {
            let s = summarize(&mut f, ks, true)?;
            tid = s.header.program_id;
            info.product_code = s.header.product_code.clone();
            info.version = s.version;
            info.contents.push(content_info(0, len, &s, false));
            info.missing = s.missing;
            info.smdh = s.smdh;
        }
        Format::Cci => {
            let ncsd = NcsdHeader::parse(&read_at(&mut f, 0, 0x200)?)?;
            tid = ncsd.media_id;
            for p in &ncsd.partitions {
                let mut sub = SubReader::new(&mut f, p.offset, p.size);
                let Ok(s) = summarize(&mut sub, ks, p.index == 0) else { continue };
                if p.index == 0 {
                    info.product_code = s.header.product_code.clone();
                    info.version = s.version;
                    info.smdh = s.smdh.clone();
                }
                info.contents.push(content_info(p.index as u16, p.size, &s, false));
                for m in &s.missing { if !info.missing.contains(m) { info.missing.push(m.clone()); } }
            }
        }
        Format::Cia => {
            let cia = Cia::parse(&mut f)?;
            tid = cia.tmd.title_id;
            info.version = Some(cia.tmd.version);
            let title_key = match cia.title_key(ks) {
                Ok(k) => k,
                Err(e) => { info.missing.push(e.to_string()); None }
            };
            if cia.meta_size >= 0x3AC0 {
                if let Ok(m) = read_at(&mut f, cia.meta_off + 0x400, 0x36C0) { info.smdh = smdh::parse(&m); }
            }
            for c in &cia.contents {
                let enc = c.chunk.kind & TYPE_ENCRYPTED != 0;
                let sub = SubReader::new(&mut f, c.offset, c.chunk.size);
                let mut r: Box<dyn ReadSeek> = match (enc, title_key) {
                    (false, _) => Box::new(sub),
                    (true, Some(k)) => Box::new(CbcReader::new(sub, k, Cia::iv(c.chunk.index), c.chunk.size)),
                    (true, None) => {
                        info.contents.push(ContentInfo { index: c.chunk.index, kind: "?".into(), size: c.chunk.size, crypto: "unknown".into(), seed: false, cia_encrypted: true });
                        continue;
                    }
                };
                let want = c.chunk.index == 0 && info.smdh.is_none();
                match summarize(&mut *r, ks, want) {
                    Ok(s) => {
                        if c.chunk.index == 0 || info.product_code.is_empty() {
                            info.product_code = s.header.product_code.clone();
                        }
                        if want { info.smdh = s.smdh.clone(); }
                        info.contents.push(content_info(c.chunk.index, c.chunk.size, &s, enc));
                        for m in &s.missing { if !info.missing.contains(m) { info.missing.push(m.clone()); } }
                    }
                    Err(_) => info.contents.push(ContentInfo {
                        index: c.chunk.index,
                        kind: if enc { "?" } else { "other" }.into(),
                        size: c.chunk.size,
                        crypto: "unknown".into(),
                        seed: false,
                        cia_encrypted: enc,
                    }),
                }
            }
        }
    }
    info.title_id = format!("{tid:016X}");
    info.title_type = title_type(tid).into();
    info.encrypted = info.contents.iter().any(|c| c.cia_encrypted || c.crypto != "none");
    Ok(info)
}
