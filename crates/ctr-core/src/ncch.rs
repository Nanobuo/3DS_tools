//! NCCH containers (CXI / CFA): header parsing and the AES-CTR decryption layer.
use crate::crypto::{ctr_xor, Key};
use crate::error::{invalid, Error, Result};
use crate::keys::{KeyStore, SLOT_NCCH, SLOT_NCCH70, SLOT_NCCH93, SLOT_NCCH96};
use crate::util::{read_at, u16le, u32le, u64le, MEDIA_UNIT};
use crate::Progress;
use sha2::{Digest, Sha256};
use std::io::{Read, Seek, Write};

pub const FLAG_FIXED_KEY: u8 = 0x01;
pub const FLAG_NO_CRYPTO: u8 = 0x04;
pub const FLAG_SEED: u8 = 0x20;

const SEC_EXHEADER: u8 = 1;
const SEC_EXEFS: u8 = 2;
const SEC_ROMFS: u8 = 3;

#[derive(Clone, Debug)]
pub struct NcchHeader {
    pub raw: Vec<u8>,
    pub key_y: Key,
    pub content_size: u64,
    pub partition_id: u64,
    pub version: u16,
    pub seed_check: [u8; 4],
    pub program_id: u64,
    pub product_code: String,
    pub exheader_hash: [u8; 32],
    pub exheader_size: u32,
    pub flags: [u8; 8],
    pub exefs: (u64, u64, u64),
    pub romfs: (u64, u64, u64),
    pub exefs_super_hash: [u8; 32],
    pub romfs_super_hash: [u8; 32],
}

impl NcchHeader {
    pub fn parse(b: &[u8]) -> Result<Self> {
        if b.len() < 0x200 || &b[0x100..0x104] != b"NCCH" {
            return invalid("NCCH", "missing NCCH magic");
        }
        let mu = |o: usize| u32le(b, o) as u64 * MEDIA_UNIT;
        Ok(Self {
            raw: b[..0x200].to_vec(),
            key_y: b[0..16].try_into().unwrap(),
            content_size: mu(0x104),
            partition_id: u64le(b, 0x108),
            version: u16le(b, 0x112),
            seed_check: b[0x114..0x118].try_into().unwrap(),
            program_id: u64le(b, 0x118),
            product_code: String::from_utf8_lossy(&b[0x150..0x160]).trim_end_matches('\0').to_string(),
            exheader_hash: b[0x160..0x180].try_into().unwrap(),
            exheader_size: u32le(b, 0x180),
            flags: b[0x188..0x190].try_into().unwrap(),
            exefs: (mu(0x1A0), mu(0x1A4), mu(0x1A8)),
            romfs: (mu(0x1B0), mu(0x1B4), mu(0x1B8)),
            exefs_super_hash: b[0x1C0..0x1E0].try_into().unwrap(),
            romfs_super_hash: b[0x1E0..0x200].try_into().unwrap(),
        })
    }

    pub fn encrypted(&self) -> bool { self.flags[7] & FLAG_NO_CRYPTO == 0 }
    pub fn uses_seed(&self) -> bool { self.flags[7] & FLAG_SEED != 0 }
    pub fn is_executable(&self) -> bool { self.flags[5] & 0x02 != 0 }
    pub fn has_exheader(&self) -> bool { self.exheader_size > 0 }

    pub fn crypto_name(&self) -> &'static str {
        if !self.encrypted() { return "none"; }
        if self.flags[7] & FLAG_FIXED_KEY != 0 { return "fixed key"; }
        match self.flags[3] {
            0x00 => "original",
            0x01 => "7.x",
            0x0A => "9.3 (New 3DS)",
            0x0B => "9.6 (New 3DS)",
            _ => "unknown",
        }
    }

    fn ctr(&self, section: u8, offset: u64) -> u128 {
        if self.version == 1 {
            let mut c = [0u8; 16];
            c[..8].copy_from_slice(&self.partition_id.to_le_bytes());
            c[12..].copy_from_slice(&(offset as u32).to_be_bytes());
            u128::from_be_bytes(c)
        } else {
            ((self.partition_id as u128) << 64) | ((section as u128) << 56)
        }
    }

    /// Primary key (header, ExHeader, ExeFS header/icon/banner).
    pub fn primary_key(&self, ks: &KeyStore) -> Result<Key> {
        if self.flags[7] & FLAG_FIXED_KEY != 0 {
            return self.fixed_key();
        }
        ks.ncch_key(SLOT_NCCH, &self.key_y)
    }

    fn fixed_key(&self) -> Result<Key> {
        if self.program_id & (0x10 << 32) != 0 {
            Err(Error::Unsupported("system titles using the fixed system key".into()))
        } else {
            Ok([0u8; 16])
        }
    }

    /// Secondary key (.code and RomFS), including seed crypto.
    pub fn secondary_key(&self, ks: &KeyStore) -> Result<Key> {
        if self.flags[7] & FLAG_FIXED_KEY != 0 {
            return self.fixed_key();
        }
        let slot = match self.flags[3] {
            0x00 => SLOT_NCCH,
            0x01 => SLOT_NCCH70,
            0x0A => SLOT_NCCH93,
            0x0B => SLOT_NCCH96,
            m => return Err(Error::Unsupported(format!("NCCH crypto method 0x{m:02X}"))),
        };
        let mut key_y = self.key_y;
        if self.uses_seed() {
            let seed = ks.seed(self.program_id).ok_or(Error::MissingSeed(self.program_id))?;
            let mut h = Sha256::new();
            h.update(seed);
            h.update(self.program_id.to_le_bytes());
            if h.finalize()[..4] != self.seed_check {
                return Err(Error::WrongSeed(self.program_id));
            }
            let mut h = Sha256::new();
            h.update(self.key_y);
            h.update(seed);
            key_y = h.finalize()[..16].try_into().unwrap();
        }
        ks.ncch_key(slot, &key_y)
    }
}

#[derive(Clone, Debug)]
pub struct ExefsEntry {
    pub name: String,
    pub offset: u64,
    pub size: u64,
}

pub fn parse_exefs_header(h: &[u8]) -> Vec<ExefsEntry> {
    (0..10)
        .filter_map(|i| {
            let e = &h[i * 0x10..i * 0x10 + 0x10];
            let name = String::from_utf8_lossy(&e[..8]).trim_end_matches('\0').to_string();
            let size = u32le(e, 12) as u64;
            (!name.is_empty() && size > 0).then(|| ExefsEntry { name, offset: u32le(e, 8) as u64, size })
        })
        .collect()
}

/// A contiguous range of an NCCH encrypted with one key.
#[derive(Clone, Debug)]
pub struct Segment {
    pub start: u64,
    pub end: u64,
    pub key: Key,
    pub ctr: u128,
    /// Offset whose counter is `ctr` (section start).
    pub base: u64,
}

pub fn apply_segments(segs: &[Segment], abs: u64, buf: &mut [u8]) {
    let end = abs + buf.len() as u64;
    for s in segs {
        let lo = s.start.max(abs);
        let hi = s.end.min(end);
        if lo < hi {
            ctr_xor(&s.key, s.ctr, lo - s.base, &mut buf[(lo - abs) as usize..(hi - abs) as usize]);
        }
    }
}

/// Read and (if necessary) decrypt the ExeFS header of an NCCH.
pub fn read_exefs_header<R: Read + Seek + ?Sized>(r: &mut R, h: &NcchHeader, primary: Option<&Key>) -> Result<Option<Vec<u8>>> {
    if h.exefs.1 == 0 { return Ok(None); }
    let mut buf = read_at(r, h.exefs.0, 0x200)?;
    if h.encrypted() {
        let k = primary.ok_or_else(|| Error::MissingKey("slot 0x2C KeyX".into()))?;
        ctr_xor(k, h.ctr(SEC_EXEFS, h.exefs.0), 0, &mut buf);
    }
    Ok(Some(buf))
}

/// Read one ExeFS file (only "icon"/"banner" when the NCCH is encrypted, as only the
/// primary key is needed for them).
pub fn read_exefs_file<R: Read + Seek + ?Sized>(r: &mut R, h: &NcchHeader, ks: &KeyStore, name: &str) -> Result<Option<Vec<u8>>> {
    let primary = if h.encrypted() { Some(h.primary_key(ks)?) } else { None };
    let Some(hdr) = read_exefs_header(r, h, primary.as_ref())? else { return Ok(None) };
    let Some(e) = parse_exefs_header(&hdr).into_iter().find(|e| e.name == name) else { return Ok(None) };
    let rel = 0x200 + e.offset;
    let mut buf = read_at(r, h.exefs.0 + rel, e.size as usize)?;
    if let Some(k) = primary {
        if name != "icon" && name != "banner" {
            return Err(Error::Unsupported(format!("reading encrypted ExeFS file {name}")));
        }
        ctr_xor(&k, h.ctr(SEC_EXEFS, h.exefs.0), rel, &mut buf);
    }
    Ok(Some(buf))
}

/// Build the full decryption plan of an encrypted NCCH.
pub fn plan<R: Read + Seek + ?Sized>(r: &mut R, h: &NcchHeader, ks: &KeyStore) -> Result<Vec<Segment>> {
    let primary = h.primary_key(ks)?;
    let secondary = h.secondary_key(ks)?;
    let mut segs = Vec::new();
    if h.has_exheader() {
        segs.push(Segment { start: 0x200, end: 0xA00, key: primary, ctr: h.ctr(SEC_EXHEADER, 0x200), base: 0x200 });
    }
    if let Some(hdr) = read_exefs_header(r, h, Some(&primary))? {
        let (start, size, _) = h.exefs;
        let end = start + size;
        let ctr = h.ctr(SEC_EXEFS, start);
        // Boundaries where the key switches: everything but the header, "icon" and "banner"
        // uses the secondary key.
        let mut ranges: Vec<(u64, u64)> = parse_exefs_header(&hdr)
            .into_iter()
            .filter(|e| e.name != "icon" && e.name != "banner")
            .map(|e| ((start + 0x200 + e.offset).min(end), (start + 0x200 + e.offset + e.size).min(end)))
            .filter(|(a, b)| a < b)
            .collect();
        ranges.sort();
        let mut pos = start;
        for (a, b) in ranges {
            let a = a.max(pos);
            if a > pos { segs.push(Segment { start: pos, end: a, key: primary, ctr, base: start }); }
            if b > a { segs.push(Segment { start: a, end: b, key: secondary, ctr, base: start }); }
            pos = pos.max(b);
        }
        if pos < end { segs.push(Segment { start: pos, end, key: primary, ctr, base: start }); }
    }
    if h.romfs.1 > 0 {
        let (start, size, _) = h.romfs;
        segs.push(Segment { start, end: start + size, key: secondary, ctr: h.ctr(SEC_ROMFS, start), base: start });
    }
    Ok(segs)
}

/// Streams plaintext and checks the hashes stored in the NCCH header.
struct Verifier {
    regions: Vec<(String, u64, u64, [u8; 32], Sha256)>,
}

impl Verifier {
    fn new(h: &NcchHeader) -> Self {
        let mut regions = Vec::new();
        if h.has_exheader() {
            regions.push(("ExHeader".into(), 0x200, 0x600, h.exheader_hash, Sha256::new()));
        }
        if h.exefs.1 > 0 && h.exefs.2 > 0 {
            regions.push(("ExeFS".into(), h.exefs.0, h.exefs.0 + h.exefs.2, h.exefs_super_hash, Sha256::new()));
        }
        if h.romfs.1 > 0 && h.romfs.2 > 0 {
            regions.push(("RomFS".into(), h.romfs.0, h.romfs.0 + h.romfs.2, h.romfs_super_hash, Sha256::new()));
        }
        Self { regions }
    }

    fn feed(&mut self, abs: u64, buf: &[u8]) {
        let end = abs + buf.len() as u64;
        for (_, s, e, _, hs) in &mut self.regions {
            let lo = (*s).max(abs);
            let hi = (*e).min(end);
            if lo < hi { hs.update(&buf[(lo - abs) as usize..(hi - abs) as usize]); }
        }
    }

    fn finish(self) -> Result<()> {
        for (name, _, _, expected, hs) in self.regions {
            if hs.finalize().as_slice() != expected {
                return Err(Error::Verification(name));
            }
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub struct NcchOptions {
    /// Remove the NCCH encryption.
    pub decrypt: bool,
    /// Set (CCI -> CIA) or clear (CIA -> CCI) the "SD application" ExHeader flag.
    pub sd_flag: Option<bool>,
}

pub const CHUNK: usize = 4 << 20;

/// Copy an NCCH of `size` bytes from `r` to `w`, applying `opts`.
pub struct Processed {
    /// SHA-256 of the written data.
    pub hash: [u8; 32],
    /// The NCCH header as written.
    pub header: Vec<u8>,
}

pub fn process<R: Read + Seek + ?Sized, W: Write + ?Sized>(
    r: &mut R,
    size: u64,
    w: &mut W,
    ks: &KeyStore,
    opts: NcchOptions,
    progress: &mut Progress,
) -> Result<Processed> {
    let head = read_at(r, 0, 0x200)?;
    let h = NcchHeader::parse(&head)?;
    let enc = h.encrypted();
    let decrypting = opts.decrypt && enc;
    let segs = if decrypting { plan(r, &h, ks)? } else { Vec::new() };
    let sd_patch = opts.sd_flag.filter(|_| h.has_exheader());
    let primary = if sd_patch.is_some() && enc && !decrypting { Some(h.primary_key(ks)?) } else { None };
    // Plaintext is visible when the input is decrypted or we decrypt it: verify it.
    let mut verifier = (decrypting || !enc).then(|| Verifier::new(&h));

    let mut hasher = Sha256::new();
    let mut out_header = Vec::new();
    let mut buf = vec![0u8; CHUNK];
    let mut pos = 0u64;
    r.seek(std::io::SeekFrom::Start(0))?;
    while pos < size {
        let n = ((size - pos) as usize).min(CHUNK);
        let b = &mut buf[..n];
        r.read_exact(b)?;
        if decrypting { apply_segments(&segs, pos, b); }
        if let Some(v) = verifier.as_mut() { v.feed(pos, b); }
        if pos == 0 {
            if decrypting {
                b[0x18B] = 0;
                b[0x18F] = (b[0x18F] & !(FLAG_FIXED_KEY | FLAG_SEED)) | FLAG_NO_CRYPTO;
            }
            if let (Some(set), true) = (sd_patch, n >= 0x600) {
                let ctr = h.ctr(SEC_EXHEADER, 0x200);
                if let Some(k) = &primary { ctr_xor(k, ctr, 0, &mut b[0x200..0x600]); }
                if set { b[0x20D] |= 0x02 } else { b[0x20D] &= !0x02 }
                let hash = Sha256::digest(&b[0x200..0x600]);
                if let Some(k) = &primary { ctr_xor(k, ctr, 0, &mut b[0x200..0x600]); }
                b[0x160..0x180].copy_from_slice(&hash);
            }
        }
        if pos == 0 { out_header = b[..0x200.min(n)].to_vec(); }
        hasher.update(&*b);
        w.write_all(b)?;
        pos += n as u64;
        progress.advance(n as u64)?;
    }
    if let Some(v) = verifier { v.finish()?; }
    Ok(Processed { hash: hasher.finalize().into(), header: out_header })
}

/// Read selected fields from the ExHeader (decrypting it if needed).
pub fn read_exheader<R: Read + Seek + ?Sized>(r: &mut R, h: &NcchHeader, ks: &KeyStore) -> Result<Option<Vec<u8>>> {
    if !h.has_exheader() { return Ok(None); }
    let mut b = read_at(r, 0x200, 0x400)?;
    if h.encrypted() {
        let k = h.primary_key(ks)?;
        ctr_xor(&k, h.ctr(SEC_EXHEADER, 0x200), 0, &mut b);
    }
    if Sha256::digest(&b).as_slice() != h.exheader_hash {
        return Err(Error::Verification("ExHeader".into()));
    }
    Ok(Some(b))
}

/// Encrypt a plaintext NCCH in place with the crypto described by its header flags
/// (CTR is symmetric). Used by tests to build fixtures.
#[doc(hidden)]
pub fn encrypt_in_place(data: &mut [u8], ks: &KeyStore) -> Result<()> {
    let mut h = NcchHeader::parse(data)?;
    // Parse the ExeFS header as plaintext, then plan with the real keys.
    let mut plain = h.clone();
    plain.flags[7] |= FLAG_NO_CRYPTO;
    let mut cur = std::io::Cursor::new(&*data);
    let exefs_hdr = read_exefs_header(&mut cur, &plain, None)?;
    if let Some(hdr) = exefs_hdr {
        // Temporarily encrypt the ExeFS header so plan() can decrypt it back.
        let mut tmp = data.to_vec();
        let k = h.primary_key(ks)?;
        let start = h.exefs.0 as usize;
        let mut eh = hdr.clone();
        ctr_xor(&k, h.ctr(SEC_EXEFS, h.exefs.0), 0, &mut eh);
        tmp[start..start + 0x200].copy_from_slice(&eh);
        h.flags[7] &= !FLAG_NO_CRYPTO;
        let segs = plan(&mut std::io::Cursor::new(&tmp), &h, ks)?;
        apply_segments(&segs, 0, data);
    } else {
        let segs = plan(&mut std::io::Cursor::new(&*data), &h, ks)?;
        apply_segments(&segs, 0, data);
    }
    Ok(())
}
