//! CIA (CTR Importable Archive): header, ticket and TMD.
use crate::crypto::{cbc_decrypt, Key};
use crate::error::{invalid, Error, Result};
use crate::keys::KeyStore;
use crate::util::{align, read_at, u16be, u32be, u32le, u64be, u64le};
use sha2::{Digest, Sha256};
use std::io::{Read, Seek};

pub const HEADER_SIZE: u64 = 0x2020;
pub const CERTCHAIN_RETAIL: &[u8] = include_bytes!("../assets/certchain-retail.bin");
const TICKET_TEMPLATE: &[u8] = include_bytes!("../assets/ticket-template.bin");

pub const TYPE_ENCRYPTED: u16 = 0x0001;

/// Length of a signature block (type + signature + padding).
pub fn sig_len(sig_type: u32) -> Result<usize> {
    Ok(match sig_type {
        0x10000 | 0x10003 => 0x240,
        0x10001 | 0x10004 => 0x140,
        0x10002 | 0x10005 => 0x80,
        t => return invalid("signature", format!("unknown type 0x{t:X}")),
    })
}

#[derive(Clone, Debug)]
pub struct Ticket {
    pub raw: Vec<u8>,
    pub title_id: u64,
    pub enc_title_key: Key,
    pub common_key_index: u8,
}

impl Ticket {
    pub fn parse(raw: Vec<u8>) -> Result<Self> {
        if raw.len() < 4 { return invalid("ticket", "too small"); }
        let d = sig_len(u32be(&raw, 0))?;
        if raw.len() < d + 0xB2 { return invalid("ticket", "too small"); }
        Ok(Self {
            title_id: u64be(&raw, d + 0x9C),
            enc_title_key: raw[d + 0x7F..d + 0x8F].try_into().unwrap(),
            common_key_index: raw[d + 0xB1],
            raw,
        })
    }

    pub fn title_key(&self, ks: &KeyStore) -> Result<Key> {
        let ck = ks.common_key(self.common_key_index)?;
        let mut iv = [0u8; 16];
        iv[..8].copy_from_slice(&self.title_id.to_be_bytes());
        let mut k = self.enc_title_key;
        cbc_decrypt(&ck, &iv, &mut k);
        Ok(k)
    }

    /// A ticket for unencrypted contents (zero title key), as produced by 3dsconv/makerom.
    pub fn blank(title_id: u64) -> Vec<u8> {
        let mut t = TICKET_TEMPLATE.to_vec();
        t[0x140 + 0x9C..0x140 + 0xA4].copy_from_slice(&title_id.to_be_bytes());
        t
    }
}

#[derive(Clone, Debug)]
pub struct Chunk {
    pub id: u32,
    pub index: u16,
    pub kind: u16,
    pub size: u64,
    pub hash: [u8; 32],
}

#[derive(Clone, Debug)]
pub struct Tmd {
    pub raw: Vec<u8>,
    /// Offset of the header (after the signature).
    pub hdr: usize,
    pub title_id: u64,
    pub version: u16,
    pub chunks: Vec<Chunk>,
}

impl Tmd {
    pub fn parse(raw: Vec<u8>) -> Result<Self> {
        if raw.len() < 4 { return invalid("TMD", "too small"); }
        let hdr = sig_len(u32be(&raw, 0))?;
        if raw.len() < hdr + 0xC4 + 0x900 { return invalid("TMD", "too small"); }
        let count = u16be(&raw, hdr + 0x9E) as usize;
        let base = hdr + 0xC4 + 0x900;
        if raw.len() < base + count * 0x30 { return invalid("TMD", "truncated chunk records"); }
        let chunks = (0..count)
            .map(|i| {
                let o = base + i * 0x30;
                Chunk {
                    id: u32be(&raw, o),
                    index: u16be(&raw, o + 4),
                    kind: u16be(&raw, o + 6),
                    size: u64be(&raw, o + 8),
                    hash: raw[o + 0x10..o + 0x30].try_into().unwrap(),
                }
            })
            .collect();
        Ok(Self { title_id: u64be(&raw, hdr + 0x4C), version: u16be(&raw, hdr + 0x9C), hdr, chunks, raw })
    }

    /// Write `chunks` back into `raw` and recompute the content info record hashes.
    pub fn update(&mut self) {
        let base = self.hdr + 0xC4 + 0x900;
        for (i, c) in self.chunks.iter().enumerate() {
            let o = base + i * 0x30;
            self.raw[o..o + 4].copy_from_slice(&c.id.to_be_bytes());
            self.raw[o + 4..o + 6].copy_from_slice(&c.index.to_be_bytes());
            self.raw[o + 6..o + 8].copy_from_slice(&c.kind.to_be_bytes());
            self.raw[o + 8..o + 0x10].copy_from_slice(&c.size.to_be_bytes());
            self.raw[o + 0x10..o + 0x30].copy_from_slice(&c.hash);
        }
        let info = self.hdr + 0xC4;
        for r in 0..64 {
            let o = info + r * 0x24;
            let first = u16be(&self.raw, o) as usize;
            let count = u16be(&self.raw, o + 2) as usize;
            if count == 0 { continue; }
            let s = base + first * 0x30;
            let e = (base + (first + count) * 0x30).min(self.raw.len());
            let h = Sha256::digest(&self.raw[s..e]);
            self.raw[o + 4..o + 0x24].copy_from_slice(&h);
        }
        let h = Sha256::digest(&self.raw[info..info + 0x900]);
        self.raw[self.hdr + 0xA4..self.hdr + 0xC4].copy_from_slice(&h);
    }

    /// A new TMD (RSA-2048 placeholder signature) for unencrypted contents.
    pub fn build(title_id: u64, version: u16, save_size: u32, chunks: Vec<Chunk>) -> Self {
        let hdr = 0x140;
        let mut raw = vec![0u8; hdr + 0xC4 + 0x900 + chunks.len() * 0x30];
        raw[0..4].copy_from_slice(&0x10004u32.to_be_bytes());
        let issuer = b"Root-CA00000003-CP0000000b";
        raw[hdr..hdr + issuer.len()].copy_from_slice(issuer);
        raw[hdr + 0x40] = 1;
        raw[hdr + 0x4C..hdr + 0x54].copy_from_slice(&title_id.to_be_bytes());
        raw[hdr + 0x54..hdr + 0x58].copy_from_slice(&0x40u32.to_be_bytes());
        raw[hdr + 0x5A..hdr + 0x5E].copy_from_slice(&save_size.to_le_bytes());
        raw[hdr + 0x9C..hdr + 0x9E].copy_from_slice(&version.to_be_bytes());
        raw[hdr + 0x9E..hdr + 0xA0].copy_from_slice(&(chunks.len() as u16).to_be_bytes());
        let info = hdr + 0xC4;
        raw[info + 2..info + 4].copy_from_slice(&(chunks.len() as u16).to_be_bytes());
        let mut t = Self { raw, hdr, title_id, version, chunks };
        t.update();
        t
    }
}

#[derive(Clone, Debug)]
pub struct ContentEntry {
    pub chunk: Chunk,
    /// Absolute offset in the CIA file.
    pub offset: u64,
}

#[derive(Clone, Debug)]
pub struct Cia {
    pub header: Vec<u8>,
    pub cert_off: u64,
    pub cert_size: u64,
    pub ticket: Ticket,
    pub ticket_off: u64,
    pub tmd: Tmd,
    pub tmd_off: u64,
    pub content_off: u64,
    pub content_size: u64,
    pub meta_off: u64,
    pub meta_size: u64,
    pub contents: Vec<ContentEntry>,
}

impl Cia {
    pub fn is_cia(head: &[u8]) -> bool {
        head.len() >= 0x20 && u32le(head, 0) as u64 == HEADER_SIZE && u16::from_le_bytes([head[4], head[5]]) == 0
    }

    pub fn parse<R: Read + Seek + ?Sized>(r: &mut R) -> Result<Self> {
        let header = read_at(r, 0, HEADER_SIZE as usize)?;
        if !Self::is_cia(&header) { return invalid("CIA", "bad header"); }
        let cert_size = u32le(&header, 0x08) as u64;
        let ticket_size = u32le(&header, 0x0C) as u64;
        let tmd_size = u32le(&header, 0x10) as u64;
        let meta_size = u32le(&header, 0x14) as u64;
        let content_size = u64le(&header, 0x18);
        let cert_off = align(HEADER_SIZE, 0x40);
        let ticket_off = cert_off + align(cert_size, 0x40);
        let tmd_off = ticket_off + align(ticket_size, 0x40);
        let content_off = tmd_off + align(tmd_size, 0x40);
        let meta_off = content_off + align(content_size, 0x40);
        let ticket = Ticket::parse(read_at(r, ticket_off, ticket_size as usize)?)?;
        let tmd = Tmd::parse(read_at(r, tmd_off, tmd_size as usize)?)?;
        let index_bits = &header[0x20..];
        let active = |i: u16| index_bits[(i / 8) as usize] & (0x80 >> (i % 8)) != 0;
        let mut off = content_off;
        let mut contents = Vec::new();
        for c in &tmd.chunks {
            if !active(c.index) { continue; }
            contents.push(ContentEntry { chunk: c.clone(), offset: off });
            off += c.size;
        }
        Ok(Self { header, cert_off, cert_size, ticket, ticket_off, tmd, tmd_off, content_off, content_size, meta_off, meta_size, contents })
    }

    pub fn needs_title_key(&self) -> bool {
        self.contents.iter().any(|c| c.chunk.kind & TYPE_ENCRYPTED != 0)
    }

    pub fn iv(index: u16) -> [u8; 16] {
        let mut iv = [0u8; 16];
        iv[..2].copy_from_slice(&index.to_be_bytes());
        iv
    }

    pub fn title_key(&self, ks: &KeyStore) -> Result<Option<Key>> {
        if !self.needs_title_key() { return Ok(None); }
        self.ticket.title_key(ks).map(Some).map_err(|e| match e {
            Error::MissingKey(k) => Error::MissingKey(format!("{k} (needed for encrypted CIA contents)")),
            e => e,
        })
    }
}

/// Build a CIA archive header.
pub fn build_header(cert: u64, ticket: u64, tmd: u64, meta: u64, content: u64, indices: &[u16]) -> Vec<u8> {
    let mut h = vec![0u8; HEADER_SIZE as usize];
    h[0..4].copy_from_slice(&(HEADER_SIZE as u32).to_le_bytes());
    h[0x08..0x0C].copy_from_slice(&(cert as u32).to_le_bytes());
    h[0x0C..0x10].copy_from_slice(&(ticket as u32).to_le_bytes());
    h[0x10..0x14].copy_from_slice(&(tmd as u32).to_le_bytes());
    h[0x14..0x18].copy_from_slice(&(meta as u32).to_le_bytes());
    h[0x18..0x20].copy_from_slice(&content.to_le_bytes());
    for &i in indices {
        h[0x20 + (i / 8) as usize] |= 0x80 >> (i % 8);
    }
    h
}
