//! NCSD / CCI (".3ds" cartridge images).
use crate::error::{invalid, Result};
use crate::util::{u32le, u64le, MEDIA_UNIT};

#[derive(Clone, Debug)]
pub struct Partition {
    pub index: usize,
    pub offset: u64,
    pub size: u64,
    pub id: u64,
}

#[derive(Clone, Debug)]
pub struct NcsdHeader {
    pub raw: Vec<u8>,
    pub image_size: u64,
    pub media_id: u64,
    pub partitions: Vec<Partition>,
}

impl NcsdHeader {
    pub fn parse(b: &[u8]) -> Result<Self> {
        if b.len() < 0x200 || &b[0x100..0x104] != b"NCSD" {
            return invalid("CCI", "missing NCSD magic");
        }
        let unit = MEDIA_UNIT << b[0x188 + 6].min(16);
        let partitions = (0..8)
            .map(|i| Partition {
                index: i,
                offset: u32le(b, 0x120 + i * 8) as u64 * unit,
                size: u32le(b, 0x124 + i * 8) as u64 * unit,
                id: u64le(b, 0x190 + i * 8),
            })
            .filter(|p| p.size > 0)
            .collect();
        Ok(Self { raw: b[..0x200].to_vec(), image_size: u32le(b, 0x104) as u64 * unit, media_id: u64le(b, 0x108), partitions })
    }
}

pub const FIRST_PARTITION_OFFSET: u64 = 0x4000;

/// Smallest standard cartridge size that fits `used` bytes.
pub fn cart_size(used: u64) -> u64 {
    let mut s: u64 = 128 << 20;
    while s < used { s *= 2; }
    s
}

/// Build the 0x4000-byte NCSD header + card info area for a new CCI.
/// `parts` are (index, offset, size, partition id); `ncch0_header` is the first NCCH header.
pub fn build_header(title_id: u64, parts: &[(usize, u64, u64, u64)], ncch0_header: &[u8], title_version: u16) -> Vec<u8> {
    let mut h = vec![0u8; FIRST_PARTITION_OFFSET as usize];
    let used = parts.iter().map(|p| p.1 + p.2).max().unwrap_or(FIRST_PARTITION_OFFSET);
    h[0x100..0x104].copy_from_slice(b"NCSD");
    h[0x104..0x108].copy_from_slice(&((cart_size(used) / MEDIA_UNIT) as u32).to_le_bytes());
    h[0x108..0x110].copy_from_slice(&title_id.to_le_bytes());
    for &(i, off, size, id) in parts {
        h[0x120 + i * 8..0x124 + i * 8].copy_from_slice(&((off / MEDIA_UNIT) as u32).to_le_bytes());
        h[0x124 + i * 8..0x128 + i * 8].copy_from_slice(&((size / MEDIA_UNIT) as u32).to_le_bytes());
        h[0x190 + i * 8..0x198 + i * 8].copy_from_slice(&id.to_le_bytes());
    }
    // Partition flags: platform CTR, media type CARD1, media unit 0x200.
    h[0x188 + 4] = 1;
    h[0x188 + 5] = 1;
    // Card info: no writable region (CARD1), used ROM size, title version.
    h[0x200..0x204].copy_from_slice(&u32::MAX.to_le_bytes());
    h[0x300..0x304].copy_from_slice(&(used.min(u32::MAX as u64) as u32).to_le_bytes());
    h[0x310..0x312].copy_from_slice(&title_version.to_le_bytes());
    // Initial data: copy of the first NCCH header (without signature).
    h[0x1100..0x1200].copy_from_slice(&ncch0_header[0x100..0x200]);
    for b in &mut h[0x1200..] { *b = 0xFF; }
    h
}
