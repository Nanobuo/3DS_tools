//! Z3DS: Azahar's compressed container (`.zcci`, `.zcia`, `.zcxi`).
//!
//! Layout: a 0x20-byte header, optional metadata (padded to 0x10), then a Zstandard
//! "seekable format" stream (independent frames followed by a seek table).
use crate::error::{invalid, Error, Result};
use crate::Progress;
use std::io::{self, Read, Seek, SeekFrom, Write};

pub const MAGIC: &[u8; 4] = b"Z3DS";
const VERSION: u8 = 1;
const HEADER_SIZE: u64 = 0x20;
const SKIPPABLE_MAGIC: u32 = 0x184D_2A5E;
const SEEKABLE_MAGIC: u32 = 0x8F92_EAB1;
const LEVEL: i32 = 3;

/// Frame sizes used by Azahar.
pub const FRAME_SIZE: usize = 256 * 1024;
pub const CIA_FRAME_SIZE: usize = 32 * 1024 * 1024;

#[derive(Clone, Debug)]
pub struct Header {
    pub underlying: [u8; 4],
    pub header_size: u64,
    pub metadata_size: u64,
    pub compressed_size: u64,
    pub uncompressed_size: u64,
}

impl Header {
    pub fn parse(b: &[u8]) -> Option<Self> {
        if b.len() < 0x20 || &b[0..4] != MAGIC || b[8] != VERSION { return None; }
        Some(Self {
            underlying: b[4..8].try_into().unwrap(),
            header_size: u16::from_le_bytes([b[10], b[11]]) as u64,
            metadata_size: u32::from_le_bytes(b[12..16].try_into().unwrap()) as u64,
            compressed_size: u64::from_le_bytes(b[16..24].try_into().unwrap()),
            uncompressed_size: u64::from_le_bytes(b[24..32].try_into().unwrap()),
        })
    }

    fn to_bytes(&self) -> [u8; 0x20] {
        let mut b = [0u8; 0x20];
        b[0..4].copy_from_slice(MAGIC);
        b[4..8].copy_from_slice(&self.underlying);
        b[8] = VERSION;
        b[10..12].copy_from_slice(&(self.header_size as u16).to_le_bytes());
        b[12..16].copy_from_slice(&(self.metadata_size as u32).to_le_bytes());
        b[16..24].copy_from_slice(&self.compressed_size.to_le_bytes());
        b[24..32].copy_from_slice(&self.uncompressed_size.to_le_bytes());
        b
    }
}

/// Encode metadata items (`version u8`, then `type u8, name_len u8, data_len u16, name, data`,
/// terminated by an all-zero item).
pub fn encode_metadata(items: &[(&str, Vec<u8>)]) -> Vec<u8> {
    if items.is_empty() { return Vec::new(); }
    let mut out = vec![1u8];
    for (name, data) in items {
        let n = name.len().min(0xFF);
        let d = data.len().min(0xFFFF);
        out.push(1);
        out.push(n as u8);
        out.extend_from_slice(&(d as u16).to_le_bytes());
        out.extend_from_slice(&name.as_bytes()[..n]);
        out.extend_from_slice(&data[..d]);
    }
    out.extend_from_slice(&[0; 4]);
    out
}

pub fn decode_metadata(b: &[u8]) -> Vec<(String, Vec<u8>)> {
    let mut items = Vec::new();
    if b.first() != Some(&1) { return items; }
    let mut p = 1;
    while p + 4 <= b.len() {
        let (ty, n, d) = (b[p], b[p + 1] as usize, u16::from_le_bytes([b[p + 2], b[p + 3]]) as usize);
        p += 4;
        if ty == 0 || p + n + d > b.len() { break; }
        if ty == 1 {
            items.push((String::from_utf8_lossy(&b[p..p + n]).into_owned(), b[p + n..p + n + d].to_vec()));
        }
        p += n + d;
    }
    items
}

struct Frame {
    c_off: u64,
    c_size: u32,
    d_off: u64,
    d_size: u32,
}

/// Random-access reader over the uncompressed contents of a Z3DS file.
pub struct Reader<R> {
    inner: R,
    pub header: Header,
    frames: Vec<Frame>,
    cache: Option<(usize, Vec<u8>)>,
    pos: u64,
}

impl<R: Read + Seek> Reader<R> {
    pub fn new(mut inner: R) -> Result<Self> {
        let mut hb = [0u8; 0x20];
        inner.seek(SeekFrom::Start(0))?;
        inner.read_exact(&mut hb)?;
        let header = Header::parse(&hb).ok_or_else(|| Error::Invalid("Z3DS", "bad header".into()))?;
        let start = header.header_size + header.metadata_size;
        let end = start + header.compressed_size;
        if header.compressed_size < 9 { return invalid("Z3DS", "missing seek table"); }
        let mut footer = [0u8; 9];
        inner.seek(SeekFrom::Start(end - 9))?;
        inner.read_exact(&mut footer)?;
        if u32::from_le_bytes(footer[5..9].try_into().unwrap()) != SEEKABLE_MAGIC {
            return invalid("Z3DS", "missing seek table");
        }
        let count = u32::from_le_bytes(footer[0..4].try_into().unwrap()) as u64;
        let entry = if footer[4] & 0x80 != 0 { 12 } else { 8 };
        let table_len = count * entry;
        if table_len + 9 + 8 > header.compressed_size { return invalid("Z3DS", "bad seek table"); }
        let mut table = vec![0u8; table_len as usize];
        inner.seek(SeekFrom::Start(end - 9 - table_len))?;
        inner.read_exact(&mut table)?;
        let (mut c_off, mut d_off) = (start, 0u64);
        let mut frames = Vec::with_capacity(count as usize);
        for e in table.chunks_exact(entry as usize) {
            let c_size = u32::from_le_bytes(e[0..4].try_into().unwrap());
            let d_size = u32::from_le_bytes(e[4..8].try_into().unwrap());
            frames.push(Frame { c_off, c_size, d_off, d_size });
            c_off += c_size as u64;
            d_off += d_size as u64;
        }
        if d_off != header.uncompressed_size { return invalid("Z3DS", "size mismatch"); }
        Ok(Self { inner, header, frames, cache: None, pos: 0 })
    }

    pub fn metadata(&mut self) -> Result<Vec<(String, Vec<u8>)>> {
        if self.header.metadata_size == 0 { return Ok(Vec::new()); }
        let mut b = vec![0u8; self.header.metadata_size as usize];
        self.inner.seek(SeekFrom::Start(self.header.header_size))?;
        self.inner.read_exact(&mut b)?;
        Ok(decode_metadata(&b))
    }

    fn frame(&mut self, i: usize) -> io::Result<&[u8]> {
        if self.cache.as_ref().map(|c| c.0) != Some(i) {
            let f = &self.frames[i];
            let mut comp = vec![0u8; f.c_size as usize];
            self.inner.seek(SeekFrom::Start(f.c_off))?;
            self.inner.read_exact(&mut comp)?;
            let data = zstd::bulk::decompress(&comp, f.d_size as usize)?;
            if data.len() != f.d_size as usize {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "Z3DS frame size mismatch"));
            }
            self.cache = Some((i, data));
        }
        Ok(&self.cache.as_ref().unwrap().1)
    }
}

impl<R: Read + Seek> Read for Reader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.pos >= self.header.uncompressed_size || buf.is_empty() { return Ok(0); }
        let i = self.frames.partition_point(|f| f.d_off + f.d_size as u64 <= self.pos);
        let skip = (self.pos - self.frames[i].d_off) as usize;
        let data = self.frame(i)?;
        let n = (data.len() - skip).min(buf.len());
        buf[..n].copy_from_slice(&data[skip..skip + n]);
        self.pos += n as u64;
        Ok(n)
    }
}

impl<R: Read + Seek> Seek for Reader<R> {
    fn seek(&mut self, p: SeekFrom) -> io::Result<u64> {
        let np = match p {
            SeekFrom::Start(o) => o as i64,
            SeekFrom::End(o) => self.header.uncompressed_size as i64 + o,
            SeekFrom::Current(o) => self.pos as i64 + o,
        };
        if np < 0 { return Err(io::Error::new(io::ErrorKind::InvalidInput, "negative seek")); }
        self.pos = np as u64;
        Ok(self.pos)
    }
}

/// Compress `len` bytes from `src` into a Z3DS file.
pub fn compress<R: Read + ?Sized, W: Write + Seek + ?Sized>(
    src: &mut R,
    len: u64,
    out: &mut W,
    underlying: [u8; 4],
    frame_size: usize,
    metadata: &[(&str, Vec<u8>)],
    progress: &mut Progress,
) -> Result<()> {
    let meta = encode_metadata(metadata);
    let meta_size = crate::util::align(meta.len() as u64, 0x10);
    let mut header = Header { underlying, header_size: HEADER_SIZE, metadata_size: meta_size, compressed_size: 0, uncompressed_size: len };
    out.write_all(&header.to_bytes())?;
    out.write_all(&meta)?;
    crate::util::write_zeros(out, meta_size - meta.len() as u64)?;

    let threads = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(4).clamp(1, 16);
    // Keep memory bounded: about 64 MiB of input per batch for small frames.
    let batch = threads.max(64 * 1024 * 1024 / frame_size).max(1);
    let mut entries: Vec<(u32, u32)> = Vec::new();
    let mut compressed = 0u64;
    let mut left = len;
    while left > 0 {
        let mut inputs = Vec::with_capacity(batch);
        while inputs.len() < batch && left > 0 {
            let n = left.min(frame_size as u64) as usize;
            let mut b = vec![0u8; n];
            src.read_exact(&mut b)?;
            left -= n as u64;
            inputs.push(b);
        }
        let per = inputs.len().div_ceil(threads);
        let outputs: Vec<io::Result<Vec<u8>>> = std::thread::scope(|s| {
            let handles: Vec<_> = inputs
                .chunks(per)
                .map(|group| s.spawn(move || group.iter().map(|b| zstd::bulk::compress(b, LEVEL)).collect::<Vec<_>>()))
                .collect();
            handles.into_iter().flat_map(|h| h.join().expect("compression thread panicked")).collect()
        });
        for (inp, c) in inputs.iter().zip(outputs) {
            let c = c?;
            out.write_all(&c)?;
            compressed += c.len() as u64;
            entries.push((c.len() as u32, inp.len() as u32));
            progress.advance(inp.len() as u64)?;
        }
    }
    // Seek table (no checksums), as a skippable frame.
    let mut table = Vec::with_capacity(8 + entries.len() * 8 + 9);
    table.extend_from_slice(&SKIPPABLE_MAGIC.to_le_bytes());
    table.extend_from_slice(&((entries.len() * 8 + 9) as u32).to_le_bytes());
    for (c, d) in &entries {
        table.extend_from_slice(&c.to_le_bytes());
        table.extend_from_slice(&d.to_le_bytes());
    }
    table.extend_from_slice(&(entries.len() as u32).to_le_bytes());
    table.push(0);
    table.extend_from_slice(&SEEKABLE_MAGIC.to_le_bytes());
    out.write_all(&table)?;
    header.compressed_size = compressed + table.len() as u64;
    out.seek(SeekFrom::Start(0))?;
    out.write_all(&header.to_bytes())?;
    out.seek(SeekFrom::End(0))?;
    Ok(())
}

/// Current UTC time as `YYYY-MM-DDTHH:MM:SSZ`.
pub fn utc_now() -> String {
    let secs = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0) as i64;
    let (days, rem) = (secs.div_euclid(86400), secs.rem_euclid(86400));
    // Civil-from-days (H. Hinnant).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z", rem / 3600, rem % 3600 / 60, rem % 60)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn roundtrip_random_access() {
        let data: Vec<u8> = (0..700_000u32).map(|i| (i % 251) as u8 ^ (i >> 12) as u8).collect();
        let mut out = Cursor::new(Vec::new());
        let meta = [("compressor", b"test".to_vec())];
        compress(&mut Cursor::new(&data), data.len() as u64, &mut out, *b"NCSD", FRAME_SIZE, &meta, &mut Progress::none()).unwrap();
        let bytes = out.into_inner();
        assert!(bytes.len() < data.len());
        let mut r = Reader::new(Cursor::new(bytes)).unwrap();
        assert_eq!(&r.header.underlying, b"NCSD");
        assert_eq!(r.metadata().unwrap()[0].0, "compressor");
        let mut all = Vec::new();
        r.read_to_end(&mut all).unwrap();
        assert_eq!(all, data);
        r.seek(SeekFrom::Start(262_000)).unwrap();
        let mut b = [0u8; 1000];
        r.read_exact(&mut b).unwrap();
        assert_eq!(&b[..], &data[262_000..263_000]);
    }

    #[test]
    fn date_format() {
        assert_eq!(utc_now().len(), 20);
    }
}
