//! Decryption and format conversion.
use crate::cia::{self, Chunk, Cia, Ticket, Tmd, TYPE_ENCRYPTED};
use crate::crypto::{CbcReader, Key};
use crate::error::{Error, Result};
use crate::info::{detect, open_input, title_type, Format, Input, ReadSeek};
use crate::z3ds;
use crate::keys::KeyStore;
use crate::ncch::{self, NcchHeader, NcchOptions, CHUNK};
use crate::ncsd::{self, NcsdHeader, FIRST_PARTITION_OFFSET};
use crate::util::{align, read_at, u32le, write_zeros, SubReader, MEDIA_UNIT};
use crate::Progress;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::{self, File};
use std::io::{BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Target {
    /// Keep the input format (only useful together with `decrypt`).
    Same,
    Cia,
    Cci,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
pub struct ConvertOptions {
    pub target: Target,
    /// Remove all encryption (required by Azahar/Citra).
    pub decrypt: bool,
    /// Write an Azahar Z3DS compressed file (.zcci/.zcia/.zcxi).
    #[serde(default)]
    pub compress: bool,
}

/// One NCCH to be copied out of the input file.
#[derive(Clone)]
struct Source {
    index: u16,
    offset: u64,
    size: u64,
    cbc: Option<(Key, [u8; 16])>,
}

impl Source {
    fn open<'a>(&self, f: &'a mut dyn ReadSeek) -> Box<dyn ReadSeek + 'a> {
        let sub = SubReader::new(f, self.offset, self.size);
        match self.cbc {
            Some((k, iv)) => Box::new(CbcReader::new(sub, k, iv, self.size)),
            None => Box::new(sub),
        }
    }
}

/// Default output file name for a conversion.
pub fn output_name(input: &Path, format: Format, opts: ConvertOptions) -> PathBuf {
    let target = target_format(format, opts.target);
    let ext = if opts.compress { target.compressed_extension() } else { target.extension() };
    let stem = input.file_stem().and_then(|s| s.to_str()).unwrap_or("output");
    let suffix = if opts.decrypt { ".decrypted" } else { "" };
    input.with_file_name(format!("{stem}{suffix}.{ext}"))
}

fn target_format(format: Format, target: Target) -> Format {
    match target {
        Target::Same => format,
        Target::Cia => Format::Cia,
        Target::Cci => Format::Cci,
    }
}

/// Convert / decrypt / (de)compress `input` into `output`. The result is written to a
/// temporary file and renamed on success.
pub fn convert(input: &Path, output: &Path, opts: ConvertOptions, ks: &KeyStore, progress: &mut Progress) -> Result<()> {
    if let (Ok(a), Ok(b)) = (fs::canonicalize(input), fs::canonicalize(output)) {
        if a == b { return Err(Error::Invalid("output", "same as input".into())); }
    }
    let Input { reader: mut f, len, compressed } = open_input(input)?;
    let format = detect(&mut f)?;
    let target = target_format(format, opts.target);
    let transform = target != format || opts.decrypt;
    if !transform && opts.compress == compressed {
        return Err(Error::Invalid("options", "nothing to do: same format without decryption".into()));
    }
    let tmp = output.with_extension("part");
    let plain_tmp = output.with_extension("part.raw");
    let result = (|| -> Result<()> {
        if !transform {
            // Pure (de)compression.
            progress.set_total(len);
            f.seek(SeekFrom::Start(0))?;
            let mut out = BufWriter::with_capacity(1 << 20, File::create(&tmp)?);
            if opts.compress {
                compress_to(&mut *f, len, format, &mut out, progress)?;
            } else {
                copy_raw(&mut *f, len, &mut out, None, progress)?;
            }
            return finish(out);
        }
        let dest = if opts.compress { &plain_tmp } else { &tmp };
        if opts.compress { progress.set_phases(2); }
        let mut out = BufWriter::with_capacity(1 << 20, File::create(dest)?);
        transform_to(&mut *f, len, format, target, opts.decrypt, ks, &mut out, progress)?;
        finish(out)?;
        if opts.compress {
            progress.next_phase();
            let mut src = File::open(&plain_tmp)?;
            let plen = src.metadata()?.len();
            progress.set_total(plen);
            let mut out = BufWriter::with_capacity(1 << 20, File::create(&tmp)?);
            compress_to(&mut src, plen, target, &mut out, progress)?;
            finish(out)?;
            let _ = fs::remove_file(&plain_tmp);
        }
        Ok(())
    })();
    match result {
        Ok(()) => {
            fs::rename(&tmp, output)?;
            Ok(())
        }
        Err(e) => {
            let _ = fs::remove_file(&tmp);
            let _ = fs::remove_file(&plain_tmp);
            Err(e)
        }
    }
}

fn finish(out: BufWriter<File>) -> Result<()> {
    out.into_inner().map_err(|e| e.into_error())?.sync_all()?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn transform_to<W: Write + Seek>(f: &mut dyn ReadSeek, len: u64, format: Format, target: Format, decrypt: bool, ks: &KeyStore, out: &mut W, progress: &mut Progress) -> Result<()> {
    match (format, target) {
        (Format::Cci, Format::Cci) => decrypt_cci(f, len, out, ks, progress),
        (Format::Cia, Format::Cia) => decrypt_cia(f, out, ks, progress),
        (Format::Cxi | Format::Cfa, Format::Cxi | Format::Cfa) => {
            progress.set_total(len);
            let o = NcchOptions { decrypt, sd_flag: None };
            ncch::process(f, len, out, ks, o, progress)?;
            Ok(())
        }
        (_, Format::Cia) => {
            let srcs = sources(f, len, format, ks)?;
            let srcs: Vec<_> = srcs.into_iter().filter(|s| s.index <= 2).collect();
            build_cia(f, &srcs, decrypt, ks, out, progress)
        }
        (_, Format::Cci) => {
            let (srcs, version) = match format {
                Format::Cia => {
                    let cia = Cia::parse(f)?;
                    let tt = title_type(cia.tmd.title_id);
                    if tt != "game" && tt != "demo" && tt != "system-app" {
                        return Err(Error::Unsupported(format!("converting a {tt} CIA to CCI (only games can be cartridge images)")));
                    }
                    (sources(f, len, format, ks)?, cia.tmd.version)
                }
                _ => (sources(f, len, format, ks)?, 0),
            };
            if srcs.iter().any(|s| s.index > 7) {
                return Err(Error::Unsupported("contents with index > 7 cannot be stored in a CCI".into()));
            }
            build_cci(f, &srcs, version, decrypt, ks, out, progress)
        }
        _ => unreachable!(),
    }
}

/// Compress an uncompressed title into a Z3DS file with Azahar's metadata.
fn compress_to<W: Write + Seek>(src: &mut dyn ReadSeek, len: u64, format: Format, out: &mut W, progress: &mut Progress) -> Result<()> {
    let frame = if format == Format::Cia { z3ds::CIA_FRAME_SIZE } else { z3ds::FRAME_SIZE };
    let mut meta: Vec<(&str, Vec<u8>)> = vec![
        ("compressor", format!("3DS Tools {}", env!("CARGO_PKG_VERSION")).into_bytes()),
        ("date", z3ds::utc_now().into_bytes()),
        ("maxframesize", frame.to_string().into_bytes()),
    ];
    if let Ok((info, smdh)) = title_info(src, format) {
        meta.push(("titleinfo", info));
        if let Some(s) = smdh { meta.push(("smdh", s)); }
    }
    src.seek(SeekFrom::Start(0))?;
    z3ds::compress(src, len, out, format.z3ds_magic(), frame, &meta, progress)
}

/// Azahar's `titleinfo` metadata (tid u64, size u64, version u16, unused u16, type u32)
/// and, for CIAs, the SMDH.
fn title_info(f: &mut dyn ReadSeek, format: Format) -> Result<(Vec<u8>, Option<Vec<u8>>)> {
    let (tid, size, version, kind, smdh) = match format {
        Format::Cia => {
            let cia = Cia::parse(f)?;
            let size = cia.contents.iter().map(|c| c.chunk.size).sum();
            let kind = crate::util::u32be(&cia.tmd.raw, cia.tmd.hdr + 0x54);
            let smdh = if cia.meta_size >= 0x3AC0 { read_at(f, cia.meta_off + 0x400, 0x36C0).ok() } else { None };
            (cia.tmd.title_id, size, cia.tmd.version, kind, smdh)
        }
        _ => {
            let off = if format == Format::Cci {
                NcsdHeader::parse(&read_at(f, 0, 0x200)?)?.partitions.iter().find(|p| p.index == 0).map(|p| p.offset).unwrap_or(0)
            } else {
                0
            };
            let h = read_at(f, off, 0x200)?;
            let n = NcchHeader::parse(&h)?;
            let unit = MEDIA_UNIT << h[0x188 + 6].min(16);
            (n.program_id, u32le(&h, 0x104) as u64 * unit, n.version, 0, None)
        }
    };
    let mut b = vec![0u8; 0x18];
    b[0..8].copy_from_slice(&tid.to_le_bytes());
    b[8..16].copy_from_slice(&size.to_le_bytes());
    b[16..18].copy_from_slice(&version.to_le_bytes());
    b[20..24].copy_from_slice(&kind.to_le_bytes());
    Ok((b, smdh))
}

fn sources(f: &mut dyn ReadSeek, len: u64, format: Format, ks: &KeyStore) -> Result<Vec<Source>> {
    Ok(match format {
        Format::Cxi | Format::Cfa => vec![Source { index: 0, offset: 0, size: len, cbc: None }],
        Format::Cci => {
            let h = NcsdHeader::parse(&read_at(f, 0, 0x200)?)?;
            h.partitions.iter().map(|p| Source { index: p.index as u16, offset: p.offset, size: p.size, cbc: None }).collect()
        }
        Format::Cia => {
            let cia = Cia::parse(f)?;
            let key = cia.title_key(ks)?;
            cia.contents
                .iter()
                .map(|c| Source {
                    index: c.chunk.index,
                    offset: c.offset,
                    size: c.chunk.size,
                    cbc: (c.chunk.kind & TYPE_ENCRYPTED != 0).then(|| (key.unwrap(), Cia::iv(c.chunk.index))),
                })
                .collect()
        }
    })
}

fn copy_raw<R: Read + ?Sized, W: Write + ?Sized>(r: &mut R, mut n: u64, w: &mut W, hasher: Option<&mut Sha256>, progress: &mut Progress) -> Result<()> {
    let mut buf = vec![0u8; CHUNK];
    let mut hasher = hasher;
    while n > 0 {
        let k = n.min(CHUNK as u64) as usize;
        r.read_exact(&mut buf[..k])?;
        if let Some(h) = hasher.as_mut() { h.update(&buf[..k]); }
        w.write_all(&buf[..k])?;
        n -= k as u64;
        progress.advance(k as u64)?;
    }
    Ok(())
}

fn decrypt_cci<W: Write>(f: &mut dyn ReadSeek, len: u64, out: &mut W, ks: &KeyStore, progress: &mut Progress) -> Result<()> {
    progress.set_total(len);
    let h = NcsdHeader::parse(&read_at(f, 0, 0x200)?)?;
    let mut parts = h.partitions.clone();
    parts.sort_by_key(|p| p.offset);
    let mut pos = 0u64;
    for p in parts {
        if p.offset < pos || p.offset + p.size > len {
            return Err(Error::Invalid("CCI", format!("partition {} out of bounds", p.index)));
        }
        f.seek(SeekFrom::Start(pos))?;
        copy_raw(f, p.offset - pos, out, None, progress)?;
        let mut sub = SubReader::new(&mut *f, p.offset, p.size);
        ncch::process(&mut sub, p.size, out, ks, NcchOptions { decrypt: true, sd_flag: None }, progress)?;
        pos = p.offset + p.size;
    }
    f.seek(SeekFrom::Start(pos))?;
    copy_raw(f, len - pos, out, None, progress)
}

/// Process one CIA content, returning its hash. Non-NCCH contents are copied.
fn process_content<W: Write + ?Sized>(r: &mut dyn ReadSeek, size: u64, out: &mut W, ks: &KeyStore, opts: NcchOptions, progress: &mut Progress) -> Result<[u8; 32]> {
    let magic = read_at(r, 0x100, 4).unwrap_or_default();
    if magic == b"NCCH" {
        Ok(ncch::process(r, size, out, ks, opts, progress)?.hash)
    } else {
        r.seek(SeekFrom::Start(0))?;
        let mut h = Sha256::new();
        copy_raw(r, size, out, Some(&mut h), progress)?;
        Ok(h.finalize().into())
    }
}

fn decrypt_cia<W: Write + Seek>(f: &mut dyn ReadSeek, out: &mut W, ks: &KeyStore, progress: &mut Progress) -> Result<()> {
    let cia = Cia::parse(f)?;
    let key = cia.title_key(ks)?;
    progress.set_total(cia.content_size);
    // Header, certificate chain, ticket: unchanged.
    f.seek(SeekFrom::Start(0))?;
    let mut head = vec![0u8; cia.tmd_off as usize];
    f.read_exact(&mut head)?;
    out.write_all(&head)?;
    let mut tmd = cia.tmd.clone();
    out.write_all(&tmd.raw)?;
    write_zeros(out, cia.content_off - cia.tmd_off - tmd.raw.len() as u64)?;
    for c in &cia.contents {
        let enc = c.chunk.kind & TYPE_ENCRYPTED != 0;
        let src = Source { index: c.chunk.index, offset: c.offset, size: c.chunk.size, cbc: enc.then(|| (key.unwrap(), Cia::iv(c.chunk.index))) };
        let mut r = src.open(f);
        let magic = read_at(&mut *r, 0x100, 4)?;
        if enc && magic != b"NCCH" && c.chunk.index == 0 {
            return Err(Error::Verification("CIA title key".into()));
        }
        let hash = process_content(&mut *r, c.chunk.size, out, ks, NcchOptions { decrypt: true, sd_flag: None }, progress)?;
        let ch = tmd.chunks.iter_mut().find(|x| x.index == c.chunk.index && x.id == c.chunk.id).unwrap();
        ch.kind &= !TYPE_ENCRYPTED;
        ch.hash = hash;
    }
    let written = cia.contents.iter().map(|c| c.chunk.size).sum::<u64>();
    write_zeros(out, align(cia.content_size, 0x40) - written)?;
    if cia.meta_size > 0 {
        f.seek(SeekFrom::Start(cia.meta_off))?;
        copy_raw(f, cia.meta_size, out, None, &mut Progress::none())?;
    }
    tmd.update();
    out.seek(SeekFrom::Start(cia.tmd_off))?;
    out.write_all(&tmd.raw)?;
    out.seek(SeekFrom::End(0))?;
    Ok(())
}

fn build_cia<W: Write + Seek>(f: &mut dyn ReadSeek, srcs: &[Source], decrypt: bool, ks: &KeyStore, out: &mut W, progress: &mut Progress) -> Result<()> {
    let main = srcs.iter().find(|s| s.index == 0).ok_or_else(|| Error::Invalid("input", "no main content (index 0)".into()))?;
    let (title_id, save_size, deps, icon) = {
        let mut r = main.open(f);
        let h = NcchHeader::parse(&read_at(&mut *r, 0, 0x200)?)?;
        let exh = ncch::read_exheader(&mut *r, &h, ks)?;
        let icon = ncch::read_exefs_file(&mut *r, &h, ks, "icon").ok().flatten().filter(|i| i.len() >= 0x36C0);
        let save = exh.as_ref().map(|e| u32le(e, 0x1C0)).unwrap_or(0);
        let deps = exh.as_ref().map(|e| e[0x40..0x1C0].to_vec()).unwrap_or_else(|| vec![0; 0x180]);
        (h.program_id, save, deps, icon)
    };
    progress.set_total(srcs.iter().map(|s| s.size).sum());

    let cert = cia::CERTCHAIN_RETAIL;
    let ticket = Ticket::blank(title_id);
    let placeholder: Vec<Chunk> = srcs.iter().map(|s| Chunk { id: s.index as u32, index: s.index, kind: 0, size: s.size, hash: [0; 32] }).collect();
    let mut tmd = Tmd::build(title_id, 0, save_size, placeholder);
    let content_size: u64 = srcs.iter().map(|s| s.size).sum();
    let meta_size = if icon.is_some() { 0x3AC0 } else { 0 };
    let indices: Vec<u16> = srcs.iter().map(|s| s.index).collect();
    let header = cia::build_header(cert.len() as u64, ticket.len() as u64, tmd.raw.len() as u64, meta_size, content_size, &indices);

    let pad = |out: &mut W, len: u64| write_zeros(out, align(len, 0x40) - len);
    out.write_all(&header)?;
    pad(out, header.len() as u64)?;
    out.write_all(cert)?;
    pad(out, cert.len() as u64)?;
    out.write_all(&ticket)?;
    pad(out, ticket.len() as u64)?;
    let tmd_off = out.stream_position()?;
    out.write_all(&tmd.raw)?;
    pad(out, tmd.raw.len() as u64)?;
    for (i, s) in srcs.iter().enumerate() {
        let opts = NcchOptions { decrypt, sd_flag: (s.index == 0).then_some(true) };
        let mut r = s.open(f);
        tmd.chunks[i].hash = process_content(&mut *r, s.size, out, ks, opts, progress)?;
    }
    pad(out, content_size)?;
    if let Some(icon) = icon {
        let mut meta = vec![0u8; 0x3AC0];
        meta[..0x180].copy_from_slice(&deps);
        meta[0x300..0x304].copy_from_slice(&2u32.to_le_bytes());
        meta[0x400..].copy_from_slice(&icon[..0x36C0]);
        out.write_all(&meta)?;
    }
    tmd.update();
    out.seek(SeekFrom::Start(tmd_off))?;
    out.write_all(&tmd.raw)?;
    out.seek(SeekFrom::End(0))?;
    Ok(())
}

fn build_cci<W: Write + Seek>(f: &mut dyn ReadSeek, srcs: &[Source], version: u16, decrypt: bool, ks: &KeyStore, out: &mut W, progress: &mut Progress) -> Result<()> {
    if !srcs.iter().any(|s| s.index == 0) {
        return Err(Error::Invalid("input", "no main content (index 0)".into()));
    }
    progress.set_total(srcs.iter().map(|s| s.size).sum());
    write_zeros(out, FIRST_PARTITION_OFFSET)?;
    let mut parts = Vec::new();
    let mut pos = FIRST_PARTITION_OFFSET;
    let mut ncch0 = Vec::new();
    for s in srcs {
        let mut r = s.open(f);
        let head = read_at(&mut *r, 0, 0x200)?;
        let h = NcchHeader::parse(&head).map_err(|_| Error::Unsupported("non-NCCH content in CCI".into()))?;
        let opts = NcchOptions { decrypt, sd_flag: (s.index == 0).then_some(false) };
        let p = ncch::process(&mut *r, s.size, out, ks, opts, progress)?;
        if s.index == 0 { ncch0 = p.header; }
        parts.push((s.index as usize, pos, s.size, h.partition_id));
        let padded = align(s.size, MEDIA_UNIT);
        write_zeros(out, padded - s.size)?;
        pos += padded;
    }
    let tid = NcchHeader::parse(&ncch0)?.program_id;
    let header = ncsd::build_header(tid, &parts, &ncch0, version);
    out.seek(SeekFrom::Start(0))?;
    out.write_all(&header)?;
    out.seek(SeekFrom::End(0))?;
    Ok(())
}
