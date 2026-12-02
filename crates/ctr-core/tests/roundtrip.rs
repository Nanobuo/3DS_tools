//! End-to-end tests on synthetic titles encrypted with random (fake) keys.
use ctr_core::cia::{Cia, TYPE_ENCRYPTED};
use ctr_core::crypto::{cbc_encrypt, scramble};
use ctr_core::ncch::{encrypt_in_place, NcchHeader};
use ctr_core::{convert, inspect, ConvertOptions, Error, Format, KeyStore, Target};
use sha2::{Digest, Sha256};
use std::path::Path;

const PID: u64 = 0x0004_0000_00AB_CD00;
const SEED: [u8; 16] = [0x5E; 16];

fn rng(seed: u32, n: usize) -> Vec<u8> {
    let mut x = seed.wrapping_mul(2654435761).max(1);
    (0..n).map(|_| { x ^= x << 13; x ^= x >> 17; x ^= x << 5; x as u8 }).collect()
}

fn keystore() -> KeyStore {
    let mut ks = KeyStore::new();
    let mut txt = String::new();
    for (name, s) in [("slot0x2CKeyX", 1), ("slot0x25KeyX", 2), ("slot0x18KeyX", 3), ("slot0x1BKeyX", 4), ("slot0x3DKeyX", 5), ("common0", 6)] {
        let k: String = rng(s, 16).iter().map(|b| format!("{b:02X}")).collect();
        txt.push_str(&format!("{name}={k}\n"));
    }
    ks.load_aes_keys_txt(&txt);
    ks.add_seed(PID, SEED);
    ks
}

fn smdh() -> Vec<u8> {
    let mut s = vec![0u8; 0x36C0];
    s[..4].copy_from_slice(b"SMDH");
    let title: Vec<u8> = "Test Game".encode_utf16().flat_map(|c| c.to_le_bytes()).collect();
    s[8 + 0x200..8 + 0x200 + title.len()].copy_from_slice(&title);
    s[0x2018] = 0x7F;
    s
}

/// A plaintext NCCH whose header advertises `method` crypto (and seed if `seed`).
fn plain_ncch(method: u8, seed: bool, exec: bool) -> Vec<u8> {
    let mut d = vec![0u8; 0x5600];
    d[0..16].copy_from_slice(&rng(9, 16));
    d[0x100..0x104].copy_from_slice(b"NCCH");
    d[0x104..0x108].copy_from_slice(&(0x5600u32 / 0x200).to_le_bytes());
    d[0x108..0x110].copy_from_slice(&PID.to_le_bytes());
    d[0x112..0x114].copy_from_slice(&2u16.to_le_bytes());
    d[0x118..0x120].copy_from_slice(&PID.to_le_bytes());
    d[0x150..0x15A].copy_from_slice(b"CTR-P-TEST");
    if exec {
        let mut exh = rng(11, 0x800);
        exh[0x0D] = 0;
        exh[0x0E..0x10].copy_from_slice(&3u16.to_le_bytes());
        exh[0x1C0..0x1C8].copy_from_slice(&0x80000u64.to_le_bytes());
        d[0x200..0xA00].copy_from_slice(&exh);
        let h = Sha256::digest(&d[0x200..0x600]);
        d[0x160..0x180].copy_from_slice(&h);
        d[0x180..0x184].copy_from_slice(&0x400u32.to_le_bytes());
    }
    d[0x188 + 3] = method;
    d[0x188 + 5] = if exec { 0x03 } else { 0x01 };
    d[0x188 + 7] = if seed { 0x20 } else { 0 };
    // ExeFS at 0xA00: header, .code (0x150 bytes), icon.
    let exefs = 0xA00usize;
    d[0x1A0..0x1A4].copy_from_slice(&(exefs as u32 / 0x200).to_le_bytes());
    d[0x1A4..0x1A8].copy_from_slice(&(0x3C00u32 / 0x200).to_le_bytes());
    d[0x1A8..0x1AC].copy_from_slice(&1u32.to_le_bytes());
    d[exefs..exefs + 5].copy_from_slice(b".code");
    d[exefs + 0x0C..exefs + 0x10].copy_from_slice(&0x150u32.to_le_bytes());
    d[exefs + 0x10..exefs + 0x14].copy_from_slice(b"icon");
    d[exefs + 0x18..exefs + 0x1C].copy_from_slice(&0x200u32.to_le_bytes());
    d[exefs + 0x1C..exefs + 0x20].copy_from_slice(&0x36C0u32.to_le_bytes());
    d[exefs + 0x200..exefs + 0x350].copy_from_slice(&rng(12, 0x150));
    d[exefs + 0x400..exefs + 0x400 + 0x36C0].copy_from_slice(&smdh());
    let h = Sha256::digest(&d[exefs..exefs + 0x200]);
    d[0x1C0..0x1E0].copy_from_slice(&h);
    // RomFS at 0x4600.
    d[0x1B0..0x1B4].copy_from_slice(&(0x4600u32 / 0x200).to_le_bytes());
    d[0x1B4..0x1B8].copy_from_slice(&(0x1000u32 / 0x200).to_le_bytes());
    d[0x1B8..0x1BC].copy_from_slice(&1u32.to_le_bytes());
    d[0x4600..0x5600].copy_from_slice(&rng(13, 0x1000));
    let h = Sha256::digest(&d[0x4600..0x4800]);
    d[0x1E0..0x200].copy_from_slice(&h);
    if seed {
        let mut s = Sha256::new();
        s.update(SEED);
        s.update(PID.to_le_bytes());
        let v = s.finalize();
        d[0x114..0x118].copy_from_slice(&v[..4]);
    }
    d
}

fn decrypted_form(plain: &[u8]) -> Vec<u8> {
    let mut d = plain.to_vec();
    d[0x18B] = 0;
    d[0x18F] = (d[0x18F] & !0x21) | 0x04;
    d
}

fn opts(target: Target, decrypt: bool) -> ConvertOptions { ConvertOptions { target, decrypt, compress: false } }
fn zopts(target: Target, decrypt: bool) -> ConvertOptions { ConvertOptions { target, decrypt, compress: true } }

fn run(input: &Path, output: &Path, o: ConvertOptions, ks: &KeyStore) -> ctr_core::Result<()> {
    convert(input, output, o, ks, &mut ctr_core::Progress::none())
}

#[test]
fn decrypt_ncch_all_methods() {
    let ks = keystore();
    let dir = tempfile::tempdir().unwrap();
    for (method, seed) in [(0, false), (1, false), (0x0A, false), (0x0B, true), (0, true)] {
        let plain = plain_ncch(method, seed, true);
        let mut enc = plain.clone();
        encrypt_in_place(&mut enc, &ks).unwrap();
        assert_ne!(enc[0x200..0x300], plain[0x200..0x300]);
        let inp = dir.path().join("game.cxi");
        let out = dir.path().join("game.dec.cxi");
        std::fs::write(&inp, &enc).unwrap();
        run(&inp, &out, opts(Target::Same, true), &ks).unwrap();
        assert_eq!(std::fs::read(&out).unwrap(), decrypted_form(&plain), "method {method:#x} seed {seed}");
    }
}

#[test]
fn wrong_key_or_missing_seed_is_detected() {
    let ks = keystore();
    let dir = tempfile::tempdir().unwrap();
    let mut enc = plain_ncch(1, false, true);
    encrypt_in_place(&mut enc, &ks).unwrap();
    let inp = dir.path().join("g.cxi");
    std::fs::write(&inp, &enc).unwrap();
    let mut bad = keystore();
    bad.set_key_x(0x25, [0xEE; 16]);
    let e = run(&inp, &dir.path().join("o.cxi"), opts(Target::Same, true), &bad).unwrap_err();
    assert!(matches!(e, Error::Verification(_)), "{e}");
    assert!(!dir.path().join("o.part").exists());

    let mut enc = plain_ncch(0, true, true);
    encrypt_in_place(&mut enc, &ks).unwrap();
    std::fs::write(&inp, &enc).unwrap();
    let mut noseed = KeyStore::new();
    noseed.set_key_x(0x2C, ks.clone().ncch_key(0x2C, &[0; 16]).map(|_| rng(1, 16).try_into().unwrap()).unwrap());
    let e = run(&inp, &dir.path().join("o.cxi"), opts(Target::Same, true), &noseed).unwrap_err();
    assert!(matches!(e, Error::MissingSeed(PID)), "{e}");
}

#[test]
fn cci_cia_roundtrip_and_info() {
    let ks = keystore();
    let dir = tempfile::tempdir().unwrap();
    let plain = plain_ncch(0x0A, false, true);
    let mut enc = plain.clone();
    encrypt_in_place(&mut enc, &ks).unwrap();
    let cxi = dir.path().join("g.cxi");
    std::fs::write(&cxi, &enc).unwrap();

    // CXI -> encrypted CCI
    let cci = dir.path().join("g.cci");
    run(&cxi, &cci, opts(Target::Cci, false), &ks).unwrap();
    let info = inspect(&cci, &ks).unwrap();
    assert_eq!(info.format, Format::Cci);
    assert_eq!(info.title_id, "0004000000ABCD00");
    assert!(info.encrypted && info.missing.is_empty());
    assert_eq!(info.smdh.as_ref().unwrap().titles[0].short, "Test Game");
    assert!(info.smdh.as_ref().unwrap().icon.as_ref().unwrap().starts_with("data:image/png;base64,"));
    assert_eq!(info.version, Some(3));

    // Decrypt CCI in place format
    let dcci = dir.path().join("g.dec.cci");
    run(&cci, &dcci, opts(Target::Same, true), &ks).unwrap();
    let d = std::fs::read(&dcci).unwrap();
    assert_eq!(&d[0x4000..0x4000 + 0x5600], &decrypted_form(&plain)[..]);

    // Encrypted CCI -> decrypted CIA (SD flag set)
    let cia = dir.path().join("g.cia");
    run(&cci, &cia, opts(Target::Cia, true), &ks).unwrap();
    let info = inspect(&cia, &ks).unwrap();
    assert_eq!(info.format, Format::Cia);
    assert!(!info.encrypted);
    assert_eq!(info.smdh.as_ref().unwrap().titles[0].short, "Test Game");
    let mut f = std::fs::File::open(&cia).unwrap();
    let parsed = Cia::parse(&mut f).unwrap();
    let c = &parsed.contents[0];
    let data = std::fs::read(&cia).unwrap();
    let content = &data[c.offset as usize..(c.offset + c.chunk.size) as usize];
    assert_eq!(Sha256::digest(content).as_slice(), c.chunk.hash);
    assert_eq!(content[0x20D] & 2, 2);
    assert_eq!(NcchHeader::parse(content).unwrap().exheader_hash, Sha256::digest(&content[0x200..0x600]).as_slice());

    // Encrypted CCI -> encrypted CIA keeps NCCH crypto but patches the ExHeader
    let ecia = dir.path().join("g.enc.cia");
    run(&cci, &ecia, opts(Target::Cia, false), &ks).unwrap();
    let info = inspect(&ecia, &ks).unwrap();
    assert!(info.encrypted && info.version == Some(0));
    // ...and it can be decrypted afterwards to the same bytes as the direct path.
    let dcia = dir.path().join("g.dec.cia");
    run(&ecia, &dcia, opts(Target::Same, true), &ks).unwrap();
    assert_eq!(std::fs::read(&dcia).unwrap(), data);

    // CIA -> CCI clears the SD flag again
    let back = dir.path().join("back.cci");
    run(&cia, &back, opts(Target::Cci, false), &ks).unwrap();
    let b = std::fs::read(&back).unwrap();
    assert_eq!(&b[0x4000..0x4000 + 0x5600], &decrypted_form(&plain)[..]);
    let info = inspect(&back, &ks).unwrap();
    assert_eq!(info.title_id, "0004000000ABCD00");
}

#[test]
fn decrypt_title_key_encrypted_cia() {
    let ks = keystore();
    let dir = tempfile::tempdir().unwrap();
    let plain = plain_ncch(0, false, true);
    let mut enc = plain.clone();
    encrypt_in_place(&mut enc, &ks).unwrap();
    let cxi = dir.path().join("g.cxi");
    std::fs::write(&cxi, &enc).unwrap();
    let cia = dir.path().join("g.cia");
    run(&cxi, &cia, opts(Target::Cia, false), &ks).unwrap();

    // Re-encrypt the content with a title key, as eShop CIAs are.
    let mut data = std::fs::read(&cia).unwrap();
    let parsed = Cia::parse(&mut std::fs::File::open(&cia).unwrap()).unwrap();
    let title_key = [0x42u8; 16];
    let c = &parsed.contents[0];
    let (s, e) = (c.offset as usize, (c.offset + c.chunk.size) as usize);
    cbc_encrypt(&title_key, &Cia::iv(0), &mut data[s..e]);
    let common = scramble(&rng(5, 16).try_into().unwrap(), &rng(6, 16).try_into().unwrap());
    let mut etk = title_key;
    let mut iv = [0u8; 16];
    iv[..8].copy_from_slice(&PID.to_be_bytes());
    cbc_encrypt(&common, &iv, &mut etk);
    let t = parsed.ticket_off as usize + 0x140;
    data[t + 0x7F..t + 0x8F].copy_from_slice(&etk);
    let chunk_type = parsed.tmd_off as usize + 0x140 + 0xC4 + 0x900 + 6;
    data[chunk_type + 1] |= TYPE_ENCRYPTED as u8;
    let ecia = dir.path().join("e.cia");
    std::fs::write(&ecia, &data).unwrap();

    let info = inspect(&ecia, &ks).unwrap();
    assert!(info.contents[0].cia_encrypted && info.missing.is_empty());
    assert!(!inspect(&ecia, &KeyStore::new()).unwrap().missing.is_empty());

    let out = dir.path().join("d.cia");
    run(&ecia, &out, opts(Target::Same, true), &ks).unwrap();
    let d = std::fs::read(&out).unwrap();
    let p = Cia::parse(&mut std::fs::File::open(&out).unwrap()).unwrap();
    let c = &p.contents[0];
    assert_eq!(c.chunk.kind & TYPE_ENCRYPTED, 0);
    let content = &d[c.offset as usize..(c.offset + c.chunk.size) as usize];
    assert_eq!(Sha256::digest(content).as_slice(), c.chunk.hash);
    let mut expected = decrypted_form(&plain);
    expected[0x20D] |= 2;
    let h = Sha256::digest(&expected[0x200..0x600]);
    expected[0x160..0x180].copy_from_slice(&h);
    assert_eq!(content, &expected[..]);
}

#[test]
fn z3ds_compression_pipeline() {
    let ks = keystore();
    let dir = tempfile::tempdir().unwrap();
    let plain = plain_ncch(0x01, false, true);
    let mut enc = plain.clone();
    encrypt_in_place(&mut enc, &ks).unwrap();
    let cxi = dir.path().join("g.cxi");
    std::fs::write(&cxi, &enc).unwrap();
    let cci = dir.path().join("g.cci");
    run(&cxi, &cci, opts(Target::Cci, false), &ks).unwrap();
    let cci_bytes = std::fs::read(&cci).unwrap();

    // Compress only: header, magic, metadata.
    let zcci = dir.path().join("g.zcci");
    run(&cci, &zcci, zopts(Target::Same, false), &ks).unwrap();
    let z = std::fs::read(&zcci).unwrap();
    assert_eq!(&z[0..8], b"Z3DSNCSD");
    let mut r = ctr_core::z3ds::Reader::new(std::io::Cursor::new(z)).unwrap();
    let meta = r.metadata().unwrap();
    let names: Vec<_> = meta.iter().map(|m| m.0.as_str()).collect();
    assert!(names.contains(&"compressor") && names.contains(&"titleinfo") && names.contains(&"maxframesize"));
    let ti = &meta.iter().find(|m| m.0 == "titleinfo").unwrap().1;
    assert_eq!(u64::from_le_bytes(ti[0..8].try_into().unwrap()), PID);

    // Inspect sees through the compression.
    let info = inspect(&zcci, &ks).unwrap();
    assert!(info.compressed && info.format == Format::Cci && info.uncompressed_size == cci_bytes.len() as u64);
    assert_eq!(info.smdh.as_ref().unwrap().titles[0].short, "Test Game");

    // Decompress only gives the original bytes back.
    let back = dir.path().join("back.cci");
    run(&zcci, &back, opts(Target::Same, false), &ks).unwrap();
    assert_eq!(std::fs::read(&back).unwrap(), cci_bytes);

    // Compressed + encrypted CCI -> decrypted, compressed CIA.
    let zcia = dir.path().join("g.zcia");
    run(&zcci, &zcia, zopts(Target::Cia, true), &ks).unwrap();
    assert!(!dir.path().join("g.part.raw").exists());
    let info = inspect(&zcia, &ks).unwrap();
    assert!(info.compressed && info.format == Format::Cia && !info.encrypted);
    let mut r = ctr_core::z3ds::Reader::new(std::fs::File::open(&zcia).unwrap()).unwrap();
    assert_eq!(&r.header.underlying, b"CIA\0");
    assert!(r.metadata().unwrap().iter().any(|m| m.0 == "smdh" && m.1.len() == 0x36C0));

    // Same result as converting without compression, then decompressing.
    let cia = dir.path().join("g.cia");
    run(&cci, &cia, opts(Target::Cia, true), &ks).unwrap();
    let plain_cia = dir.path().join("plain.cia");
    run(&zcia, &plain_cia, opts(Target::Same, false), &ks).unwrap();
    assert_eq!(std::fs::read(&plain_cia).unwrap(), std::fs::read(&cia).unwrap());

    // Nothing to do.
    assert!(run(&zcci, &dir.path().join("x.zcci"), zopts(Target::Same, false), &ks).is_err());
}
