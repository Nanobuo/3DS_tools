//! Cross-check our Z3DS stream against the reference zstd "seekable format" library,
//! which Azahar uses.
#![cfg(target_os = "linux")]
use ctr_core::z3ds::{compress, Reader, FRAME_SIZE};
use ctr_core::Progress;
use std::io::{Cursor, Read, Seek, SeekFrom};
use zstd_seekable::{Seekable, SeekableCStream};

fn sample(n: usize) -> Vec<u8> {
    let mut x = 0x1234_5678u32;
    (0..n).map(|i| { x ^= x << 13; x ^= x >> 17; x ^= x << 5; if i % 3 == 0 { x as u8 } else { (i / 97) as u8 } }).collect()
}

#[test]
fn reference_library_reads_our_output() {
    let data = sample(1_500_000);
    let mut out = Cursor::new(Vec::new());
    compress(&mut Cursor::new(&data), data.len() as u64, &mut out, *b"NCCH", FRAME_SIZE, &[("compressor", b"x".to_vec())], &mut Progress::none()).unwrap();
    let file = out.into_inner();
    let mut r = Reader::new(Cursor::new(file.clone())).unwrap();
    let start = (r.header.header_size + r.header.metadata_size) as usize;
    let stream = &file[start..start + r.header.compressed_size as usize];
    let mut s = Seekable::init_buf(stream).unwrap();
    assert_eq!(s.get_num_frames(), data.len().div_ceil(FRAME_SIZE));
    let mut got = vec![0u8; 5000];
    let n = s.decompress(&mut got, 700_000).unwrap();
    assert_eq!(&got[..n], &data[700_000..700_000 + n]);
    let mut all = Vec::new();
    r.read_to_end(&mut all).unwrap();
    assert_eq!(all, data);
}

#[test]
fn we_read_reference_library_output() {
    let data = sample(900_000);
    let mut c = SeekableCStream::new(3, 100_000).unwrap();
    let mut stream = Vec::new();
    let mut buf = vec![0u8; 1 << 20];
    let mut pos = 0;
    while pos < data.len() {
        let (o, i) = c.compress(&mut buf, &data[pos..]).unwrap();
        stream.extend_from_slice(&buf[..o]);
        pos += i;
    }
    loop {
        let o = c.end_stream(&mut buf).unwrap();
        stream.extend_from_slice(&buf[..o]);
        if o == 0 { break; }
    }
    // Wrap in a Z3DS header (no metadata).
    let mut file = vec![0u8; 0x20];
    file[0..4].copy_from_slice(b"Z3DS");
    file[4..8].copy_from_slice(b"CIA\0");
    file[8] = 1;
    file[10] = 0x20;
    file[16..24].copy_from_slice(&(stream.len() as u64).to_le_bytes());
    file[24..32].copy_from_slice(&(data.len() as u64).to_le_bytes());
    file.extend_from_slice(&stream);
    let mut r = Reader::new(Cursor::new(file)).unwrap();
    r.seek(SeekFrom::Start(123_456)).unwrap();
    let mut got = vec![0u8; 300_000];
    r.read_exact(&mut got).unwrap();
    assert_eq!(got, &data[123_456..423_456]);
}
