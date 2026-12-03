//! AES helpers and the 3DS hardware key scrambler.
use aes::Aes128;
use cipher::{BlockDecryptMut, BlockEncryptMut, KeyIvInit, StreamCipher, StreamCipherSeek};
use std::io::{self, Read, Seek, SeekFrom};

pub type Key = [u8; 16];

const SCRAMBLER_C: u128 = 0x1FF9E9AAC5FE0408024591DC5D52768A;

/// 3DS AES engine key generator: NormalKey = ROL((ROL(KeyX, 2) ^ KeyY) + C, 87).
pub fn scramble(key_x: &Key, key_y: &Key) -> Key {
    let x = u128::from_be_bytes(*key_x);
    let y = u128::from_be_bytes(*key_y);
    (x.rotate_left(2) ^ y).wrapping_add(SCRAMBLER_C).rotate_left(87).to_be_bytes()
}

/// XOR `data` with the AES-CTR keystream, where `data` begins `offset` bytes after the
/// position whose counter is `ctr`.
pub fn ctr_xor(key: &Key, ctr: u128, offset: u64, data: &mut [u8]) {
    let mut c = ctr::Ctr128BE::<Aes128>::new(key.into(), &ctr.to_be_bytes().into());
    c.seek(offset);
    c.apply_keystream(data);
}

pub fn cbc_decrypt(key: &Key, iv: &[u8; 16], data: &mut [u8]) {
    assert!(data.len().is_multiple_of(16));
    let mut d = cbc::Decryptor::<Aes128>::new(key.into(), iv.into());
    for block in data.as_chunks_mut::<16>().0 {
        d.decrypt_block_mut(block.into());
    }
}

pub fn cbc_encrypt(key: &Key, iv: &[u8; 16], data: &mut [u8]) {
    assert!(data.len().is_multiple_of(16));
    let mut e = cbc::Encryptor::<Aes128>::new(key.into(), iv.into());
    for block in data.as_chunks_mut::<16>().0 {
        e.encrypt_block_mut(block.into());
    }
}

/// Random-access reader that removes an AES-CBC layer (used for CIA contents).
pub struct CbcReader<R> {
    inner: R,
    key: Key,
    iv: [u8; 16],
    len: u64,
    pos: u64,
}

impl<R: Read + Seek> CbcReader<R> {
    pub fn new(inner: R, key: Key, iv: [u8; 16], len: u64) -> Self {
        Self { inner, key, iv, len, pos: 0 }
    }
}

impl<R: Read + Seek> Read for CbcReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.pos >= self.len || buf.is_empty() { return Ok(0); }
        let want = (buf.len() as u64).min(self.len - self.pos);
        let start = self.pos & !15;
        let end = (self.pos + want).div_ceil(16) * 16;
        let end = end.min(self.len.div_ceil(16) * 16);
        let iv = if start == 0 {
            self.iv
        } else {
            let mut iv = [0u8; 16];
            self.inner.seek(SeekFrom::Start(start - 16))?;
            self.inner.read_exact(&mut iv)?;
            iv
        };
        let mut tmp = vec![0u8; (end - start) as usize];
        self.inner.seek(SeekFrom::Start(start))?;
        self.inner.read_exact(&mut tmp)?;
        cbc_decrypt(&self.key, &iv, &mut tmp);
        let skip = (self.pos - start) as usize;
        let n = want as usize;
        buf[..n].copy_from_slice(&tmp[skip..skip + n]);
        self.pos += n as u64;
        Ok(n)
    }
}

impl<R: Read + Seek> Seek for CbcReader<R> {
    fn seek(&mut self, p: SeekFrom) -> io::Result<u64> {
        let np = match p {
            SeekFrom::Start(o) => o as i64,
            SeekFrom::End(o) => self.len as i64 + o,
            SeekFrom::Current(o) => self.pos as i64 + o,
        };
        if np < 0 { return Err(io::Error::new(io::ErrorKind::InvalidInput, "negative seek")); }
        self.pos = np as u64;
        Ok(self.pos)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn scrambler_is_deterministic_and_mixes() {
        let a = scramble(&[1; 16], &[2; 16]);
        assert_eq!(a, scramble(&[1; 16], &[2; 16]));
        assert_ne!(a, scramble(&[1; 16], &[3; 16]));
    }
    #[test]
    fn ctr_seek_matches_linear() {
        let key = [7u8; 16];
        let mut full = vec![0u8; 100];
        ctr_xor(&key, 42, 0, &mut full);
        let mut part = vec![0u8; 37];
        ctr_xor(&key, 42, 63, &mut part);
        assert_eq!(&full[63..], &part[..]);
    }
    #[test]
    fn cbc_reader_random_access() {
        let key = [3u8; 16];
        let iv = [9u8; 16];
        let plain: Vec<u8> = (0..256u32).map(|i| i as u8).collect();
        let mut enc = plain.clone();
        cbc_encrypt(&key, &iv, &mut enc);
        let mut r = CbcReader::new(std::io::Cursor::new(enc), key, iv, 256);
        r.seek(SeekFrom::Start(37)).unwrap();
        let mut b = [0u8; 50];
        r.read_exact(&mut b).unwrap();
        assert_eq!(&b[..], &plain[37..87]);
    }
}
