//! Core library for reading, decrypting and converting Nintendo 3DS title formats
//! (CCI/.3ds, CIA, CXI/CFA).

pub mod cia;
pub mod convert;
pub mod crypto;
pub mod error;
pub mod info;
pub mod keys;
pub mod ncch;
pub mod ncsd;
pub mod smdh;
pub mod util;
pub mod z3ds;

pub use convert::{convert, ConvertOptions, Target};
pub use error::{Error, Result};
pub use info::{inspect, Format, GameInfo};
pub use keys::{KeyStatus, KeyStore};

/// Progress reporting with cancellation. The callback receives `(done, total)` in bytes and
/// returns `false` to cancel.
pub struct Progress<'a> {
    done: u64,
    total: u64,
    phase: u64,
    phases: u64,
    cb: Option<&'a mut dyn FnMut(u64, u64) -> bool>,
}

impl<'a> Progress<'a> {
    pub fn new(cb: &'a mut dyn FnMut(u64, u64) -> bool) -> Self { Self { done: 0, total: 0, phase: 0, phases: 1, cb: Some(cb) } }
    pub fn none() -> Self { Self { done: 0, total: 0, phase: 0, phases: 1, cb: None } }
    pub fn set_total(&mut self, total: u64) { self.total = total; }
    /// Split the work into `n` phases of similar size, reported as one bar.
    pub(crate) fn set_phases(&mut self, n: u64) { self.phases = n.max(1); }
    pub(crate) fn next_phase(&mut self) {
        self.phase = (self.phase + 1).min(self.phases - 1);
        self.done = 0;
    }
    pub fn advance(&mut self, n: u64) -> Result<()> {
        self.done += n;
        if let Some(cb) = self.cb.as_mut() {
            let (d, t) = (self.phase * self.total + self.done, self.total * self.phases);
            if !cb(d, t) { return Err(Error::Cancelled); }
        }
        Ok(())
    }
}
