//! Bounded decoding shared by the Worker seal and native restore.

use crate::PackError;
use zstd::stream::raw::{DParameter, Decoder, Operation as _};

/// Maximum zstd history window (2 MiB) for a CARRPKV2 v3 member.
pub const ZSTD_MEMBER_WINDOW_LOG: u32 = 21;
const ZSTD_MAGIC: [u8; 4] = [0x28, 0xb5, 0x2f, 0xfd];

pub(crate) struct MemberDecoder {
    decoder: Decoder<'static>,
    buffer: Box<[u8]>,
    magic: [u8; 4],
    magic_bytes: usize,
    remaining: u64,
    ended: bool,
}

impl MemberDecoder {
    pub(crate) fn new() -> Result<Self, PackError> {
        let mut decoder = Decoder::new().map_err(|error| decode_error(&error))?;
        decoder
            .set_parameter(DParameter::WindowLogMax(ZSTD_MEMBER_WINDOW_LOG))
            .map_err(|error| decode_error(&error))?;
        Ok(Self {
            decoder,
            buffer: vec![0; 128 * 1024].into_boxed_slice(),
            magic: [0; 4],
            magic_bytes: 0,
            remaining: 0,
            ended: false,
        })
    }

    pub(crate) fn start(&mut self, length: u64) -> Result<(), PackError> {
        self.decoder
            .reinit()
            .map_err(|error| decode_error(&error))?;
        self.remaining = length;
        self.magic_bytes = 0;
        self.ended = false;
        Ok(())
    }

    pub(crate) fn push(
        &mut self,
        mut bytes: &[u8],
        mut plaintext: impl FnMut(&[u8]) -> Result<(), PackError>,
    ) -> Result<(), PackError> {
        if self.magic_bytes < self.magic.len() {
            let take = bytes.len().min(self.magic.len() - self.magic_bytes);
            self.magic[self.magic_bytes..self.magic_bytes + take].copy_from_slice(&bytes[..take]);
            self.magic_bytes += take;
            if self.magic_bytes < self.magic.len() {
                return Ok(());
            }
            let magic = self.magic;
            if magic != ZSTD_MAGIC {
                return Err(PackError::Corrupt(
                    "member must start with a zstd frame".to_owned(),
                ));
            }
            self.decode(&magic, &mut plaintext)?;
            bytes = &bytes[take..];
        }
        if !bytes.is_empty() {
            self.decode(bytes, &mut plaintext)?;
        }
        Ok(())
    }

    fn decode(
        &mut self,
        mut bytes: &[u8],
        plaintext: &mut impl FnMut(&[u8]) -> Result<(), PackError>,
    ) -> Result<(), PackError> {
        loop {
            if self.ended {
                return Err(PackError::Corrupt(
                    "bytes follow the end of the member frame".to_owned(),
                ));
            }
            let status = self
                .decoder
                .run_on_buffers(bytes, &mut self.buffer)
                .map_err(|error| decode_error(&error))?;
            bytes = &bytes[status.bytes_read..];
            self.remaining = self
                .remaining
                .checked_sub(status.bytes_written as u64)
                .ok_or_else(|| {
                    PackError::Corrupt("zstd output exceeds the member length".to_owned())
                })?;
            if status.bytes_written != 0 {
                plaintext(&self.buffer[..status.bytes_written])?;
            }
            self.ended = status.remaining == 0;
            if self.ended && !bytes.is_empty() {
                return Err(PackError::Corrupt(
                    "bytes follow the end of the member frame".to_owned(),
                ));
            }
            if self.ended || (bytes.is_empty() && status.bytes_written < self.buffer.len()) {
                return Ok(());
            }
            if status.bytes_read == 0 && status.bytes_written == 0 {
                return Err(PackError::Corrupt(
                    "zstd decoder made no progress".to_owned(),
                ));
            }
        }
    }

    pub(crate) fn finish(&self) -> Result<(), PackError> {
        if !self.ended || self.remaining != 0 {
            return Err(PackError::Corrupt(
                "incomplete zstd frame or decoded member".to_owned(),
            ));
        }
        Ok(())
    }
}

fn decode_error(error: &std::io::Error) -> PackError {
    PackError::Corrupt(format!("invalid zstd member: {error}"))
}
