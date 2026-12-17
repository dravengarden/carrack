//! Encrypts one bundle into a sink and proves the stored file by reading it.

use crate::run::Deadline;
use crate::sink::{RemoteFile, Sink, SinkError, SinkResult};
use crate::store::VerifiedUpload;
use carrack_backup_pack::{
    ArchiveMasterKey, CARRENC1_FRAME_PLAINTEXT_BYTES_USIZE, CARRENC1_HEADER_BYTES_USIZE,
    CarrencExternalEncryptSession, CarrencFrameDecryptor, CarrencHeader, VerifiedSourceSeal,
    WorkerSha256,
};
use carrack_cf_data_plane::carrenc1_webcrypto::{
    CarrencFrameCipher as _, WebCryptoCarrencCipher, WebCryptoCarrencDecryptor,
};
use futures_util::TryStreamExt as _;

/// Bundle plaintext in memory with its frame hashes.
pub struct Plaintext {
    pub bytes: Vec<u8>,
    pub seal: VerifiedSourceSeal,
}

/// A stored bundle and the plaintext it must contain.
pub struct StoredBundle<'a> {
    pub file: RemoteFile<'a>,
    pub plaintext_sha256: &'a str,
    pub plaintext_bytes: u64,
}

fn damaged(code: &str) -> SinkError {
    SinkError::Damaged(code.to_owned())
}

fn local(error: impl std::fmt::Display) -> SinkError {
    SinkError::Transient(error.to_string())
}

/// Encrypts a bundle into a new file and reads the file back. `known_sha256` is
/// the hash of an earlier verified copy.
pub async fn upload(
    sink: &Sink,
    key: &ArchiveMasterKey,
    name: String,
    plaintext: Plaintext,
    known_sha256: Option<&str>,
    deadline: Deadline,
) -> SinkResult<VerifiedUpload> {
    let Plaintext { bytes, seal } = plaintext;
    let plaintext_sha256 = seal.plaintext_sha256_hex().to_owned();
    let plaintext_bytes = seal.plaintext_total_bytes();
    let session = CarrencExternalEncryptSession::new(key, seal).map_err(local)?;
    let header = session.header().clone();
    let total = header.encoded_bytes().map_err(local)?;
    let cipher = WebCryptoCarrencCipher::import_from_session(&session)
        .await
        .map_err(|error| local(error.0))?;

    let mut upload = sink.create(&name, total, deadline).await?;
    let mut hash = WorkerSha256::new();
    hash.update(session.header_bytes());
    upload.write(session.header_bytes(), deadline).await?;
    let mut frames = bytes.chunks(CARRENC1_FRAME_PLAINTEXT_BYTES_USIZE);
    for index in 0..header.frame_count() {
        let frame = frames.next().unwrap_or(&[]);
        let spec = header.derive_frame_encrypt_spec(index).map_err(local)?;
        let encrypted = cipher
            .encrypt_frame(&spec, frame)
            .await
            .map_err(|error| local(error.0))?;
        hash.update(&encrypted);
        upload.write(&encrypted, deadline).await?;
    }
    let sha256 = hash.finalize();
    let ciphertext_sha256 = hex::encode(sha256);
    // Every copy of a bundle has the same bytes.
    if known_sha256.is_some_and(|known| known != ciphertext_sha256) {
        return Err(local("bundle_ciphertext_differs"));
    }
    let remote_id = upload.finish(sha256, deadline).await?;
    // Free the buffer before the file is read back.
    drop(bytes);

    let stored = StoredBundle {
        file: RemoteFile {
            id: &remote_id,
            name: &name,
            bytes: total,
            sha256,
        },
        plaintext_sha256: &plaintext_sha256,
        plaintext_bytes,
    };
    read_back(sink, key, &stored, deadline).await?;
    Ok(VerifiedUpload {
        ciphertext_sha256,
        ciphertext_bytes: total,
        remote_id,
        remote_name: name,
    })
}

/// Downloads the whole file, decrypts every frame and compares the result.
pub async fn read_back(
    sink: &Sink,
    key: &ArchiveMasterKey,
    stored: &StoredBundle<'_>,
    deadline: Deadline,
) -> SinkResult<()> {
    read(sink, key, stored, deadline, |_| {}).await
}

/// Reads a verified copy to make another one from it.
pub async fn fetch(
    sink: &Sink,
    key: &ArchiveMasterKey,
    stored: &StoredBundle<'_>,
    deadline: Deadline,
) -> SinkResult<Plaintext> {
    let mut bytes = Vec::with_capacity(usize::try_from(stored.plaintext_bytes).map_err(local)?);
    read(sink, key, stored, deadline, |frame| {
        bytes.extend_from_slice(frame);
    })
    .await?;
    let seal = VerifiedSourceSeal::from_in_memory_bytes(&bytes).map_err(local)?;
    Ok(Plaintext { bytes, seal })
}

async fn read(
    sink: &Sink,
    key: &ArchiveMasterKey,
    stored: &StoredBundle<'_>,
    deadline: Deadline,
    mut consume: impl FnMut(&[u8]),
) -> SinkResult<()> {
    let file = &stored.file;
    let expected_header = key
        .build_header(stored.plaintext_sha256, stored.plaintext_bytes)
        .map_err(local)?;
    let mut body = sink.read(file.id, deadline).await?;
    let mut pending: Vec<u8> = Vec::new();
    let mut decryptor: Option<WebCryptoCarrencDecryptor> = None;
    let mut hash = WorkerSha256::new();
    let (mut frame_index, mut received) = (0_u64, 0_u64);
    loop {
        let next = deadline
            .wait(body.try_next())
            .await
            .map_err(|_| local("download_interrupted"))?;
        let finished = next.is_none();
        if let Some(bytes) = next {
            received += bytes.len() as u64;
            if received > file.bytes {
                return Err(damaged("file_too_long"));
            }
            pending.extend_from_slice(&bytes);
        } else if received < file.bytes {
            // Either the connection broke or the file itself is shorter.
            sink.inspect(file, deadline).await?;
            return Err(local("download_interrupted"));
        }
        if decryptor.is_none() && pending.len() >= CARRENC1_HEADER_BYTES_USIZE {
            let mut bytes = [0_u8; CARRENC1_HEADER_BYTES_USIZE];
            bytes.copy_from_slice(&pending[..CARRENC1_HEADER_BYTES_USIZE]);
            let header = CarrencHeader::decode(&bytes)
                .ok()
                .filter(|header| *header == expected_header)
                .ok_or_else(|| damaged("bundle_header_differs"))?;
            let frame = CarrencFrameDecryptor::new(key, header)
                .map_err(|_| damaged("bundle_header_differs"))?;
            decryptor = Some(
                WebCryptoCarrencDecryptor::from_decryptor(&frame)
                    .await
                    .map_err(|error| local(error.0))?,
            );
            pending.drain(..CARRENC1_HEADER_BYTES_USIZE);
        }
        let Some(cipher) = decryptor.as_ref() else {
            continue;
        };
        while frame_index < expected_header.frame_count() {
            let length = expected_header
                .expected_frame_plaintext_bytes(frame_index)
                .map_err(local)?
                + 16;
            if pending.len() < length {
                break;
            }
            let plain = cipher
                .decrypt_frame(frame_index, &pending[..length])
                .await
                .map_err(|_| damaged("bundle_does_not_decrypt"))?;
            hash.update(&plain);
            consume(&plain);
            pending.drain(..length);
            frame_index += 1;
        }
        if finished {
            break;
        }
    }
    if frame_index != expected_header.frame_count()
        || !pending.is_empty()
        || hex::encode(hash.finalize()) != stored.plaintext_sha256
    {
        return Err(damaged("bundle_plaintext_differs"));
    }
    // The content is right. Check that the file is also where it belongs.
    sink.inspect(file, deadline).await
}
