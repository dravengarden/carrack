#!/usr/bin/env node
// Pure WebCrypto (crypto.subtle) CARRENC1 (aead-framed/v1) conformance verifier.
// Uses the exact same WebCrypto primitives (HKDF, HMAC, AES-GCM, SHA-256)
// available in Cloudflare Workers & Durable Objects, asserting bit-for-bit
// parity against contracts/backup/carrenc1-golden-vectors-v1.json.

import assert from "node:assert/strict";
import { webcrypto } from "node:crypto";
import { readFileSync } from "node:fs";
import { resolve, dirname } from "node:path";
import { fileURLToPath } from "node:url";

const subtle = globalThis.crypto?.subtle ?? webcrypto.subtle;
const enc = new TextEncoder();

const CARRENC1_MAGIC = enc.encode("CARRENC1");
const CARRENC1_VERSION = 1;
const CARRENC1_CIPHER_AES_256_GCM = 1;
const CARRENC1_HEADER_BYTES = 64;
const CARRENC1_TAG_BYTES = 16;
const CARRENC1_FRAME_PLAINTEXT_BYTES = 1_048_560;
const CARRENC1_FRAME_CIPHERTEXT_BYTES = 1_048_576;

function hexToBytes(hex) {
  assert.equal(hex.length % 2, 0, "hex must have even length");
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i += 1) {
    out[i] = Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

function bytesToHex(bytes) {
  return Buffer.from(bytes).toString("hex");
}

function concatBytes(...parts) {
  const total = parts.reduce((acc, p) => acc + p.length, 0);
  const out = new Uint8Array(total);
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.length;
  }
  return out;
}

async function sha256(bytes) {
  return new Uint8Array(await subtle.digest("SHA-256", bytes));
}

async function hkdfSha256_32(ikm, salt, info) {
  const baseKey = await subtle.importKey("raw", ikm, "HKDF", false, [
    "deriveBits",
  ]);
  const bits = await subtle.deriveBits(
    {
      name: "HKDF",
      hash: "SHA-256",
      salt: salt.length === 0 ? new Uint8Array(32) : salt,
      info,
    },
    baseKey,
    256,
  );
  return new Uint8Array(bits);
}

async function hmacSha256(keyBytes, message) {
  const key = await subtle.importKey(
    "raw",
    keyBytes,
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  return new Uint8Array(await subtle.sign("HMAC", key, message));
}

function u64Le(n) {
  const buf = new ArrayBuffer(8);
  new DataView(buf).setBigUint64(0, BigInt(n), true);
  return new Uint8Array(buf);
}

function u64Be(n) {
  const buf = new ArrayBuffer(8);
  new DataView(buf).setBigUint64(0, BigInt(n), false);
  return new Uint8Array(buf);
}

async function deriveKeyId(masterKey) {
  const digest = await sha256(
    concatBytes(enc.encode("carrack-key-id/v1"), masterKey),
  );
  return digest.slice(0, 8);
}

async function deriveSalt(masterKey, plaintextSha256Raw, plaintextLen) {
  const kSalt = await hkdfSha256_32(
    masterKey,
    new Uint8Array(0),
    enc.encode("carrack-k-salt/v1"),
  );
  const tag = await hmacSha256(
    kSalt,
    concatBytes(
      enc.encode("carrack-salt/v1"),
      plaintextSha256Raw,
      u64Le(plaintextLen),
    ),
  );
  return tag.slice(0, 16);
}

async function deriveOpaqueName(masterKey, objectKind, plaintextSha256Raw) {
  const kName = await hkdfSha256_32(
    masterKey,
    new Uint8Array(0),
    enc.encode("carrack-k-name/v1"),
  );
  const tag = await hmacSha256(
    kName,
    concatBytes(
      enc.encode("carrack-name/v1"),
      new Uint8Array([0]),
      enc.encode(objectKind),
      new Uint8Array([0]),
      plaintextSha256Raw,
    ),
  );
  return bytesToHex(tag);
}

async function deriveDekKey(masterKey, salt) {
  const kEnc = await hkdfSha256_32(
    masterKey,
    new Uint8Array(0),
    enc.encode("carrack-k-enc/v1"),
  );
  const dekRaw = await hkdfSha256_32(kEnc, salt, enc.encode("carrack-enc/v1"));
  return subtle.importKey("raw", dekRaw, { name: "AES-GCM" }, false, [
    "encrypt",
    "decrypt",
  ]);
}

function encodeHeader(keyId, salt, plaintextLen) {
  const out = new Uint8Array(CARRENC1_HEADER_BYTES);
  out.set(CARRENC1_MAGIC, 0);
  const view = new DataView(out.buffer);
  view.setUint16(8, CARRENC1_VERSION, true);
  view.setUint16(10, CARRENC1_CIPHER_AES_256_GCM, true);
  view.setUint32(12, CARRENC1_FRAME_PLAINTEXT_BYTES, true);
  out.set(keyId, 16);
  out.set(salt, 24);
  view.setBigUint64(40, BigInt(plaintextLen), true);
  return out;
}

function frameNonce(frameIndex) {
  const iv = new Uint8Array(12);
  iv.set(u64Be(frameIndex), 4);
  return iv;
}

function frameAad(headerBytes, frameIndex, isFinal) {
  return concatBytes(
    headerBytes,
    u64Be(frameIndex),
    new Uint8Array([isFinal ? 1 : 0]),
  );
}

function frameCount(plaintextLen) {
  return plaintextLen === 0
    ? 1
    : Math.ceil(plaintextLen / CARRENC1_FRAME_PLAINTEXT_BYTES);
}

async function encryptCarrenc1(masterKey, plaintext) {
  const ptHash = await sha256(plaintext);
  const keyId = await deriveKeyId(masterKey);
  const salt = await deriveSalt(masterKey, ptHash, plaintext.length);
  const header = encodeHeader(keyId, salt, plaintext.length);
  const dek = await deriveDekKey(masterKey, salt);
  const totalFrames = frameCount(plaintext.length);
  const chunks = [header];
  for (let i = 0; i < totalFrames; i += 1) {
    const start = i * CARRENC1_FRAME_PLAINTEXT_BYTES;
    const end = Math.min(plaintext.length, start + CARRENC1_FRAME_PLAINTEXT_BYTES);
    const slice = plaintext.subarray(start, end);
    const isFinal = i + 1 === totalFrames;
    const ct = new Uint8Array(
      await subtle.encrypt(
        {
          name: "AES-GCM",
          iv: frameNonce(i),
          additionalData: frameAad(header, i, isFinal),
          tagLength: 128,
        },
        dek,
        slice,
      ),
    );
    chunks.push(ct);
  }
  return { keyId, salt, header, ciphertext: concatBytes(...chunks) };
}

function encodedBytes(plaintextTotal) {
  const frames = frameCount(plaintextTotal);
  return CARRENC1_HEADER_BYTES + plaintextTotal + frames * CARRENC1_TAG_BYTES;
}

function frameSpanForPlaintextRange(start, end, plaintextTotal) {
  if (
    !Number.isInteger(start) ||
    !Number.isInteger(end) ||
    start < 0 ||
    start >= end ||
    end > plaintextTotal
  ) {
    throw new RangeError(
      `invalid plaintext range [${start}, ${end}) for total ${plaintextTotal}`,
    );
  }
  const totalFrames = frameCount(plaintextTotal);
  const firstFrame = Math.floor(start / CARRENC1_FRAME_PLAINTEXT_BYTES);
  const lastFrame = Math.floor((end - 1) / CARRENC1_FRAME_PLAINTEXT_BYTES);
  const ciphertextOffset =
    CARRENC1_HEADER_BYTES + firstFrame * CARRENC1_FRAME_CIPHERTEXT_BYTES;
  const lastFrameEnd =
    lastFrame + 1 === totalFrames
      ? encodedBytes(plaintextTotal)
      : CARRENC1_HEADER_BYTES +
        (lastFrame + 1) * CARRENC1_FRAME_CIPHERTEXT_BYTES;
  return {
    firstFrame,
    lastFrame,
    ciphertextOffset,
    ciphertextLength: lastFrameEnd - ciphertextOffset,
    sliceOffset: start % CARRENC1_FRAME_PLAINTEXT_BYTES,
  };
}

async function decryptCarrenc1Range(
  masterKey,
  headerBytes,
  expectedPlaintextSha256Hex,
  expectedPlaintextTotalBytes,
  start,
  end,
  enclosingCiphertextFrames,
) {
  assert.equal(headerBytes.length, CARRENC1_HEADER_BYTES);
  const expectedKeyId = await deriveKeyId(masterKey);
  const expectedSalt = await deriveSalt(
    masterKey,
    hexToBytes(expectedPlaintextSha256Hex),
    expectedPlaintextTotalBytes,
  );
  const expectedHeader = encodeHeader(expectedKeyId, expectedSalt, expectedPlaintextTotalBytes);
  if (bytesToHex(headerBytes) !== bytesToHex(expectedHeader)) {
    throw new Error(
      "CARRENC1 header does not match expected plaintext digest, total length, or archive master key",
    );
  }
  const salt = expectedSalt;
  const plaintextTotal = expectedPlaintextTotalBytes;

  const span = frameSpanForPlaintextRange(start, end, plaintextTotal);
  if (enclosingCiphertextFrames.length !== span.ciphertextLength) {
    throw new Error(
      `enclosing ciphertext span length ${enclosingCiphertextFrames.length} != expected ${span.ciphertextLength}`,
    );
  }

  const totalFrames = frameCount(plaintextTotal);
  const dek = await deriveDekKey(masterKey, salt);

  const plainParts = [];
  let cursor = 0;
  for (let f = span.firstFrame; f <= span.lastFrame; f += 1) {
    const isFinal = f + 1 === totalFrames;
    const expectedPlainLen = isFinal
      ? plaintextTotal - f * CARRENC1_FRAME_PLAINTEXT_BYTES
      : CARRENC1_FRAME_PLAINTEXT_BYTES;
    const expectedCipherLen = expectedPlainLen + CARRENC1_TAG_BYTES;
    const frameCt = enclosingCiphertextFrames.subarray(
      cursor,
      cursor + expectedCipherLen,
    );
    if (frameCt.length !== expectedCipherLen) {
      throw new Error("truncated CARRENC1 frame inside enclosing range span");
    }
    const pt = new Uint8Array(
      await subtle.decrypt(
        {
          name: "AES-GCM",
          iv: frameNonce(f),
          additionalData: frameAad(headerBytes, f, isFinal),
          tagLength: 128,
        },
        dek,
        frameCt,
      ),
    );
    if (pt.length !== expectedPlainLen) {
      throw new Error("decrypted frame length disagrees with CARRENC1 header");
    }
    plainParts.push(pt);
    cursor += expectedCipherLen;
  }
  assert.equal(cursor, enclosingCiphertextFrames.length);
  const combined = concatBytes(...plainParts);
  const slice = combined.subarray(span.sliceOffset, span.sliceOffset + (end - start));
  assert.equal(slice.length, end - start);
  return slice;
}

function synthesizePlaintext(spec) {
  if (spec.kind === "hex") {
    return hexToBytes(spec.hex);
  }
  if (spec.kind === "lcg_u8") {
    const out = new Uint8Array(spec.length);
    let state = BigInt(spec.seed);
    for (let i = 0; i < out.length; i += 1) {
      state = (state * 6364136223846793005n + 1442695040888963407n) & ((1n << 64n) - 1n);
      out[i] = Number((state >> 56n) & 0xffn);
    }
    return out;
  }
  throw new Error(`unsupported plaintext generator: ${spec.kind}`);
}

async function main() {
  const here = dirname(fileURLToPath(import.meta.url));
  const vectorsPath = resolve(here, "../contracts/backup/carrenc1-golden-vectors-v1.json");
  const doc = JSON.parse(readFileSync(vectorsPath, "utf8"));
  assert.equal(doc.schema, "carrack-carrenc1-golden-vectors/v1");
  assert.equal(doc.codec, "aead-framed/v1");
  assert.equal(doc.frame_plaintext_bytes, CARRENC1_FRAME_PLAINTEXT_BYTES);
  assert.equal(doc.frame_ciphertext_bytes, CARRENC1_FRAME_CIPHERTEXT_BYTES);

  const masterKey = new Uint8Array(Buffer.from(doc.master_key_b64, "base64"));
  assert.equal(masterKey.length, 32);
  const derivedKeyIdHex = bytesToHex(await deriveKeyId(masterKey));
  assert.equal(derivedKeyIdHex, doc.expected_key_id_hex, "key_id mismatch");

  for (const vec of doc.vectors) {
    const plaintext = synthesizePlaintext(vec.plaintext);
    assert.equal(plaintext.length, vec.plaintext_bytes, `${vec.name}: plaintext length`);
    const ptSha = await sha256(plaintext);
    assert.equal(bytesToHex(ptSha), vec.plaintext_sha256, `${vec.name}: plaintext sha256`);

    const opaqueName = await deriveOpaqueName(masterKey, vec.object_kind, ptSha);
    assert.equal(opaqueName, vec.expected_opaque_name, `${vec.name}: opaque_name mismatch`);

    const { salt, header, ciphertext } = await encryptCarrenc1(masterKey, plaintext);
    assert.equal(bytesToHex(salt), vec.expected_salt_hex, `${vec.name}: salt mismatch`);
    assert.equal(bytesToHex(header), vec.expected_header_hex, `${vec.name}: header mismatch`);
    assert.equal(ciphertext.length, vec.expected_encoded_bytes, `${vec.name}: encoded length`);
    assert.equal(
      bytesToHex(await sha256(ciphertext)),
      vec.expected_cipher_sha256,
      `${vec.name}: cipher_sha256 mismatch`,
    );
    if (vec.expected_ciphertext_hex !== undefined) {
      assert.equal(
        bytesToHex(ciphertext),
        vec.expected_ciphertext_hex,
        `${vec.name}: exact ciphertext bytes mismatch`,
      );
    }

    // Verify full decryption and tamper rejection on the final byte.
    const dek = await deriveDekKey(masterKey, salt);
    const totalFrames = frameCount(plaintext.length);
    let offset = CARRENC1_HEADER_BYTES;
    const recovered = [];
    for (let i = 0; i < totalFrames; i += 1) {
      const isFinal = i + 1 === totalFrames;
      const end = isFinal ? ciphertext.length : offset + CARRENC1_FRAME_CIPHERTEXT_BYTES;
      const plainFrame = new Uint8Array(
        await subtle.decrypt(
          {
            name: "AES-GCM",
            iv: frameNonce(i),
            additionalData: frameAad(header, i, isFinal),
            tagLength: 128,
          },
          dek,
          ciphertext.subarray(offset, end),
        ),
      );
      recovered.push(plainFrame);
      offset = end;
    }
    assert.equal(bytesToHex(concatBytes(...recovered)), bytesToHex(plaintext), `${vec.name}: roundtrip`);

    // Tamper check: flip last tag byte -> must fail WebCrypto AES-GCM authentication.
    const tampered = new Uint8Array(ciphertext);
    tampered[tampered.length - 1] ^= 0x01;
    const lastFrameStart = CARRENC1_HEADER_BYTES + (totalFrames - 1) * CARRENC1_FRAME_CIPHERTEXT_BYTES;
    await assert.rejects(
      subtle.decrypt(
        {
          name: "AES-GCM",
          iv: frameNonce(totalFrames - 1),
          additionalData: frameAad(header, totalFrames - 1, true),
          tagLength: 128,
        },
        dek,
        tampered.subarray(lastFrameStart),
      ),
      `${vec.name}: tampered tag must fail`,
    );

    // O(1) Range checks passing ONLY the exact enclosing ciphertext frame window.
    for (const r of vec.range_checks ?? []) {
      const span = frameSpanForPlaintextRange(r.start, r.end, plaintext.length);
      const enclosing = ciphertext.subarray(
        span.ciphertextOffset,
        span.ciphertextOffset + span.ciphertextLength,
      );
      const slice = await decryptCarrenc1Range(
        masterKey,
        header,
        vec.plaintext_sha256,
        plaintext.length,
        r.start,
        r.end,
        enclosing,
      );
      assert.equal(
        bytesToHex(await sha256(slice)),
        r.expected_sha256,
        `${vec.name}: range [${r.start}, ${r.end}) sha256 mismatch`,
      );
      assert.equal(
        bytesToHex(slice),
        bytesToHex(plaintext.subarray(r.start, r.end)),
        `${vec.name}: range [${r.start}, ${r.end}) bytes mismatch`,
      );
    }

    // Negative Range checks matching Rust fail-closed contract:
    // 1. Out-of-bounds endpoint past a short final frame (still inside final frame slot).
    if (plaintext.length > 0) {
      await assert.rejects(
        decryptCarrenc1Range(
          masterKey,
          header,
          vec.plaintext_sha256,
          plaintext.length,
          plaintext.length - 1,
          plaintext.length + 1,
          ciphertext.subarray(CARRENC1_HEADER_BYTES),
        ),
        `${vec.name}: end > plaintextTotal must reject`,
      );
      // 2. Empty or inverted range must reject.
      await assert.rejects(
        decryptCarrenc1Range(
          masterKey,
          header,
          vec.plaintext_sha256,
          plaintext.length,
          0,
          0,
          ciphertext.subarray(CARRENC1_HEADER_BYTES),
        ),
        `${vec.name}: start == end must reject`,
      );
      // 3. Truncated enclosing span must reject.
      const span = frameSpanForPlaintextRange(0, 1, plaintext.length);
      await assert.rejects(
        decryptCarrenc1Range(
          masterKey,
          header,
          vec.plaintext_sha256,
          plaintext.length,
          0,
          1,
          ciphertext.subarray(
            span.ciphertextOffset,
            span.ciphertextOffset + span.ciphertextLength - 1,
          ),
        ),
        `${vec.name}: truncated enclosing span must reject`,
      );
      // 4. Same-length cross-object substitution under the same masterKey MUST reject.
      const altPlaintext = new Uint8Array(plaintext);
      altPlaintext[0] ^= 0xff;
      const altEnc = await encryptCarrenc1(masterKey, altPlaintext);
      const altSpan = frameSpanForPlaintextRange(0, 1, altPlaintext.length);
      await assert.rejects(
        decryptCarrenc1Range(
          masterKey,
          altEnc.header,
          vec.plaintext_sha256,
          plaintext.length,
          0,
          1,
          altEnc.ciphertext.subarray(
            altSpan.ciphertextOffset,
            altSpan.ciphertextOffset + altSpan.ciphertextLength,
          ),
        ),
        `${vec.name}: same-length cross-object header/frame substitution must reject`,
      );
    }
  }

  // E2: verify parallel-part WebCrypto parity across header-only, split-frame,
  // exact-multiple, short-tail, and empty inputs.
  await verifyParallelPartParity();
  console.log(
    `CARRENC1 WebCrypto parity passed (${doc.vectors.length} golden vectors + E2 parallel-part suite verified).`,
  );
}


function planCipherParts(plaintextTotal, partSize) {
  const totalEncoded = encodedBytes(plaintextTotal);
  const totalFrames = frameCount(plaintextTotal);
  const partCount = Math.ceil(totalEncoded / partSize);
  const parts = [];
  for (let p = 0; p < partCount; p += 1) {
    const partStart = p * partSize;
    const partEnd = Math.min(totalEncoded, partStart + partSize);
    const headerSlice =
      partStart < CARRENC1_HEADER_BYTES
        ? [partStart, Math.min(partEnd, CARRENC1_HEADER_BYTES)]
        : null;
    const frameSlices = [];
    if (partEnd > CARRENC1_HEADER_BYTES) {
      const bodyStart = Math.max(0, partStart - CARRENC1_HEADER_BYTES);
      const bodyEnd = partEnd - CARRENC1_HEADER_BYTES;
      const firstFrame = Math.floor(bodyStart / CARRENC1_FRAME_CIPHERTEXT_BYTES);
      const lastFrame = Math.floor((bodyEnd - 1) / CARRENC1_FRAME_CIPHERTEXT_BYTES);
      for (let f = firstFrame; f <= lastFrame; f += 1) {
        const isFinal = f + 1 === totalFrames;
        const frameCipherStart = f * CARRENC1_FRAME_CIPHERTEXT_BYTES;
        const plainStart = f * CARRENC1_FRAME_PLAINTEXT_BYTES;
        const plainLen = isFinal
          ? plaintextTotal - plainStart
          : CARRENC1_FRAME_PLAINTEXT_BYTES;
        const frameCipherEnd = frameCipherStart + plainLen + CARRENC1_TAG_BYTES;
        frameSlices.push({
          frameIndex: f,
          plainStart,
          plainLen,
          isFinal,
          sliceStart: Math.max(bodyStart, frameCipherStart) - frameCipherStart,
          sliceEnd: Math.min(bodyEnd, frameCipherEnd) - frameCipherStart,
        });
      }
    }
    parts.push({ partNumber: p + 1, partStart, partLen: partEnd - partStart, headerSlice, frameSlices });
  }
  return parts;
}

async function verifyParallelPartParity() {
  const masterKey = new Uint8Array(32).fill(0x42);
  const cases = [
    ["empty", 0, [16, 32, 64, 80, 1024]],
    ["short_tail_1b", 1, [32, 64, 65, 81]],
    ["header_only_and_split_small", 256, [32, 64, 100, 336]],
    ["exact_single_frame", CARRENC1_FRAME_PLAINTEXT_BYTES, [262_144, 524_288, 1_048_576]],
    ["split_frame_plus_short_tail", CARRENC1_FRAME_PLAINTEXT_BYTES + 37, [300_000, 524_288, 1_048_576]],
    ["exact_two_frames", CARRENC1_FRAME_PLAINTEXT_BYTES * 2, [700_000, 1_048_576]],
  ];

  for (const [label, plainLen, partSizes] of cases) {
    const plaintext = new Uint8Array(plainLen);
    for (let i = 0; i < plainLen; i += 1) {
      plaintext[i] = (i * 31 + 17) % 251;
    }
    const mono = await encryptCarrenc1(masterKey, plaintext);
    const dek = await deriveDekKey(masterKey, mono.salt);

    for (const partSize of partSizes) {
      const plans = planCipherParts(plainLen, partSize);
      if (partSize <= CARRENC1_HEADER_BYTES) {
        assert.ok(
          plans[0].headerSlice !== null && plans[0].frameSlices.length === 0,
          `${label} partSize=${partSize}: part 1 must be header-only`,
        );
      }
      const renderedParts = await Promise.all(
        plans.map(async (part) => {
          const chunks = [];
          if (part.headerSlice) {
            chunks.push(mono.header.subarray(part.headerSlice[0], part.headerSlice[1]));
          }
          for (const fs of part.frameSlices) {
            const ct = new Uint8Array(
              await subtle.encrypt(
                {
                  name: "AES-GCM",
                  iv: frameNonce(fs.frameIndex),
                  additionalData: frameAad(mono.header, fs.frameIndex, fs.isFinal),
                  tagLength: 128,
                },
                dek,
                plaintext.subarray(fs.plainStart, fs.plainStart + fs.plainLen),
              ),
            );
            chunks.push(ct.subarray(fs.sliceStart, fs.sliceEnd));
          }
          const out = concatBytes(...chunks);
          assert.equal(out.length, part.partLen, `${label} part ${part.partNumber} len`);
          return out;
        }),
      );
      const reassembled = concatBytes(...renderedParts);
      assert.equal(
        bytesToHex(await sha256(reassembled)),
        bytesToHex(await sha256(mono.ciphertext)),
        `E2 parallel-part WebCrypto parity mismatch for ${label} partSize=${partSize}`,
      );
    }
  }
}

await main();
