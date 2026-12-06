import assert from 'node:assert/strict';
import { timingSafeEqual } from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { resolve, join } from 'node:path';
import test from 'node:test';
import { MlKem768, MlDsa65 } from './index.mjs';

test('ML-KEM inputs and opaque keys', async () => {
  const keys = await MlKem768.generateKeypair();
  const result = await MlKem768.encapsulate(Buffer.from(keys.publicKey));
  const recovered = await MlKem768.decapsulate(keys.secretKey, result.ciphertext);
  assert(timingSafeEqual(result.sharedSecret.export(), recovered.export()));
  await assert.rejects(MlKem768.decapsulate(keys.secretKey, result.ciphertext.slice(1)), /length/);
  const sharedInput = new Uint8Array(new SharedArrayBuffer(keys.publicKey.length));
  sharedInput.set(keys.publicKey);
  await assert.rejects(MlKem768.encapsulate(sharedInput), /non-shared memory/);
});

test('ML-DSA verification fails for altered input', async () => {
  const keys = await MlDsa65.generateKeypair();
  const message = Buffer.from('Bedplate Crypto');
  const signature = await MlDsa65.sign(keys.secretKey, message);
  await MlDsa65.verify(keys.publicKey, message, signature);
  await assert.rejects(MlDsa65.verify(keys.publicKey, Buffer.from('altered'), signature), /authentication/);
});

test('Node.js and Rust CLI interoperate', { skip: !process.env.BPCRYPTO_BIN }, async () => {
  const cli = resolve(process.env.BPCRYPTO_BIN);
  const cwd = mkdtempSync(join(tmpdir(), 'bedplate-node-'));
  const run = (...args) => {
    const result = spawnSync(cli, args, { cwd, encoding: 'utf8' });
    assert.equal(result.status, 0, result.stderr || result.error?.message);
  };
  try {
    const message = Buffer.from('Node and Rust interop');
    writeFileSync(join(cwd, 'message'), message);
    run('key', 'generate', '--algorithm', 'ml-dsa-65', '--public-out', 'pub.raw', '--secret-out', 'secret.der');
    run('sign', 'message', '--key', 'secret.der', '--output', 'rust.sig');
    const material = readFileSync(join(cwd, 'secret.der'));
    const key = await MlDsa65.importPkcs8(material);
    material.fill(0);
    await MlDsa65.verify(readFileSync(join(cwd, 'pub.raw')), message, readFileSync(join(cwd, 'rust.sig')));
    writeFileSync(join(cwd, 'node.sig'), await MlDsa65.sign(key, message));
    run('verify', 'message', '--key', 'pub.raw', '--signature', 'node.sig');
  } finally {
    rmSync(cwd, { force: true, recursive: true });
  }
});
