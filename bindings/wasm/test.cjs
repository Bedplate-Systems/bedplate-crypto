const assert = require('node:assert/strict');
const { spawnSync } = require('node:child_process');
const { mkdtempSync, readFileSync, rmSync, writeFileSync } = require('node:fs');
const { tmpdir } = require('node:os');
const { resolve, join } = require('node:path');
const test = require('node:test');
const { MlKem768, MlDsa65, Blake3 } = require('../../target/wasm-node/bedplate_crypto_wasm.js');

test('WASM FIPS 203 and FIPS 204 operations', () => {
  const keys = MlKem768.generateKeypair();
  const result = MlKem768.encapsulate(keys.publicKey);
  const a = result.takeSharedSecret();
  const b = keys.decapsulate(result.ciphertext);
  assert.deepEqual(a.export(), b.export());
  assert.throws(() => result.takeSharedSecret(), /already/);
  assert.throws(() => keys.decapsulate(result.ciphertext.slice(1)), /length/);
  for (const handle of [a, b, result, keys]) handle.free();

  const signing = MlDsa65.generateKeypair();
  const data = Buffer.from('WASM ML-DSA');
  const signature = signing.sign(data);
  MlDsa65.verify(signing.publicKey, data, signature);
  assert.throws(() => MlDsa65.verify(signing.publicKey, Buffer.from('wrong'), signature), /authentication/);
  signing.free();

  const hash = new Blake3();
  hash.update(Buffer.from('a'));
  hash.update(Buffer.from('bc'));
  assert.equal(Buffer.from(hash.finish()).toString('hex'),
    '6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85');
});

test('WASM and Rust CLI interoperate', { skip: !process.env.BPCRYPTO_BIN }, () => {
  const cli = resolve(process.env.BPCRYPTO_BIN);
  const cwd = mkdtempSync(join(tmpdir(), 'bedplate-wasm-'));
  const run = (...args) => {
    const result = spawnSync(cli, args, { cwd, encoding: 'utf8' });
    assert.equal(result.status, 0, result.stderr || result.error?.message);
  };
  try {
    const msg = Buffer.from('WASM/Rust ML-DSA interoperability');
    writeFileSync(join(cwd, 'message'), msg);
    run('key', 'generate', '--algorithm', 'ml-dsa-65', '--public-out', 'pub.raw', '--secret-out', 'secret.der');
    run('sign', 'message', '--key', 'secret.der', '--output', 'rust.sig');
    MlDsa65.verify(readFileSync(join(cwd, 'pub.raw')), msg, readFileSync(join(cwd, 'rust.sig')));
    const keys = MlDsa65.generateKeypair();
    writeFileSync(join(cwd, 'wasm.sig'), keys.sign(msg));
    writeFileSync(join(cwd, 'wasm.raw'), keys.publicKey);
    keys.free();
    run('verify', 'message', '--key', 'wasm.raw', '--signature', 'wasm.sig');
  } finally {
    rmSync(cwd, { force: true, recursive: true });
  }
});
