const assert = require('node:assert/strict');
const { readFile } = require('node:fs/promises');
const { createServer } = require('node:http');
const { join } = require('node:path');
const { chromium } = require('../../target/browser/node_modules/playwright-core');

const generated = join(__dirname, '../../target/wasm-browser');

const page = `<!doctype html>
<script type="module">
  import init, { MlKem768, MlDsa65, Blake3 } from './bedplate_crypto_wasm.js';
  try {
    await init();
    const keys = MlKem768.generateKeypair();
    const result = MlKem768.encapsulate(keys.publicKey);
    const a = result.takeSharedSecret();
    const b = keys.decapsulate(result.ciphertext);
    if (a.export().toString() !== b.export().toString()) throw Error('different secrets');
    for (const handle of [a, b, result, keys]) handle.free();

    const signing = MlDsa65.generateKeypair();
    const message = new TextEncoder().encode('abc');
    const sig = signing.sign(message);
    MlDsa65.verify(signing.publicKey, message, sig);
    signing.free();

    const hash = new Blake3();
    hash.update(message);
    const hex = Array.from(hash.finish(), b => b.toString(16).padStart(2, '0')).join('');
    if (hex !== '6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85') {
      throw Error('unexpected digest');
    }
    document.body.dataset.result = 'ok';
  } catch (error) {
    document.body.dataset.result = String(error);
  }
</script>`;

async function main() {
  const files = {
    '/bedplate_crypto_wasm.js': 'text/javascript',
    '/bedplate_crypto_wasm_bg.wasm': 'application/wasm',
  };
  const server = createServer(async (req, res) => {
    try {
      if (req.url === '/') { res.setHeader('content-type', 'text/html'); return res.end(page); }
      if (!Object.hasOwn(files, req.url)) { res.statusCode = 404; return res.end(); }
      res.setHeader('content-type', files[req.url]);
      res.end(await readFile(join(generated, req.url)));
    } catch (error) {
      res.statusCode = 500;
      res.end(String(error));
    }
  });
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  let browser;
  try {
    browser = await chromium.launch({ executablePath: process.env.BP_CHROMIUM });
    const tab = await browser.newPage();
    await tab.goto('http://127.0.0.1:' + server.address().port);
    const result = await tab.waitForFunction(() => document.body.dataset.result);
    assert.equal(await result.jsonValue(), 'ok');
    process.stdout.write('Browser WASM smoke test passed\n');
  } finally {
    try { await browser?.close(); } finally { server.close(); }
  }
}

main().catch(error => {
  process.exitCode = 1;
  process.stderr.write(String(error) + '\n');
});
