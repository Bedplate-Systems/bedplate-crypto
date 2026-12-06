import { copyFileSync } from 'node:fs';
import { join } from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const here = fileURLToPath(new URL('.', import.meta.url));
const targetDir = fileURLToPath(new URL('../../target/node', import.meta.url));
const build = spawnSync('cargo', ['build', '--locked', '--release', '--target-dir', targetDir],
  { cwd: here, stdio: 'inherit' });
if (build.error) throw build.error;
if (build.status !== 0) process.exit(build.status ?? 1);
const binary = {
  win32: 'bedplate_crypto_node.dll',
  darwin: 'libbedplate_crypto_node.dylib',
  linux: 'libbedplate_crypto_node.so'
}[process.platform];
if (!binary) throw new Error('Unsupported build platform');
copyFileSync(join(targetDir, 'release', binary), join(here, 'bedplate_crypto.node'));
for (const ext of ['mts', 'cts']) copyFileSync(join(here, 'index.d.ts'), join(here, 'index.d.' + ext));
