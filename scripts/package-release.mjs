import { execFileSync, execSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { copyFileSync, existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..');
const RELEASE_DIR = path.join(ROOT, 'release-artifacts');
const VERSION = JSON.parse(readFileSync(path.join(ROOT, 'package.json'), 'utf8')).version;

function run(cmd, cwd = ROOT) {
  console.log(`> ${cmd}`);
  execSync(cmd, { cwd, stdio: 'inherit' });
}

function zipDir(sourceDir, outZipPath) {
  if (!existsSync(sourceDir)) {
    throw new Error(`Missing build directory: ${sourceDir}`);
  }
  if (existsSync(outZipPath)) {
    rmSync(outZipPath, { force: true });
  }
  execFileSync('zip', ['-rq', outZipPath, '.'], { cwd: sourceDir, stdio: 'inherit' });
}

function sha256File(filePath) {
  const buf = readFileSync(filePath);
  return createHash('sha256').update(buf).digest('hex');
}

// 1. Build all workspace packages including Firefox MV3
run('pnpm build');
run('pnpm --filter @postprobe/extension build:firefox');

// 2. Prepare clean release-artifacts/ directory
rmSync(RELEASE_DIR, { recursive: true, force: true });
mkdirSync(RELEASE_DIR, { recursive: true });

const chromeDir = path.join(ROOT, 'packages', 'extension', '.output', 'chrome-mv3');
const firefoxDir = path.join(ROOT, 'packages', 'extension', '.output', 'firefox-mv3');
const caidoZipSrc = path.join(ROOT, 'packages', 'caido-plugin', 'dist', 'plugin_package.zip');

const chromeZipName = `postprobe-chrome-mv3-v${VERSION}.zip`;
const firefoxZipName = `postprobe-firefox-mv3-v${VERSION}.zip`;
const caidoZipName = `postprobe-caido-plugin-v${VERSION}.zip`;

zipDir(chromeDir, path.join(RELEASE_DIR, chromeZipName));
zipDir(firefoxDir, path.join(RELEASE_DIR, firefoxZipName));

if (!existsSync(caidoZipSrc)) {
  throw new Error(`Missing Caido plugin package: ${caidoZipSrc}`);
}
copyFileSync(caidoZipSrc, path.join(RELEASE_DIR, caidoZipName));

// 3. Emit SHA256SUMS.txt
const artifacts = [chromeZipName, firefoxZipName, caidoZipName];
const checksumLines = artifacts.map((name) => `${sha256File(path.join(RELEASE_DIR, name))}  ${name}`);
writeFileSync(path.join(RELEASE_DIR, 'SHA256SUMS.txt'), `${checksumLines.join('\n')}\n`, 'utf8');

console.log(`\nPackaged v${VERSION} release artifacts in ${RELEASE_DIR}:`);
for (const line of checksumLines) {
  console.log(`  ${line}`);
}
