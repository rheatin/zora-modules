#!/usr/bin/env node
/**
 * Pure-Node helper for Zora L2 module package hashing, Ed25519 manifest
 * signing (`zora-module-v1`), and signed catalog generation (`zora-catalog-v1`).
 *
 * Zero external dependencies — uses only Node.js built-in `crypto`, `fs`, `path`.
 */

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { pathToFileURL } from 'node:url';

// ASN.1 DER PKCS#8 wrapper prefix for a raw 32-byte Ed25519 seed (RFC 8410).
const PKCS8_ED25519_PREFIX = Buffer.from('302e020100300506032b657004220420', 'hex');
// ASN.1 DER SPKI wrapper prefix for a raw 32-byte Ed25519 public key (RFC 8410).
const SPKI_ED25519_PREFIX = Buffer.from('302a300506032b6570032100', 'hex');

function cmpUtf8(a, b) {
  return Buffer.compare(Buffer.from(a, 'utf8'), Buffer.from(b, 'utf8'));
}

function u64be(n) {
  const buf = Buffer.allocUnsafe(8);
  buf.writeBigUInt64BE(BigInt(n));
  return buf;
}

function pushBytes(chunks, label, value) {
  const labelBuf = Buffer.from(label, 'utf8');
  const valBuf = Buffer.isBuffer(value) ? value : Buffer.from(String(value), 'utf8');
  chunks.push(labelBuf, Buffer.from([0x0a]), u64be(valBuf.length), valBuf);
}

// Mirrors Rust `ModuleManifest::signing_bytes`: note no '\n' after label here.
function pushList(chunks, label, items) {
  const sorted = [...items].sort(cmpUtf8);
  chunks.push(Buffer.from(label, 'utf8'), u64be(sorted.length));
  for (const item of sorted) {
    const itemBuf = Buffer.from(item, 'utf8');
    chunks.push(u64be(itemBuf.length), itemBuf);
  }
}

/**
 * Exact replica of `zora_module::package_sha256`.
 * Expects entries `{ path: string, bytes: Buffer, mode: number }`.
 */
export function packageSha256(entries) {
  const seen = new Set();
  for (const e of entries) {
    if (seen.has(e.path)) {
      throw new Error(`duplicate package path '${e.path}' in digest input`);
    }
    seen.add(e.path);
  }
  const sorted = [...entries].sort((a, b) => cmpUtf8(a.path, b.path));
  const hash = crypto.createHash('sha256');
  for (const e of sorted) {
    const pathBuf = Buffer.from(e.path, 'utf8');
    const execBit = (e.mode & 0o111) !== 0 ? 1 : 0;
    hash.update(u64be(pathBuf.length));
    hash.update(pathBuf);
    hash.update(Buffer.from([execBit]));
    hash.update(u64be(e.bytes.length));
    hash.update(e.bytes);
  }
  return hash.digest('hex');
}

/**
 * Collect payload files below `rootDir`, skipping root `manifest.json` and
 * repo/build metadata (`target`, `.git`, `Cargo.lock`).
 */
export function collectPackagePayload(rootDir) {
  const out = [];
  function walk(dir) {
    const names = fs.readdirSync(dir).sort();
    for (const name of names) {
      if (name === 'target' || name === '.git' || name === 'Cargo.lock') {
        continue;
      }
      const full = path.join(dir, name);
      const st = fs.lstatSync(full);
      if (st.isSymbolicLink()) {
        throw new Error(`package must not contain symlinks: ${full}`);
      }
      if (st.isDirectory()) {
        walk(full);
      } else if (st.isFile()) {
        const rel = path.relative(rootDir, full).replace(/\\/g, '/');
        if (rel === 'manifest.json') {
          continue;
        }
        out.push({
          path: rel,
          bytes: fs.readFileSync(full),
          mode: st.mode & 0o777,
        });
      }
    }
  }
  walk(rootDir);
  return out;
}

/**
 * Exact replica of `zora_module::ModuleManifest::signing_bytes` (`zora-module-v1`).
 */
export function manifestSigningBytes(manifest) {
  const limits = {
    mem_mb: 32,
    rpc_timeout_ms: 2000,
    job_timeout_ms: 10000,
    ...(manifest.limits || {}),
  };
  const chunks = [];
  pushBytes(chunks, 'zora-module-v1', '');
  pushBytes(chunks, 'id', manifest.id);
  pushBytes(chunks, 'version', manifest.version);
  pushBytes(chunks, 'kind', manifest.kind);
  pushBytes(chunks, 'scope', manifest.scope || 'local');
  pushBytes(chunks, 'min_zorad_version', manifest.min_zorad_version || '');
  pushBytes(chunks, 'display_name', manifest.display_name || '');
  pushBytes(chunks, 'description', manifest.description || '');
  pushList(chunks, 'read_actions', manifest.read_actions || []);
  pushList(chunks, 'write_actions', manifest.write_actions || []);
  pushList(chunks, 'allowed_paths', manifest.allowed_paths || []);
  pushBytes(chunks, 'ui_entry', manifest.ui_entry || '');
  pushBytes(chunks, 'sha256', String(manifest.sha256 || '').toLowerCase());
  pushBytes(chunks, 'limits', `${limits.mem_mb}:${limits.rpc_timeout_ms}:${limits.job_timeout_ms}`);
  return Buffer.concat(chunks);
}

/**
 * Exact replica of `zora_module::CatalogIndex::signing_bytes` (`zora-catalog-v1`).
 */
export function catalogSigningBytes(index) {
  const chunks = [];
  pushBytes(chunks, 'zora-catalog-v1', '');
  pushBytes(chunks, 'schema_version', String(index.schema_version));
  pushBytes(chunks, 'generated_at', String(index.generated_at));
  const mods = [...(index.modules || [])].sort((a, b) => cmpUtf8(a.id, b.id));
  pushBytes(chunks, 'module_count', String(mods.length));
  for (const m of mods) {
    pushBytes(chunks, 'id', m.id);
    pushBytes(chunks, 'name', m.name);
    pushBytes(chunks, 'description', m.description || '');
    pushBytes(chunks, 'version', m.version);
    pushBytes(chunks, 'kind', m.kind);
    pushBytes(chunks, 'scope', m.scope || 'local');
    pushBytes(chunks, 'min_zorad_version', m.min_zorad_version || '');
    pushBytes(chunks, 'homepage', m.homepage || '');
    pushBytes(chunks, 'changelog', m.changelog || '');
    const artifacts = m.artifacts || {};
    const arches = Object.keys(artifacts).sort(cmpUtf8);
    pushBytes(chunks, 'artifact_count', String(arches.length));
    for (const arch of arches) {
      const art = artifacts[arch];
      pushBytes(chunks, 'arch', arch);
      pushBytes(chunks, 'url', art.url);
      pushBytes(chunks, 'archive_sha256', String(art.archive_sha256 || '').toLowerCase());
      pushBytes(chunks, 'package_sha256', String(art.package_sha256 || '').toLowerCase());
      pushBytes(chunks, 'size_bytes', String(art.size_bytes));
      pushBytes(chunks, 'artifact_sig', art.signature || '');
    }
  }
  return Buffer.concat(chunks);
}

function parseHexExact(raw, expectedBytes, label) {
  const s = String(raw || '').trim();
  if (!/^[0-9a-fA-F]+$/.test(s) || s.length !== expectedBytes * 2) {
    throw new Error(`${label} must be exactly ${expectedBytes * 2} hex characters`);
  }
  return Buffer.from(s, 'hex');
}

export function loadEd25519PrivateKey(seedHex) {
  const seed = parseHexExact(seedHex, 32, 'Ed25519 private key seed');
  return crypto.createPrivateKey({
    key: Buffer.concat([PKCS8_ED25519_PREFIX, seed]),
    format: 'der',
    type: 'pkcs8',
  });
}

export function loadEd25519PublicKey(pubHex) {
  const raw = parseHexExact(pubHex, 32, 'Ed25519 public key');
  return crypto.createPublicKey({
    key: Buffer.concat([SPKI_ED25519_PREFIX, raw]),
    format: 'der',
    type: 'spki',
  });
}

export function publicKeyHexFromPrivate(privateKey) {
  const spki = crypto.createPublicKey(privateKey).export({ format: 'der', type: 'spki' });
  return spki.subarray(spki.length - 32).toString('hex');
}

export function signEd25519(messageBytes, privateKey) {
  return crypto.sign(null, messageBytes, privateKey).toString('hex');
}

export function verifyEd25519(messageBytes, sigHex, publicKey) {
  const sig = parseHexExact(sigHex, 64, 'Ed25519 signature');
  return crypto.verify(null, messageBytes, publicKey, sig);
}

function sha256FileHex(filePath) {
  return crypto.createHash('sha256').update(fs.readFileSync(filePath)).digest('hex');
}

function resolveSigningKey(opts) {
  const raw = opts['key-hex'] || (opts['key-env'] ? process.env[opts['key-env']] : process.env.ZORA_MODULE_SIGNING_KEY) || '';
  if (!raw.trim()) {
    return null;
  }
  return loadEd25519PrivateKey(raw);
}

function parseArgs(argv) {
  const positionals = [];
  const opts = {};
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg.startsWith('--')) {
      const key = arg.slice(2);
      const next = argv[i + 1];
      if (next === undefined || next.startsWith('--')) {
        opts[key] = true;
      } else {
        if (key in opts) {
          opts[key] = Array.isArray(opts[key]) ? [...opts[key], next] : [opts[key], next];
        } else {
          opts[key] = next;
        }
        i++;
      }
    } else {
      positionals.push(arg);
    }
  }
  return { positionals, opts };
}

function asArray(val) {
  if (val === undefined) return [];
  return Array.isArray(val) ? val : [val];
}

function cmdHashDir(positionals) {
  const dir = positionals[0];
  if (!dir) throw new Error('usage: sign-catalog.mjs hash-dir <dir>');
  process.stdout.write(`${packageSha256(collectPackagePayload(dir))}\n`);
}

function cmdPreparePkg(opts) {
  const dir = opts.dir;
  if (!dir || typeof dir !== 'string') {
    throw new Error('usage: sign-catalog.mjs prepare-pkg --dir <pkg-dir> [--key-env NAME | --key-hex HEX]');
  }
  const manifestPath = path.join(dir, 'manifest.json');
  const manifest = JSON.parse(fs.readFileSync(manifestPath, 'utf8'));
  const digest = packageSha256(collectPackagePayload(dir));
  manifest.sha256 = digest;
  const privKey = resolveSigningKey(opts);
  if (privKey) {
    manifest.signature = signEd25519(manifestSigningBytes(manifest), privKey);
    const pubKey = crypto.createPublicKey(privKey);
    if (!verifyEd25519(manifestSigningBytes(manifest), manifest.signature, pubKey)) {
      throw new Error('self-verification of manifest signature failed');
    }
  } else {
    manifest.signature = null;
    process.stderr.write('warning: ZORA_MODULE_SIGNING_KEY not set; manifest left unsigned\n');
  }
  fs.writeFileSync(manifestPath, `${JSON.stringify(manifest, null, 2)}\n`, 'utf8');
  if (opts['print-json']) {
    process.stdout.write(`${JSON.stringify({
      id: manifest.id,
      version: manifest.version,
      package_sha256: manifest.sha256,
      signature: manifest.signature,
    }, null, 2)}\n`);
  }
}

function cmdBuildIndex(opts) {
  const outPath = opts.out;
  const manifestPath = opts.manifest;
  const baseUrl = String(opts['base-url'] || '').replace(/\/+$/, '');
  const artifactSpecs = asArray(opts.artifact);
  if (!outPath || !manifestPath || !baseUrl || artifactSpecs.length === 0) {
    throw new Error(
      'usage: sign-catalog.mjs build-index --out <index.json> --manifest <manifest.json> --base-url <https://...> --artifact <arch>=<tarball>:<manifest-or-dir>'
    );
  }
  if (!baseUrl.startsWith('https://')) {
    throw new Error(`--base-url must start with https:// (got ${baseUrl})`);
  }
  const baseManifest = JSON.parse(fs.readFileSync(manifestPath, 'utf8'));
  const artifacts = {};
  for (const spec of artifactSpecs) {
    const eq = spec.indexOf('=');
    if (eq <= 0) throw new Error(`invalid --artifact spec: ${spec}`);
    const arch = spec.slice(0, eq);
    const rest = spec.slice(eq + 1);
    const sep = rest.indexOf(':');
    if (sep <= 0) throw new Error(`invalid --artifact spec (missing :<manifest>): ${spec}`);
    const tarball = rest.slice(0, sep);
    const mfOrDir = rest.slice(sep + 1);
    const artManifestPath = fs.statSync(mfOrDir).isDirectory()
      ? path.join(mfOrDir, 'manifest.json')
      : mfOrDir;
    const artManifest = JSON.parse(fs.readFileSync(artManifestPath, 'utf8'));
    const stat = fs.statSync(tarball);
    if (stat.size <= 0) throw new Error(`empty tarball: ${tarball}`);
    const filename = path.basename(tarball);
    artifacts[arch] = {
      url: `${baseUrl}/${filename}`,
      archive_sha256: sha256FileHex(tarball),
      package_sha256: String(artManifest.sha256).toLowerCase(),
      size_bytes: stat.size,
      signature: artManifest.signature || null,
    };
  }
  // Keep keys strictly aligned with zora_module::CatalogModule (deny_unknown_fields).
  const modEntry = {
    id: baseManifest.id,
    name: baseManifest.display_name || baseManifest.id,
    description: baseManifest.description || '',
    version: baseManifest.version,
    kind: baseManifest.kind,
    scope: baseManifest.scope || 'local',
    min_zorad_version: baseManifest.min_zorad_version || null,
    homepage: typeof opts.homepage === 'string' && opts.homepage ? opts.homepage : null,
    changelog: typeof opts.changelog === 'string' && opts.changelog ? opts.changelog : null,
    artifacts,
  };
  const generatedAt = opts['generated-at']
    ? Number(opts['generated-at'])
    : Math.floor(Date.now() / 1000);
  if (!Number.isInteger(generatedAt) || generatedAt <= 0) {
    throw new Error(`invalid --generated-at value: ${opts['generated-at']}`);
  }
  const index = {
    schema_version: 1,
    generated_at: generatedAt,
    modules: [modEntry],
    signature: null,
  };
  const privKey = resolveSigningKey(opts);
  if (privKey) {
    index.signature = signEd25519(catalogSigningBytes(index), privKey);
    const pubKey = crypto.createPublicKey(privKey);
    if (!verifyEd25519(catalogSigningBytes(index), index.signature, pubKey)) {
      throw new Error('self-verification of catalog signature failed');
    }
  } else {
    process.stderr.write('warning: ZORA_MODULE_SIGNING_KEY not set; index.json left unsigned\n');
  }
  fs.mkdirSync(path.dirname(outPath), { recursive: true });
  fs.writeFileSync(outPath, `${JSON.stringify(index, null, 2)}\n`, 'utf8');
  process.stdout.write(`wrote ${outPath} (signed=${Boolean(index.signature)})\n`);
}

function cmdVerify(opts) {
  const indexPath = opts.index;
  const pubHex = opts['pubkey-hex'];
  if (!indexPath || !pubHex) {
    throw new Error('usage: sign-catalog.mjs verify --index <index.json> --pubkey-hex <64hex> [--manifest <path>]');
  }
  const pubKey = loadEd25519PublicKey(pubHex);
  const index = JSON.parse(fs.readFileSync(indexPath, 'utf8'));
  if (!index.signature || !verifyEd25519(catalogSigningBytes(index), index.signature, pubKey)) {
    throw new Error('catalog index signature verification failed');
  }
  if (opts.manifest) {
    const manifest = JSON.parse(fs.readFileSync(opts.manifest, 'utf8'));
    if (!manifest.signature || !verifyEd25519(manifestSigningBytes(manifest), manifest.signature, pubKey)) {
      throw new Error('manifest signature verification failed');
    }
  }
  process.stdout.write('OK\n');
}

function assert(cond, msg) {
  if (!cond) throw new Error(`selftest failed: ${msg}`);
}

function cmdSelftest() {
  const seed = crypto.randomBytes(32);
  const privKey = loadEd25519PrivateKey(seed.toString('hex'));
  const pubHex = publicKeyHexFromPrivate(privKey);
  const pubKey = loadEd25519PublicKey(pubHex);

  const manifestA = {
    id: 'zora.ap.ssh',
    version: '0.1.1',
    kind: 'l2',
    scope: 'remote',
    min_zorad_version: '4.4.0',
    display_name: 'AP SSH',
    description: 'Read-only AP health, radio, MLO and client telemetry over SSH',
    read_actions: ['ap_stations', 'ap_list'],
    write_actions: ['ap_remove', 'ap_upsert'],
    allowed_paths: ['data'],
    ui_entry: 'ui/index.html',
    sha256: 'a'.repeat(64),
    signature: null,
    limits: { mem_mb: 32, rpc_timeout_ms: 5000, job_timeout_ms: 15000 },
  };
  const manifestB = {
    ...manifestA,
    read_actions: ['ap_list', 'ap_stations'],
    write_actions: ['ap_upsert', 'ap_remove'],
  };
  const mBytesA = manifestSigningBytes(manifestA);
  const mBytesB = manifestSigningBytes(manifestB);
  assert(mBytesA.equals(mBytesB), 'action ordering must not change manifest signing bytes');
  assert(mBytesA.subarray(0, 15).toString('utf8') === 'zora-module-v1\n', 'manifest domain prefix');

  const mSig = signEd25519(mBytesA, privKey);
  assert(verifyEd25519(mBytesB, mSig, pubKey), 'manifest signature verifies');
  const tamperedManifest = { ...manifestA, scope: 'local' };
  assert(!verifyEd25519(manifestSigningBytes(tamperedManifest), mSig, pubKey), 'scope change invalidates signature');

  const index = {
    schema_version: 1,
    generated_at: 1767090000,
    modules: [
      {
        id: 'zora.ap.ssh',
        name: 'AP SSH',
        description: manifestA.description,
        version: '0.1.1',
        kind: 'l2',
        scope: 'remote',
        min_zorad_version: '4.4.0',
        homepage: 'https://github.com/rheatin/zora-modules',
        changelog: null,
        artifacts: {
          x86_64: {
            url: 'https://github.com/rheatin/zora-modules/releases/download/v0.1.1/zora-mod-ap-ssh-x86_64-musl.tar.gz',
            archive_sha256: 'b'.repeat(64),
            package_sha256: 'a'.repeat(64),
            size_bytes: 1024,
            signature: mSig,
          },
        },
      },
    ],
    signature: null,
  };
  const cBytes = catalogSigningBytes(index);
  assert(cBytes.subarray(0, 16).toString('utf8') === 'zora-catalog-v1\n', 'catalog domain prefix');
  const cSig = signEd25519(cBytes, privKey);
  assert(verifyEd25519(cBytes, cSig, pubKey), 'catalog signature verifies');
  const tamperedIndex = {
    ...index,
    modules: [{ ...index.modules[0], version: '9.9.9' }],
  };
  assert(!verifyEd25519(catalogSigningBytes(tamperedIndex), cSig, pubKey), 'catalog tamper fails verify');

  const h1 = packageSha256([
    { path: 'ui/index.html', bytes: Buffer.from('ok'), mode: 0o644 },
    { path: 'bin/app', bytes: Buffer.from('x'), mode: 0o755 },
  ]);
  const h2 = packageSha256([
    { path: 'bin/app', bytes: Buffer.from('x'), mode: 0o755 },
    { path: 'ui/index.html', bytes: Buffer.from('ok'), mode: 0o644 },
  ]);
  const h3 = packageSha256([
    { path: 'bin/app', bytes: Buffer.from('x'), mode: 0o644 },
    { path: 'ui/index.html', bytes: Buffer.from('ok'), mode: 0o644 },
  ]);
  assert(h1 === h2, 'package_sha256 must be order-independent');
  assert(h1 !== h3, 'package_sha256 must include exec bit');

  process.stdout.write('sign-catalog selftest OK\n');
}

function main() {
  const [cmd, ...rest] = process.argv.slice(2);
  const { positionals, opts } = parseArgs(rest);
  switch (cmd) {
    case 'hash-dir':
      cmdHashDir(positionals);
      break;
    case 'prepare-pkg':
      cmdPreparePkg(opts);
      break;
    case 'build-index':
      cmdBuildIndex(opts);
      break;
    case 'verify':
      cmdVerify(opts);
      break;
    case 'selftest':
      cmdSelftest();
      break;
    default:
      throw new Error('usage: sign-catalog.mjs <hash-dir|prepare-pkg|build-index|verify|selftest> ...');
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main();
}
