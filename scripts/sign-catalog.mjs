#!/usr/bin/env node
/**
 * Pure-Node helper for Zora L2 module package hashing, Ed25519 manifest
 * signing (`zora-module-v1`), and signed catalog generation (`zora-catalog-v1`).
 *
 * Zero external dependencies — uses only Node.js built-in `crypto`, `fs`, `path`.
 */

import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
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
    // Mirror zora_module::CatalogIndex::signing_bytes: only append version
    // fields when `versions` is non-empty so v1 catalogs remain byte-identical.
    if (Array.isArray(m.versions) && m.versions.length > 0) {
      pushBytes(chunks, 'version_count', String(m.versions.length));
      for (const v of m.versions) {
        pushBytes(chunks, 'hist_version', v.version);
        pushBytes(chunks, 'hist_min_zorad_version', v.min_zorad_version || '');
        pushBytes(chunks, 'hist_changelog', v.changelog || '');
        const vArts = v.artifacts || {};
        const vArches = Object.keys(vArts).sort(cmpUtf8);
        pushBytes(chunks, 'hist_artifact_count', String(vArches.length));
        for (const arch of vArches) {
          const art = vArts[arch];
          pushBytes(chunks, 'hist_arch', arch);
          pushBytes(chunks, 'hist_url', art.url);
          pushBytes(chunks, 'hist_archive_sha256', String(art.archive_sha256 || '').toLowerCase());
          pushBytes(chunks, 'hist_package_sha256', String(art.package_sha256 || '').toLowerCase());
          pushBytes(chunks, 'hist_size_bytes', String(art.size_bytes));
          pushBytes(chunks, 'hist_artifact_sig', art.signature || '');
        }
      }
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

function sortObjectKeys(obj) {
  const out = {};
  for (const k of Object.keys(obj).sort(cmpUtf8)) {
    out[k] = obj[k];
  }
  return out;
}

function buildArtifactRecord(tarball, mfOrDir, baseUrl) {
  if (!baseUrl || !baseUrl.startsWith('https://')) {
    throw new Error(`--base-url must start with https:// (got ${baseUrl || ''})`);
  }
  const artManifestPath = fs.statSync(mfOrDir).isDirectory()
    ? path.join(mfOrDir, 'manifest.json')
    : mfOrDir;
  const artManifest = JSON.parse(fs.readFileSync(artManifestPath, 'utf8'));
  const stat = fs.statSync(tarball);
  if (stat.size <= 0) throw new Error(`empty tarball: ${tarball}`);
  const filename = path.basename(tarball);
  return {
    moduleId: artManifest.id || null,
    record: {
      url: `${baseUrl}/${filename}`,
      archive_sha256: sha256FileHex(tarball),
      package_sha256: String(artManifest.sha256).toLowerCase(),
      size_bytes: stat.size,
      signature: artManifest.signature || null,
    },
  };
}

function parseTarballManifestPair(raw, label) {
  const sep = raw.indexOf(':');
  if (sep <= 0) throw new Error(`invalid ${label} spec (missing :<manifest>): ${raw}`);
  return { tarball: raw.slice(0, sep), mfOrDir: raw.slice(sep + 1) };
}

function parseArtifactSpec(spec) {
  const eq = spec.indexOf('=');
  if (eq <= 0) throw new Error(`invalid --artifact spec: ${spec}`);
  const lhs = spec.slice(0, eq);
  const rest = spec.slice(eq + 1);
  let targetModuleId = null;
  let arch = lhs;
  const colon = lhs.indexOf(':');
  if (colon > 0) {
    targetModuleId = lhs.slice(0, colon);
    arch = lhs.slice(colon + 1);
  }
  if (!arch) throw new Error(`invalid --artifact spec (missing arch): ${spec}`);
  const { tarball, mfOrDir } = parseTarballManifestPair(rest, '--artifact');
  return { targetModuleId, arch, tarball, mfOrDir };
}

function normalizeCatalogModule(raw) {
  if (!raw || typeof raw !== 'object' || !raw.id) {
    throw new Error('catalog module entry missing id');
  }
  const artifacts = sortObjectKeys(raw.artifacts || {});
  if (Object.keys(artifacts).length === 0) {
    throw new Error(`catalog module '${raw.id}' has no artifacts`);
  }
  // Keep keys strictly aligned with zora_module::CatalogModule (deny_unknown_fields).
  const entry = {
    id: raw.id,
    name: raw.name || raw.display_name || raw.id,
    description: raw.description || '',
    version: raw.version,
    kind: raw.kind,
    scope: raw.scope || 'local',
    min_zorad_version: raw.min_zorad_version || null,
    homepage: typeof raw.homepage === 'string' && raw.homepage ? raw.homepage : null,
    changelog: typeof raw.changelog === 'string' && raw.changelog ? raw.changelog : null,
    artifacts,
  };
  if (Array.isArray(raw.versions) && raw.versions.length > 0) {
    entry.versions = raw.versions;
  }
  return entry;
}

function loadModuleEntryFile(filePath, defaultBaseUrl, defaultHomepage, defaultChangelog) {
  const raw = JSON.parse(fs.readFileSync(filePath, 'utf8'));
  // Descriptor form: { manifest, base_url?, homepage?, changelog?, artifacts }
  if (typeof raw.manifest === 'string' && raw.manifest) {
    const baseManifest = JSON.parse(fs.readFileSync(raw.manifest, 'utf8'));
    const entryBaseUrl = String(raw.base_url || defaultBaseUrl || '').replace(/\/+$/, '');
    const artifacts = {};
    if (Array.isArray(raw.artifacts)) {
      for (const spec of raw.artifacts) {
        const parsed = parseArtifactSpec(spec);
        const built = buildArtifactRecord(parsed.tarball, parsed.mfOrDir, entryBaseUrl);
        artifacts[parsed.arch] = built.record;
      }
    } else if (raw.artifacts && typeof raw.artifacts === 'object') {
      for (const [arch, val] of Object.entries(raw.artifacts)) {
        if (typeof val === 'string') {
          const { tarball, mfOrDir } = parseTarballManifestPair(val, `artifacts.${arch}`);
          artifacts[arch] = buildArtifactRecord(tarball, mfOrDir, entryBaseUrl).record;
        } else if (val && typeof val === 'object' && val.tarball && val.manifest) {
          artifacts[arch] = buildArtifactRecord(val.tarball, val.manifest, entryBaseUrl).record;
        } else if (val && typeof val === 'object' && val.url && val.archive_sha256) {
          artifacts[arch] = val;
        } else {
          throw new Error(`invalid artifact descriptor for ${filePath}:${arch}`);
        }
      }
    }
    return normalizeCatalogModule({
      id: baseManifest.id,
      name: baseManifest.display_name || baseManifest.id,
      description: baseManifest.description || '',
      version: baseManifest.version,
      kind: baseManifest.kind,
      scope: baseManifest.scope || 'local',
      min_zorad_version: baseManifest.min_zorad_version || null,
      homepage: raw.homepage !== undefined ? raw.homepage : defaultHomepage,
      changelog: raw.changelog !== undefined ? raw.changelog : defaultChangelog,
      artifacts,
      versions: raw.versions,
    });
  }
  return normalizeCatalogModule({
    ...raw,
    homepage: raw.homepage !== undefined ? raw.homepage : defaultHomepage,
    changelog: raw.changelog !== undefined ? raw.changelog : defaultChangelog,
  });
}

function pickPerModuleOpt(optVal, idx, total) {
  if (optVal === undefined || optVal === true) return null;
  if (Array.isArray(optVal)) {
    if (optVal.length === 1) return optVal[0] || null;
    if (optVal.length !== total) {
      throw new Error(`option count (${optVal.length}) must be 1 or match --manifest count (${total})`);
    }
    return optVal[idx] || null;
  }
  return typeof optVal === 'string' && optVal ? optVal : null;
}

export function cmdBuildIndex(opts) {
  const outPath = opts.out;
  const manifestPaths = asArray(opts.manifest);
  const moduleEntryPaths = asArray(opts['module-entry']);
  const baseUrl = String(opts['base-url'] || '').replace(/\/+$/, '');
  const artifactSpecs = asArray(opts.artifact);
  const x86Metas = asArray(opts['x86-meta']);
  const arm64Metas = asArray(opts['arm64-meta']);

  if (!outPath || (manifestPaths.length === 0 && moduleEntryPaths.length === 0)) {
    throw new Error(
      'usage: sign-catalog.mjs build-index --out <index.json> (--manifest <manifest.json> --base-url <https://...> --artifact <[modId:]arch>=<tarball>:<manifest-or-dir> | --module-entry <entry.json>)'
    );
  }
  if (manifestPaths.length > 0 && !baseUrl.startsWith('https://')) {
    throw new Error(`--base-url must start with https:// (got ${baseUrl})`);
  }
  if (manifestPaths.length > 0 && artifactSpecs.length === 0 && x86Metas.length === 0 && arm64Metas.length === 0) {
    throw new Error('at least one --artifact (or --x86-meta / --arm64-meta) is required with --manifest');
  }

  const modules = [];
  const defaultHomepage = typeof opts.homepage === 'string' && opts.homepage ? opts.homepage : null;
  const defaultChangelog = typeof opts.changelog === 'string' && opts.changelog ? opts.changelog : null;

  if (manifestPaths.length > 0) {
    const modContexts = manifestPaths.map((mp, idx) => {
      const baseManifest = JSON.parse(fs.readFileSync(mp, 'utf8'));
      return {
        manifest: baseManifest,
        homepage: pickPerModuleOpt(opts.homepage, idx, manifestPaths.length),
        changelog: pickPerModuleOpt(opts.changelog, idx, manifestPaths.length),
        artifacts: {},
      };
    });
    const byId = new Map();
    for (const ctx of modContexts) {
      if (byId.has(ctx.manifest.id)) {
        throw new Error(`duplicate --manifest module id '${ctx.manifest.id}'`);
      }
      byId.set(ctx.manifest.id, ctx);
    }

    const attachMetaList = (arch, metaList, flagName) => {
      if (metaList.length === 0) return;
      if (metaList.length !== modContexts.length) {
        throw new Error(`${flagName} count (${metaList.length}) must match --manifest count (${modContexts.length})`);
      }
      for (let i = 0; i < metaList.length; i++) {
        const { tarball, mfOrDir } = parseTarballManifestPair(metaList[i], flagName);
        const built = buildArtifactRecord(tarball, mfOrDir, baseUrl);
        modContexts[i].artifacts[arch] = built.record;
      }
    };
    attachMetaList('x86_64', x86Metas, '--x86-meta');
    attachMetaList('aarch64', arm64Metas, '--arm64-meta');

    for (const spec of artifactSpecs) {
      const parsed = parseArtifactSpec(spec);
      const built = buildArtifactRecord(parsed.tarball, parsed.mfOrDir, baseUrl);
      let targetCtx = null;
      if (parsed.targetModuleId) {
        targetCtx = byId.get(parsed.targetModuleId);
        if (!targetCtx) {
          throw new Error(`--artifact references unknown module id '${parsed.targetModuleId}': ${spec}`);
        }
      } else if (modContexts.length === 1) {
        targetCtx = modContexts[0];
      } else if (built.moduleId && byId.has(built.moduleId)) {
        targetCtx = byId.get(built.moduleId);
      } else {
        throw new Error(
          `cannot match --artifact '${spec}' to a --manifest module (found manifest id '${built.moduleId || ''}')`
        );
      }
      targetCtx.artifacts[parsed.arch] = built.record;
    }

    for (const ctx of modContexts) {
      modules.push(normalizeCatalogModule({
        id: ctx.manifest.id,
        name: ctx.manifest.display_name || ctx.manifest.id,
        description: ctx.manifest.description || '',
        version: ctx.manifest.version,
        kind: ctx.manifest.kind,
        scope: ctx.manifest.scope || 'local',
        min_zorad_version: ctx.manifest.min_zorad_version || null,
        homepage: ctx.homepage,
        changelog: ctx.changelog,
        artifacts: ctx.artifacts,
      }));
    }
  }

  for (const entryPath of moduleEntryPaths) {
    modules.push(loadModuleEntryFile(entryPath, baseUrl, defaultHomepage, defaultChangelog));
  }

  const seenIds = new Set();
  for (const m of modules) {
    if (seenIds.has(m.id)) {
      throw new Error(`duplicate catalog module id '${m.id}'`);
    }
    seenIds.add(m.id);
  }
  // Sort modules by ID to match zora_module::CatalogIndex::signing_bytes().
  modules.sort((a, b) => cmpUtf8(a.id, b.id));

  const generatedAt = opts['generated-at']
    ? Number(opts['generated-at'])
    : Math.floor(Date.now() / 1000);
  if (!Number.isInteger(generatedAt) || generatedAt <= 0) {
    throw new Error(`invalid --generated-at value: ${opts['generated-at']}`);
  }
  const index = {
    schema_version: 1,
    generated_at: generatedAt,
    modules,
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
  process.stdout.write(`wrote ${outPath} (modules=${modules.length}, signed=${Boolean(index.signature)})\n`);
}

function cmdVerify(opts) {
  const indexPath = opts.index;
  const pubHex = opts['pubkey-hex'];
  if (!indexPath || !pubHex) {
    throw new Error('usage: sign-catalog.mjs verify --index <index.json> --pubkey-hex <64hex> [--manifest <path> ...]');
  }
  const pubKey = loadEd25519PublicKey(pubHex);
  const index = JSON.parse(fs.readFileSync(indexPath, 'utf8'));
  if (!index.signature || !verifyEd25519(catalogSigningBytes(index), index.signature, pubKey)) {
    throw new Error('catalog index signature verification failed');
  }
  for (const manifestPath of asArray(opts.manifest)) {
    const manifest = JSON.parse(fs.readFileSync(manifestPath, 'utf8'));
    if (!manifest.signature || !verifyEd25519(manifestSigningBytes(manifest), manifest.signature, pubKey)) {
      throw new Error(`manifest signature verification failed: ${manifestPath}`);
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

  // Multi-module build-index round-trip (repeatable --manifest + --module-entry + legacy single-module).
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'zora-catalog-selftest-'));
  try {
    const seedHex = seed.toString('hex');
    const mkModuleFixture = (id, slug, version, scope, displayName) => {
      const baseManifestPath = path.join(tmpDir, `${slug}-base.json`);
      const mfBase = {
        id,
        version,
        kind: 'l2',
        scope,
        min_zorad_version: '4.5.0',
        display_name: displayName,
        description: `${displayName} module`,
        read_actions: ['status'],
        write_actions: ['config_set'],
        allowed_paths: ['data'],
        ui_entry: 'ui/index.html',
        sha256: '0'.repeat(64),
        signature: null,
        limits: { mem_mb: 32, rpc_timeout_ms: 5000, job_timeout_ms: 15000 },
      };
      fs.writeFileSync(baseManifestPath, `${JSON.stringify(mfBase, null, 2)}\n`, 'utf8');
      const arches = {};
      for (const arch of ['x86_64', 'aarch64']) {
        const pkgDir = path.join(tmpDir, `${slug}-${arch}`);
        fs.mkdirSync(path.join(pkgDir, 'bin'), { recursive: true });
        const binPath = path.join(pkgDir, 'bin', slug);
        fs.writeFileSync(binPath, Buffer.from(`${slug}-${arch}-bin`));
        fs.chmodSync(binPath, 0o755);
        fs.writeFileSync(path.join(pkgDir, 'manifest.json'), `${JSON.stringify(mfBase, null, 2)}\n`, 'utf8');
        cmdPreparePkg({ dir: pkgDir, 'key-hex': seedHex });
        const tarPath = path.join(tmpDir, `${slug}-${arch}-musl.tar.gz`);
        fs.writeFileSync(tarPath, Buffer.from(`fake-tar-${slug}-${arch}`));
        arches[arch] = { tarPath, manifestPath: path.join(pkgDir, 'manifest.json') };
      }
      return { baseManifestPath, arches };
    };

    const apFix = mkModuleFixture('zora.ap.ssh', 'zora-mod-ap-ssh', '0.1.3', 'remote', 'AP SSH');
    const grFix = mkModuleFixture('zora.game.radar', 'zora-mod-game-radar', '0.1.0', 'local', 'Game Radar');

    // Pass reverse order (game.radar before ap.ssh) to verify ID sorting before signing.
    const multiOut = path.join(tmpDir, 'multi-index.json');
    cmdBuildIndex({
      out: multiOut,
      manifest: [grFix.baseManifestPath, apFix.baseManifestPath],
      'base-url': 'https://github.com/rheatin/zora-modules/releases/download/v0.2.0',
      homepage: 'https://github.com/rheatin/zora-modules',
      'generated-at': '1798625000',
      'key-hex': seedHex,
      artifact: [
        `x86_64=${grFix.arches.x86_64.tarPath}:${grFix.arches.x86_64.manifestPath}`,
        `aarch64=${grFix.arches.aarch64.tarPath}:${grFix.arches.aarch64.manifestPath}`,
        `x86_64=${apFix.arches.x86_64.tarPath}:${apFix.arches.x86_64.manifestPath}`,
        `aarch64=${apFix.arches.aarch64.tarPath}:${apFix.arches.aarch64.manifestPath}`,
      ],
    });
    const multiParsed = JSON.parse(fs.readFileSync(multiOut, 'utf8'));
    assert(multiParsed.modules.length === 2, 'multi-module index has 2 modules');
    assert(multiParsed.modules[0].id === 'zora.ap.ssh', 'modules sorted by id [0]');
    assert(multiParsed.modules[1].id === 'zora.game.radar', 'modules sorted by id [1]');
    assert(Object.keys(multiParsed.modules[0].artifacts).join(',') === 'aarch64,x86_64', 'artifacts sorted by arch');
    assert(verifyEd25519(catalogSigningBytes(multiParsed), multiParsed.signature, pubKey), 'multi-module index verifies');
    const reordered = { ...multiParsed, modules: [multiParsed.modules[1], multiParsed.modules[0]] };
    assert(verifyEd25519(catalogSigningBytes(reordered), multiParsed.signature, pubKey), 'canonical signing bytes ignore input order');
    const tamperedMulti = {
      ...multiParsed,
      modules: [multiParsed.modules[0], { ...multiParsed.modules[1], version: '9.9.9' }],
    };
    assert(!verifyEd25519(catalogSigningBytes(tamperedMulti), multiParsed.signature, pubKey), 'tampering second module invalidates signature');

    // Repeatable --module-entry descriptor round-trip must produce byte-identical signing bytes.
    const entryGrPath = path.join(tmpDir, 'entry-gr.json');
    const entryApPath = path.join(tmpDir, 'entry-ap.json');
    fs.writeFileSync(entryGrPath, JSON.stringify({
      manifest: grFix.baseManifestPath,
      artifacts: {
        x86_64: { tarball: grFix.arches.x86_64.tarPath, manifest: grFix.arches.x86_64.manifestPath },
        aarch64: { tarball: grFix.arches.aarch64.tarPath, manifest: grFix.arches.aarch64.manifestPath },
      },
    }), 'utf8');
    fs.writeFileSync(entryApPath, JSON.stringify({
      manifest: apFix.baseManifestPath,
      artifacts: {
        x86_64: { tarball: apFix.arches.x86_64.tarPath, manifest: apFix.arches.x86_64.manifestPath },
        aarch64: { tarball: apFix.arches.aarch64.tarPath, manifest: apFix.arches.aarch64.manifestPath },
      },
    }), 'utf8');
    const entryOut = path.join(tmpDir, 'entry-index.json');
    cmdBuildIndex({
      out: entryOut,
      'module-entry': [entryGrPath, entryApPath],
      'base-url': 'https://github.com/rheatin/zora-modules/releases/download/v0.2.0',
      homepage: 'https://github.com/rheatin/zora-modules',
      'generated-at': '1798625000',
      'key-hex': seedHex,
    });
    const entryParsed = JSON.parse(fs.readFileSync(entryOut, 'utf8'));
    assert(entryParsed.signature === multiParsed.signature, '--module-entry produces identical catalog signature');

    // Legacy single-module CLI compatibility check.
    const singleOut = path.join(tmpDir, 'single-index.json');
    cmdBuildIndex({
      out: singleOut,
      manifest: apFix.baseManifestPath,
      'base-url': 'https://github.com/rheatin/zora-modules/releases/download/v0.1.3',
      homepage: 'https://github.com/rheatin/zora-modules',
      'generated-at': '1798625000',
      'key-hex': seedHex,
      artifact: `x86_64=${apFix.arches.x86_64.tarPath}:${apFix.arches.x86_64.manifestPath}`,
    });
    const singleParsed = JSON.parse(fs.readFileSync(singleOut, 'utf8'));
    assert(singleParsed.modules.length === 1 && singleParsed.modules[0].id === 'zora.ap.ssh', 'legacy single-module build-index works');
    assert(verifyEd25519(catalogSigningBytes(singleParsed), singleParsed.signature, pubKey), 'legacy single-module index verifies');
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }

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
