#!/usr/bin/env node
// BismiLLAH — strict guard: the api backend must NEVER deploy to Cloudflare (zero workers doctrine). Hijri 1448 AH.
//
// Scans the WHOLE repo for Cloudflare Worker vectors (each one = exit 1):
//   a. any file named `_worker.js` / `_worker.mjs` anywhere  (CF Pages Advanced Mode = a Worker)
//   b. any `functions/` directory at repo root or frontend root that contains
//      .js/.mjs/.ts files  (CF Pages Functions = Workers)
//   c. any wrangler.toml / wrangler.json / wrangler.jsonc that defines a `main`
//      key (Worker entrypoint)
//   d. any package.json script (root or frontend) whose value contains
//      `wrangler deploy` or `wrangler dev`  —  (`wrangler pages deploy` /
//      `wrangler pages dev` is printed as a WARNING but is NOT a failure)
//   e. any `_worker.js` / `_worker.mjs` inside a build output dir at the
//      frontend root (dist/, out/, or .output/public for the Nuxt static
//      plane) if that dir exists at runtime
//
// Zero dependencies. Node >= 18. Safe to run from the repo root, the frontend
// root, or anywhere else — every path resolves from this file's own location.
//
// PASS: zero workers, zero Pages Functions, zero _worker.js vectors.
// FAIL: print the violating paths and exit 1 — fix the vector before deploying.
import { existsSync, lstatSync, readFileSync, readdirSync } from 'node:fs';
import { basename, dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const SCRIPT_DIR = dirname(fileURLToPath(import.meta.url));
const FRONTEND_ROOT = resolve(SCRIPT_DIR, '..');

// ---- repo root: walk up from this script until a `.git` dir/file is found ----
let repoRoot = null;
{
  let dir = FRONTEND_ROOT;
  for (;;) {
    if (existsSync(join(dir, '.git'))) { repoRoot = dir; break; }
    const parent = dirname(dir);
    if (parent === dir) break;
    dir = parent;
  }
  if (!repoRoot) repoRoot = process.cwd(); // fallback: cwd
}
const REPO_NAME = basename(repoRoot);

// Dirs carved out of the whole-repo worker scan (build outputs are re-checked
// specifically by check (e) when they exist).
const SCAN_SKIP = new Set(['node_modules', '.git', 'dist', 'out', 'build', '.output', '.next']);

const violations = [];
const warnings = [];

// ---------------- helpers ----------------
function walk(dir, skip, visit) {
  let entries;
  try { entries = readdirSync(dir, { withFileTypes: true }); } catch { return; }
  for (const ent of entries) {
    const p = join(dir, ent.name);
    let st = null;
    try { st = lstatSync(p); } catch { continue; }
    if (st.isSymbolicLink()) continue; // never follow links (loop safety)
    if (st.isDirectory()) {
      if (skip.has(ent.name)) continue;
      walk(p, skip, visit);
    } else if (st.isFile()) {
      visit(p, ent.name);
    }
  }
}

function rel(p) {
  return p.startsWith(repoRoot + '/') ? p.slice(repoRoot.length + 1) : p;
}

function isWorkerFileName(name) {
  return name === '_worker.js' || name === '_worker.mjs';
}

function readJsonSafe(p) {
  try { return JSON.parse(readFileSync(p, 'utf8')); } catch { return null; }
}

// ---- (c) wrangler config `main` detection ----
function wranglerDefinesMain(file) {
  const content = readFileSync(file, 'utf8');
  if (file.endsWith('.toml')) {
    // worker entry: a top-level (or table-level) `main =` key
    return /^\s*main\s*=/m.test(content);
  }
  // json / jsonc: strict parse first; if it fails (comments), strip // line
  // comments and retry; if still unparseable, fall back to a key regex.
  try {
    return Object.prototype.hasOwnProperty.call(JSON.parse(content), 'main');
  } catch { /* try jsonc fallback */ }
  try {
    const stripped = content.replace(/^[ \t]*\/\/.*$/gm, '');
    return Object.prototype.hasOwnProperty.call(JSON.parse(stripped), 'main');
  } catch { /* regex fallback */ }
  return /^[ \t]*"main"[ \t]*:/m.test(content);
}

// ---------------- scan ----------------
// (a) any _worker.js / _worker.mjs anywhere (source tree)
walk(repoRoot, SCAN_SKIP, (p, name) => {
  if (isWorkerFileName(name)) violations.push(`${rel(p)}  — _worker file (CF Pages Advanced Mode = a Worker)`);
});

// (b) functions/ directories at repo root or frontend root holding code files
for (const base of new Set([repoRoot, FRONTEND_ROOT])) {
  const fdir = join(base, 'functions');
  if (!existsSync(fdir)) continue;
  let st = null;
  try { st = lstatSync(fdir); } catch { continue; }
  if (!st.isDirectory()) continue;
  walk(fdir, new Set(['node_modules']), (p, name) => {
    if (/\.(js|mjs|ts)$/.test(name)) {
      violations.push(`${rel(p)}  — code inside a functions/ directory (CF Pages Functions = Workers)`);
    }
  });
}

// (c) wrangler configs defining a `main` worker entry
walk(repoRoot, SCAN_SKIP, (p, name) => {
  if (name === 'wrangler.toml' || name === 'wrangler.json' || name === 'wrangler.jsonc') {
    if (wranglerDefinesMain(p)) {
      violations.push(`${rel(p)}  — wrangler config defines a \`main\` worker entrypoint`);
    }
  }
});

// (d) package.json script deploy vectors (root + frontend, deduped)
for (const pj of new Set([join(repoRoot, 'package.json'), join(FRONTEND_ROOT, 'package.json')])) {
  if (!existsSync(pj)) continue;
  const pkg = readJsonSafe(pj);
  if (!pkg || typeof pkg.scripts !== 'object' || pkg.scripts === null) continue;
  for (const [script, value] of Object.entries(pkg.scripts)) {
    const v = String(value);
    if (v.includes('wrangler pages deploy') || v.includes('wrangler pages dev')) {
      warnings.push(`${rel(pj)} script "${script}" = "${v}"  — uses \`wrangler pages\` (static-plane direct upload; allowed, warning only)`);
    } else if (v.includes('wrangler deploy') || v.includes('wrangler dev')) {
      violations.push(`${rel(pj)} script "${script}" = "${v}"  — package.json script deploys a Worker (\`wrangler deploy\`/\`wrangler dev\`)`);
    }
  }
}

// (e) build output dirs at the frontend root, if they exist at runtime
//     (dist/ or out/ per fleet standard; .output/public = Nuxt static plane)
for (const outDir of ['dist', 'out', join('.output', 'public')]) {
  const dir = resolve(FRONTEND_ROOT, outDir);
  if (!existsSync(dir)) continue;
  let st = null;
  try { st = lstatSync(dir); } catch { continue; }
  if (!st.isDirectory()) continue; // symlinked dist (Nuxt) is covered via .output/public above
  walk(dir, new Set(['node_modules']), (p, name) => {
    if (isWorkerFileName(name)) {
      violations.push(`${rel(p)}  — _worker file inside build output "${outDir}/"`);
    }
  });
}

// ---------------- verdict ----------------
console.log(`[cf-guard] repo root : ${repoRoot}`);
console.log(`[cf-guard] frontend  : ${FRONTEND_ROOT}`);
for (const w of warnings) console.log(`[cf-guard] WARNING (non-fatal): ${w}`);
for (const v of violations) console.error(`[cf-guard] VIOLATION: ${v}`);

if (violations.length > 0) {
  console.error('');
  console.error(`FAIL: api backends and workers must NEVER deploy to Cloudflare. Remove the vector above before deploying this frontend.`);
  process.exit(1);
}

console.log(`BismiLLAH — no-CF-backend guard PASS (${REPO_NAME}): zero workers, zero Pages Functions, zero _worker.js vectors.`);
process.exit(0);
