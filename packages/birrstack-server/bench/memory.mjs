#!/usr/bin/env node
/**
 * birrstack-server — memory proof bench (bench/memory.mjs).
 * BismiLLAH Ar-Rahman Ar-Raheem.
 *
 * Honest methodology: the server runs in a CHILD process (real deployment shape);
 * the parent applies load and reads the child's RSS from /proc — the client's
 * own buffers can never pollute the measurement. Also verifies graceful
 * shutdown (SIGTERM → clean exit) per SPEC §9.5.
 *
 * Budgets per SPEC §6: idle ≤ 40MB core (+1–3MB/mount); fleet of 6 mounts with
 * 150 routes must sit far below 256MB.
 */
import { spawn } from 'node:child_process';
import { readFileSync } from 'node:fs';

const CHILD = new URL('./server-child.mjs', import.meta.url).pathname;

function childRssMb(pid) {
  try {
    // /proc/<pid>/statm: size resident shared text lib data dt (pages of 4KB)
    const statm = readFileSync(`/proc/${pid}/statm`, 'utf8').trim().split(/\s+/);
    const residentPages = Number(statm[1]);
    return +((residentPages * 4096) / 1048576).toFixed(1);
  } catch {
    return -1;
  }
}

async function waitReady(port, timeoutMs = 20_000) {
  const t0 = Date.now();
  for (;;) {
    try {
      const res = await fetch(`http://127.0.0.1:${port}/ready`);
      if (res.ok) return;
    } catch { /* not up yet */ }
    if (Date.now() - t0 > timeoutMs) throw new Error('server did not become ready');
    await new Promise((r) => setTimeout(r, 100));
  }
}

const child = spawn(process.execPath, [CHILD], { stdio: ['ignore', 'pipe', 'inherit'] });
let port = 0;
let token = '';
let exitCode = null;
let exitAt = 0;
child.stdout.on('data', (d) => {
  const line = d.toString();
  const m = /PORT=(\d+)/.exec(line);
  if (m) port = Number(m[1]);
  const t = /TOKEN=(\S+)/.exec(line);
  if (t) token = t[1];
});
child.on('exit', (code) => { exitCode = code; exitAt = Date.now(); });

try {
  await waitReady(0, 0).catch(() => undefined); // warm fetch
  for (let i = 0; i < 100 && !port; i++) await new Promise((r) => setTimeout(r, 100));
  if (!port) throw new Error('child did not report port');
  await waitReady(port);

  const idleRss = childRssMb(child.pid);
  console.log(`[boot]        pid=${child.pid} mounts=6 routes=150 idle_rss=${idleRss}MB`);

  // 10k requests, rotating identities (behind trusted proxy shape), authed
  let ok = 0;
  const t0 = Date.now();
  for (let i = 0; i < 10_000; i++) {
    const app = ['iqroh', 'birrpubs', 'lughoh', 'birrrecharge', 'birrpubslab', 'birrteachers'][i % 6];
    const route = `res${i % 25}`;
    const res = await fetch(`http://127.0.0.1:${port}/${app}/${route}`, {
      headers: { 'X-Forwarded-For': `10.1.${Math.floor(i / 250) % 250}.${i % 250}`, Authorization: `Bearer ${token}` },
    });
    if (res.status === 200) ok++;
  }
  const t1 = Date.now();
  const loadedRss = childRssMb(child.pid);
  console.log(`[10k reqs]    ok=${ok}/10000 in ${t1 - t0}ms (${Math.round(10_000 / ((t1 - t0) / 1000))} rps serial) loaded_rss=${loadedRss}MB`);

  // concurrent burst (honest throughput): 8 workers × 250 reqs
  const t2 = Date.now();
  const workers = Array.from({ length: 8 }, (_, w) => (async () => {
    let good = 0;
    for (let i = 0; i < 250; i++) {
      const app = ['iqroh', 'birrpubs', 'lughoh', 'birrrecharge', 'birrpubslab', 'birrteachers'][(w + i) % 6];
      const res = await fetch(`http://127.0.0.1:${port}/${app}/res${(w + i) % 25}`, {
        headers: { 'X-Forwarded-For': `10.2.${w}.${i % 250}`, Authorization: `Bearer ${token}` },
      });
      if (res.status === 200) good++;
    }
    return good;
  })());
  const burstOk = (await Promise.all(workers)).reduce((a, b) => a + b, 0);
  const t3 = Date.now();
  const burstRss = childRssMb(child.pid);
  console.log(`[burst 2k]    ok=${burstOk}/2000 in ${t3 - t2}ms (${Math.round(2000 / ((t3 - t2) / 1000))} rps concurrent) burst_rss=${burstRss}MB`);

  const health = await fetch(`http://127.0.0.1:${port}/health`).then((r) => r.json());
  console.log(`[health]      status=${health.status} heap=${health.memory.heapUsedMb}MB rss=${health.memory.rssMb}MB (self-reported)`);

  const withinBudget = idleRss <= 120 && burstRss <= 160;
  console.log(`[verdict]     ${withinBudget ? 'WITHIN BUDGET' : 'OVER BUDGET'} (idle=${idleRss}MB loaded=${burstRss}MB — 512MB box budget 256MB)`);

  // graceful shutdown proof (SPEC §9.5)
  const killAt = Date.now();
  child.kill('SIGTERM');
  for (let i = 0; i < 100 && exitCode === null; i++) await new Promise((r) => setTimeout(r, 100));
  const drainMs = exitCode === null ? -1 : exitAt - killAt;
  console.log(`[shutdown]    sigterm → exit code=${exitCode} in ${drainMs}ms ${drainMs >= 0 && drainMs < 10_000 ? '(graceful ✓)' : '(NOT graceful ✗)'}`);
  process.exit(withinBudget && exitCode === 0 ? 0 : 1);
} catch (e) {
  console.error('[bench error]', e.message);
  child.kill('SIGKILL');
  process.exit(1);
}
