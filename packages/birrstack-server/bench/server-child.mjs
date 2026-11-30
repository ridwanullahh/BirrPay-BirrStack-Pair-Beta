#!/usr/bin/env node
/**
 * bench/server-child.mjs — the measured process. BismiLLAH.
 * Boots the full fleet (6 mounts × 25 routes) and reports its port.
 */
import { createBirrServer, defineApp } from '../dist/index.js';

function makeApp(name, nRoutes) {
  const routes = [];
  for (let i = 0; i < nRoutes; i++) {
    routes.push({
      method: 'GET', path: `/res${i}`, auth: i % 5 === 0 ? 'public' : 'any',
      handler: () => ({ app: name, route: i, ts: Date.now() }),
    });
  }
  return defineApp({ name, mount: `/${name}`, version: '1.0.0', env: [], routes });
}

const apps = ['iqroh', 'birrpubs', 'lughoh', 'birrrecharge', 'birrpubslab', 'birrteachers'].map((n) => makeApp(n, 25));
const server = createBirrServer(
  { port: 0, host: '127.0.0.1', trustProxy: true, cors: { origins: ['*'] }, title: 'Bench Fleet' },
  apps,
);
const { token } = server.apiKeys.create('bench-admin', ['admin'], ['*']);
const { port } = await server.listen();
process.stdout.write(`READY PORT=${port} TOKEN=${token}\n`);

const shutdown = async () => {
  await server.close();
  process.exit(0);
};
process.on('SIGTERM', () => void shutdown());
process.on('SIGINT', () => void shutdown());
