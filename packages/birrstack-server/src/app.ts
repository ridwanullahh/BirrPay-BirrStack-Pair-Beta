/**
 * birrstack-server — app definition (app.ts).
 *
 * BismiLLAH Ar-Rahman Ar-Raheem. Ash-hadu an laa ilaaha illa-Llah wahdaHu laa sharikalah,
 * wa ash-hadu anna Muhammadan 'Abduhu wa Rasooluh. Laa hawla wa laa quwwata illaa biLLAH.
 *
 * defineApp(): the contract apps implement to mount onto a BirrStack Server.
 * Routes (declared auth — deny default), schemas, jobs, cron, lifecycle hooks,
 * runtime env declarations (audited at boot; missing envs degrade honestly).
 */

import type { Handler, RouteDef, RouteAuth } from './http/router.js';
import type { Schema } from './security/validate.js';
import type { RateClass } from './security/ratelimit.js';

export interface RouteSpec extends Omit<RouteDef, 'auth' | 'rate'> {
  auth?: 'public' | 'any' | 'roles' | { roles?: string[]; perms?: string[] };
  rate?: RateClass;
  schema?: Schema;
  /** URLSearchParams-based query validation (GET/DELETE etc.) */
  querySchema?: Schema;
  openapi?: { summary?: string; tag?: string; deprecated?: boolean };
  /** public-GET response cache TTL in seconds (anonymous hits only) */
  cache?: number;
}

export interface AppRuntime {
  /** stable app name, e.g. 'iqroh' */
  name: string;
  /** mount path prefix, e.g. '/iqroh' */
  mount: string;
  version: string;
  /** env var names this app consumes (audited at boot; only these may be read) */
  env: string[];
  routes: RouteSpec[];
  jobs?: Array<{ type: string; description?: string }>;
  cron?: Array<{ name: string; spec: string; run: () => Promise<void> | void }>;
  onBoot?: (ctx: AppBootContext) => Promise<void> | void;
  onDrain?: () => Promise<void> | void;
  /** extra health info surfaced at /health?app=name */
  health?: () => Record<string, unknown>;
}

export interface AppBootContext {
  /** the app's env access (opens vault-sealed values) */
  env(name: string): string | undefined;
  log: { info(msg: string, fields?: Record<string, unknown>): void; warn(msg: string, fields?: Record<string, unknown>): void; error(msg: string, fields?: Record<string, unknown>): void };
}

export interface BirrAppDef extends AppRuntime {
  handler?: Handler;
}

export function defineApp(def: AppRuntime): AppRuntime {
  // normalize routes: convert shorthand auth to RouteAuth
  for (const r of def.routes) {
    const original = r as RouteSpec & { raw?: RouteDef };
    let auth: RouteAuth;
    if (r.auth === 'public') auth = { kind: 'public' };
    else if (!r.auth) auth = { kind: 'roles', roles: [], denyAll: true }; // deny-by-default (SPEC §5.1)
    else if (r.auth === 'any') auth = { kind: 'any' };
    else if (r.auth === 'roles') auth = { kind: 'roles', roles: [] };
    else auth = { kind: 'roles', roles: r.auth.roles ?? [], perms: r.auth.perms ?? [] };
    original.raw = {
      method: r.method,
      path: r.path,
      handler: r.handler,
      load: r.load,
      auth,
      rate: r.rate,
      summary: r.openapi?.summary,
      tag: r.openapi?.tag,
      schema: r.schema,
      cache: r.cache,
    };
  }
  return def;
}

/** Audit env declarations at boot: which declared vars are present/missing. */
export function auditEnv(app: AppRuntime, vault: { open(v: string): string }): { present: string[]; missing: string[]; values: Map<string, string> } {
  const present: string[] = [];
  const missing: string[] = [];
  const values = new Map<string, string>();
  for (const name of app.env) {
    const raw = process.env[name];
    if (raw === undefined || raw === '') { missing.push(name); continue; }
    present.push(name);
    try { values.set(name, vault.open(raw)); } catch { values.set(name, raw); }
  }
  return { present, missing, values };
}

/** Decrypt-on-demand env accessor — plaintext is never retained beyond the call (SPEC §5.2). */
export function envOpener(vault: { open(v: string): string }): (name: string) => string | undefined {
  return (name: string) => {
    const raw = process.env[name];
    if (raw === undefined || raw === '') return undefined;
    try { return vault.open(raw); } catch { return raw; }
  };
}
