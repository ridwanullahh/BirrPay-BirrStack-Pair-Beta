/**
 * birrstack-server — structured logging (obs/log).
 *
 * BismiLLAH Ar-Rahman Ar-Raheem. Ash-hadu an laa ilaaha illa-Llah wahdaHu laa sharikalah,
 * wa ash-hadu anna Muhammadan 'Abduhu wa Rasooluh. Laa hawla wa laa quwwata illaa biLLAH.
 *
 * Design (SPEC §6):
 * - JSON lines to stdout (parseable, ship-friendly).
 * - Bounded in-memory ring buffer for /debug endpoints (default 1000 lines).
 * - REDACTION: values under secret-ish keys are scrubbed before any output.
 * - Levels: trace < debug < info < warn < error < fatal. Env: BIRR_LOG_LEVEL.
 * - Zero dependencies. No per-line allocation beyond one object.
 */

export type LogLevel = 'trace' | 'debug' | 'info' | 'warn' | 'error' | 'fatal';

const LEVEL_ORDER: Record<LogLevel, number> = {
  trace: 10, debug: 20, info: 30, warn: 40, error: 50, fatal: 60,
};

const SECRET_KEY_PATTERN = /(pass|secret|token|key|credential|authorization|cookie|auth|apikey|api_key|signature|password|pwd|seed|private)/i;

export interface LogFields {
  [k: string]: unknown;
}

export interface LogLine {
  t: number;
  level: LogLevel;
  msg: string;
  [k: string]: unknown;
}

export interface LoggerOptions {
  level?: LogLevel;
  ringSize?: number;
  /** Optional sink for audit-grade copies (e.g. Lightbase). */
  sink?: (line: LogLine) => void;
  /** Namespace, e.g. app mount name. */
  ns?: string;
}

/** Recursively scrub secret-looking fields. Returns compact strings only. */
export function redact(value: unknown, depth = 0): unknown {
  if (depth > 4) return '[deep]';
  if (value === null || value === undefined) return value;
  if (typeof value === 'string') return value.length > 512 ? value.slice(0, 512) + '…' : value;
  if (typeof value === 'number' || typeof value === 'boolean') return value;
  if (value instanceof Error) {
    return { name: value.name, message: redact(value.message) };
  }
  if (Array.isArray(value)) {
    return value.length > 50 ? value.slice(0, 50).map((v) => redact(v, depth + 1)) : value.map((v) => redact(v, depth + 1));
  }
  if (typeof value === 'object') {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      out[k] = SECRET_KEY_PATTERN.test(k) ? '[redacted]' : redact(v, depth + 1);
    }
    return out;
  }
  return String(value);
}

export class Logger {
  private level: number;
  private ring: LogLine[];
  private ringSize: number;
  private ringPos = 0;
  private sink: ((line: LogLine) => void) | undefined;
  private ns: string;

  constructor(opts: LoggerOptions = {}) {
    const envLevel = (process.env.BIRR_LOG_LEVEL ?? '') as LogLevel;
    this.level = LEVEL_ORDER[(opts.level ?? (envLevel in LEVEL_ORDER ? envLevel : 'info')) as LogLevel] ?? 30;
    this.ringSize = opts.ringSize ?? 1000;
    this.ring = new Array(this.ringSize);
    this.sink = opts.sink;
    this.ns = opts.ns ?? '';
  }

  child(ns: string): Logger {
    const l = new Logger({ level: this.levelName() as LogLevel, ringSize: 0, ns: this.ns ? this.ns + ':' + ns : ns });
    l.sink = this.sink; // children keep the sink (audit/log fanout must not be dropped)
    return l;
  }

  levelName(): string {
    for (const [name, ord] of Object.entries(LEVEL_ORDER)) if (ord === this.level) return name;
    return 'info';
  }

  setLevel(level: LogLevel): void {
    this.level = LEVEL_ORDER[level] ?? 30;
  }

  private write(level: LogLevel, msg: string, fields?: LogFields): void {
    if (LEVEL_ORDER[level] < this.level) return;
    const line: LogLine = { t: Date.now(), level, msg, ...(this.ns ? { ns: this.ns } : {}), ...(redact(fields ?? {}) as LogFields) };
    if (this.ringSize > 0) {
      this.ring[this.ringPos] = line;
      this.ringPos = (this.ringPos + 1) % this.ringSize;
    }
    try {
      process.stdout.write(JSON.stringify(line) + '\n');
    } catch {
      /* stdout closed — nothing honest we can do */
    }
    if (this.sink) {
      try { this.sink(line); } catch { /* sink failure must never break logging */ }
    }
  }

  trace(msg: string, fields?: LogFields): void { this.write('trace', msg, fields); }
  debug(msg: string, fields?: LogFields): void { this.write('debug', msg, fields); }
  info(msg: string, fields?: LogFields): void { this.write('info', msg, fields); }
  warn(msg: string, fields?: LogFields): void { this.write('warn', msg, fields); }
  error(msg: string, fields?: LogFields): void { this.write('error', msg, fields); }
  fatal(msg: string, fields?: LogFields): void { this.write('fatal', msg, fields); }

  /** Recent lines, oldest first. */
  recent(count = 100): LogLine[] {
    const out: LogLine[] = [];
    const n = Math.min(count, this.ringSize);
    for (let i = 0; i < this.ringSize; i++) {
      const idx = (this.ringPos - n + i + this.ringSize * 2) % this.ringSize;
      const line = this.ring[idx];
      if (line) out.push(line);
    }
    return out;
  }
}

export const log = new Logger({ ns: 'birr' });
