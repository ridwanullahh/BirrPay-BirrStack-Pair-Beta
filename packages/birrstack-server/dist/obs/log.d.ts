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
export declare function redact(value: unknown, depth?: number): unknown;
export declare class Logger {
    private level;
    private ring;
    private ringSize;
    private ringPos;
    private sink;
    private ns;
    constructor(opts?: LoggerOptions);
    child(ns: string): Logger;
    levelName(): string;
    setLevel(level: LogLevel): void;
    private write;
    trace(msg: string, fields?: LogFields): void;
    debug(msg: string, fields?: LogFields): void;
    info(msg: string, fields?: LogFields): void;
    warn(msg: string, fields?: LogFields): void;
    error(msg: string, fields?: LogFields): void;
    fatal(msg: string, fields?: LogFields): void;
    /** Recent lines, oldest first. */
    recent(count?: number): LogLine[];
}
export declare const log: Logger;
//# sourceMappingURL=log.d.ts.map