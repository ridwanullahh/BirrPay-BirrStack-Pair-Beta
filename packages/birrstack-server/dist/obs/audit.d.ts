/**
 * birrstack-server — audit trail (obs/audit).
 *
 * BismiLLAH Ar-Rahman Ar-Raheem. Ash-hadu an laa ilaaha illa-Llah wahdaHu laa sharikalah,
 * wa ash-hadu anna Muhammadan 'Abduhu wa Rasooluh. Laa hawla wa laa quwwata illaa biLLAH.
 *
 * Structured audit trail for auth events, permission denials, admin mutations,
 * secret access (SPEC §5.9). Bounded ring (never grows past cap); optional sink
 * (e.g. Lightbase collection) fire-and-forget with bounded in-flight queue.
 * Redaction-friendly: callers must not pass secrets; records are size-capped.
 */
export interface AuditEvent {
    ts: number;
    app: string;
    kind: string;
    detail?: Record<string, unknown>;
}
export interface AuditOptions {
    /** optional async sink (fire-and-forget); return value ignored */
    sink?: (event: AuditEvent) => void | Promise<void>;
    /** max sink queue depth (drops beyond — never memory-bounds) */
    sinkQueueCap?: number;
}
export declare class AuditTrail {
    private ring;
    private sinkQueue;
    private draining;
    private readonly cap;
    private readonly sink?;
    private readonly sinkQueueCap;
    private counts;
    constructor(cap?: number, opts?: AuditOptions);
    record(app: string, kind: string, detail?: Record<string, unknown>): void;
    /** most recent events, newest first; optionally filtered by app */
    recent(limit?: number, app?: string): AuditEvent[];
    stats(): {
        recorded: number;
        ring: number;
        kinds: Record<string, number>;
    };
    private drainSink;
    stop(): void;
}
//# sourceMappingURL=audit.d.ts.map