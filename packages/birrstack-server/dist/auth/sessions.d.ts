/**
 * birrstack-server — sessions (auth/sessions).
 *
 * BismiLLAH Ar-Rahman Ar-Raheem. Ash-hadu an laa ilaaha illa-Llah wahdaHu laa sharikalah,
 * wa ash-hadu anna Muhammadan 'Abduhu wa Rasooluh. Laa hawla wa laa quwwata illaa biLLAH.
 *
 * Server-side session store: hashed token at rest (SHA-256), bounded size with
 * LRU eviction + sweep (SPEC §6). Sessions are memory-resident by default;
 * a durable store adapter can be plugged (e.g. Lightbase) for multi-instance.
 */
import type { Principal } from './principal.js';
export interface Session {
    id: string;
    tokenHash: string;
    principal: Principal;
    createdAt: number;
    lastSeen: number;
    expiresAt: number;
    ip?: string;
    ua?: string;
}
export declare class SessionStore {
    private maxSessions;
    private defaultTtlMs;
    private byId;
    private byUser;
    /** O(1) token-hash → session index (bounded by byId) */
    private byHash;
    private sweepTimer;
    constructor(maxSessions?: number, defaultTtlMs?: number);
    private static hash;
    create(principal: Principal, opts?: {
        ttlMs?: number;
        ip?: string;
        ua?: string;
    }): {
        token: string;
        session: Session;
    };
    /** Validate token → session (touch lastSeen). O(1) via hash index; constant-time compare. */
    get(token: string): Session | null;
    destroy(sessionId: string): void;
    destroyAllForUser(sub: string): number;
    /** Revoke everything (master-key rotation). */
    destroyAll(): number;
    count(): number;
    private sweep;
    stop(): void;
}
//# sourceMappingURL=sessions.d.ts.map