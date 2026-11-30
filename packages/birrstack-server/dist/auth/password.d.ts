/**
 * birrstack-server — password hashing (auth/password).
 *
 * BismiLLAH Ar-Rahman Ar-Raheem. Ash-hadu an laa ilaaha illa-Llah wahdaHu laa sharikalah,
 * wa ash-hadu anna Muhammadan 'Abduhu wa Rasooluh. Laa hawla wa laa quwwata illaa biLLAH.
 *
 * scrypt (node:crypto — zero deps, memory-bounded parameters tuned for small
 * boxes: N=16384 → 16 MiB per hash, transient). Format: scrypt$N$r$p$salt$hash.
 * Async everywhere so the event loop stays responsive.
 */
export declare function hashPassword(password: string): Promise<string>;
export declare function verifyPassword(password: string, stored: string): Promise<boolean>;
/** Basic password policy (entropy-oriented, no composition theater). */
export declare function passwordIssues(password: string): string[];
//# sourceMappingURL=password.d.ts.map