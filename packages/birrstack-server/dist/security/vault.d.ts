/**
 * birrstack-server — secret vault (security/vault).
 *
 * BismiLLAH Ar-Rahman Ar-Raheem. Ash-hadu an laa ilaaha illa-Llah wahdaHu laa sharikalah,
 * wa ash-hadu anna Muhammadan 'Abduhu wa Rasooluh. Laa hawla wa laa quwwata illaa biLLAH.
 *
 * Runtime secret management (SPEC §5.2):
 * - Secrets enter ONLY via environment (no baking).
 * - `BIRR_VAULT_KEY` (32-byte base64/base64/hex/passphrase) enables AES-256-GCM sealing:
 *   sealed format `birrv1.<salt_b64>.<iv_b64>.<tag_b64>.<ct_b64>` (key derived per-secret
 *   via scrypt with random salt — no plaintext key reuse across items).
 * - Decrypted values are per-use; zeroization wipes the master key material on shutdown.
 * - `vault.status()` never returns values, only counts/kinds.
 */
export interface VaultStatus {
    enabled: boolean;
    sealedCount: number;
}
export declare class Vault {
    private master;
    private sealedCount;
    constructor(vaultKey?: string);
    get enabled(): boolean;
    status(): VaultStatus;
    /** Seal a secret string. Returns `birrv1.…` or throws if vault disabled. */
    seal(plain: string): string;
    /** Open a sealed string. Plain (non-prefixed) strings pass through untouched. */
    open(value: string): string;
    /** Open if sealed, else pass through; throws on tamper (GCM auth). */
    reveal(value: string): string;
    /** Verify a candidate against a sealed or plain secret, constant-time. */
    verify(candidate: string, stored: string): boolean;
    /** Zeroize master key material (SPEC §5.10). */
    zeroize(): void;
}
/** Environment loader: reads a secret env var, opens if vault-sealed. */
export declare function secretFromEnv(vault: Vault, name: string): string | undefined;
//# sourceMappingURL=vault.d.ts.map