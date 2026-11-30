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

import { createCipheriv, createDecipheriv, randomBytes, scryptSync } from 'node:crypto';
import { safeEqual } from './util.js';

const PREFIX = 'birrv1.';

function deriveMaster(vaultKey: string | Buffer, salt: Buffer): Buffer {
  // scrypt N=2^14, r=8, p=1 → 32-byte key. One-time per secret op; bounded memory.
  return scryptSync(vaultKey, salt, 32, { N: 16384, r: 8, p: 1, maxmem: 64 * 1024 * 1024 });
}

export interface VaultStatus {
  enabled: boolean;
  sealedCount: number;
}

export class Vault {
  private master: Buffer | null = null;
  private sealedCount = 0;

  constructor(vaultKey?: string) {
    const key = vaultKey ?? process.env.BIRR_VAULT_KEY;
    if (key && key.length >= 16) {
      this.master = Buffer.from(key, 'utf8');
    }
  }

  get enabled(): boolean {
    return this.master !== null;
  }

  status(): VaultStatus {
    return { enabled: this.enabled, sealedCount: this.sealedCount };
  }

  /** Seal a secret string. Returns `birrv1.…` or throws if vault disabled. */
  seal(plain: string): string {
    if (!this.master) throw new Error('vault disabled: set BIRR_VAULT_KEY to enable sealing');
    const salt = randomBytes(16);
    const key = deriveMaster(this.master, salt);
    const iv = randomBytes(12);
    const cipher = createCipheriv('aes-256-gcm', key, iv);
    const ct = Buffer.concat([cipher.update(plain, 'utf8'), cipher.final()]) as Buffer;
    const tag = cipher.getAuthTag();
    this.sealedCount++;
    key.fill(0);
    return PREFIX + [salt.toString('base64url'), iv.toString('base64url'), tag.toString('base64url'), ct.toString('base64url')].join('.');
  }

  /** Open a sealed string. Plain (non-prefixed) strings pass through untouched. */
  open(value: string): string {
    if (!value.startsWith(PREFIX)) return value;
    if (!this.master) throw new Error('sealed secret encountered but vault disabled');
    const [, saltB, ivB, tagB, ctB] = value.split('.');
    const salt = Buffer.from(saltB!, 'base64url');
    const key = deriveMaster(this.master, salt);
    try {
      const decipher = createDecipheriv('aes-256-gcm', key, Buffer.from(ivB!, 'base64url'));
      decipher.setAuthTag(Buffer.from(tagB!, 'base64url'));
      const out = Buffer.concat([decipher.update(Buffer.from(ctB!, 'base64url')), decipher.final()]) as Buffer;
      this.sealedCount++;
      return out.toString('utf8');
    } finally {
      key.fill(0);
    }
  }

  /** Open if sealed, else pass through; throws on tamper (GCM auth). */
  reveal(value: string): string {
    return this.open(value);
  }

  /** Verify a candidate against a sealed or plain secret, constant-time. */
  verify(candidate: string, stored: string): boolean {
    if (stored.startsWith(PREFIX)) return safeEqual(candidate, this.open(stored));
    return safeEqual(candidate, stored);
  }

  /** Zeroize master key material (SPEC §5.10). */
  zeroize(): void {
    if (this.master) {
      this.master.fill(0);
      this.master = null;
    }
  }
}

/** Environment loader: reads a secret env var, opens if vault-sealed. */
export function secretFromEnv(vault: Vault, name: string): string | undefined {
  const raw = process.env[name];
  if (raw === undefined || raw === '') return undefined;
  return vault.open(raw);
}
