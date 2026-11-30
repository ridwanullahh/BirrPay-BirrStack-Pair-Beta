#!/usr/bin/env node
/**
 * birrstack-server — CLI (cli.ts): `birr-server`
 *
 * BismiLLAH Ar-Rahman Ar-Raheem. Ash-hadu an laa ilaaha illa-Llah wahdaHu laa sharikalah,
 * wa ash-hadu anna Muhammadan 'Abduhu wa Rasooluh. Laa hawla wa laa quwwata illaa biLLAH.
 *
 * Commands:
 *   birr-server serve <config.mjs>     — boot a server from an app-definition module
 *   birr-server clients <lang> <out>   — generate client SDKs from /openapi.json
 *   birr-server seal <plaintext>       — vault-seal a secret (prints birrv1.…)
 *   birr-server keygen                 — print a fresh base64 32-byte JWT/vault key
 */
import { createBirrServer, generateClient } from './index.js';
import { Vault } from './security/vault.js';
import { randomBytes } from 'node:crypto';
import { writeFileSync } from 'node:fs';
const HELP = `birr-server — BirrStack Server CLI

  birr-server serve <config.mjs>       Boot server (module default-exports { apps, config })
  birr-server clients <lang> <out>     Generate client SDK from running server's /openapi.json
                                       lang: typescript|python|go|swift|kotlin
  birr-server seal <plaintext>         Vault-seal a secret (BIRR_VAULT_KEY required)
  birr-server keygen                   Generate a 32-byte base64 key
`;
async function main() {
    const [cmd, ...args] = process.argv.slice(2);
    if (!cmd || cmd === 'help' || cmd === '--help') {
        process.stdout.write(HELP);
        return;
    }
    if (cmd === 'keygen') {
        process.stdout.write(randomBytes(32).toString('base64') + '\n');
        return;
    }
    if (cmd === 'seal') {
        const plain = args[0];
        if (!plain) {
            process.stderr.write('usage: birr-server seal <plaintext>\n');
            process.exit(1);
        }
        const vault = new Vault();
        if (!vault.enabled) {
            process.stderr.write('BIRR_VAULT_KEY is not set\n');
            process.exit(1);
        }
        process.stdout.write(vault.seal(plain) + '\n');
        return;
    }
    if (cmd === 'clients') {
        const lang = args[0];
        const out = args[1];
        const base = args[2] ?? 'http://127.0.0.1:8080';
        if (!lang || !out || !['typescript', 'python', 'go', 'swift', 'kotlin'].includes(lang)) {
            process.stderr.write(HELP);
            process.exit(1);
        }
        const res = await fetch(base.replace(/\/$/, '') + '/openapi.json');
        const spec = (await res.json());
        const routes = Object.entries(spec.paths).flatMap(([path, methods]) => Object.entries(methods).map(([method, op]) => ({
            method: method.toUpperCase(),
            path: path.replace(/\{(\w+)\}/g, ':$1'),
            summary: op.summary,
            authed: Array.isArray(op.security) && op.security.length > 0,
        })));
        const code = generateClient(lang, {
            title: spec.info.title,
            version: spec.info.version,
            baseUrl: base,
            routes,
        });
        writeFileSync(out, code);
        process.stdout.write(`client written: ${out}\n`);
        return;
    }
    if (cmd === 'serve') {
        const configPath = args[0];
        if (!configPath) {
            process.stderr.write(HELP);
            process.exit(1);
        }
        const mod = await import('file://' + configPath.replace(/^\.\//, process.cwd() + '/'));
        const apps = mod.apps ?? (mod.default?.apps) ?? [];
        const config = mod.config ?? mod.default?.config ?? {};
        const server = createBirrServer(config, apps);
        // seed api keys from env (admin bootstrap, never baked)
        const bootstrapKey = process.env.BIRR_BOOTSTRAP_ADMIN_KEY;
        if (bootstrapKey && bootstrapKey.length >= 24) {
            // the env value IS the presented token — register through the verified path (cli fix)
            const record = server.apiKeys.registerToken(bootstrapKey, 'bootstrap-admin', ['admin'], ['*']);
            if (record)
                server.log.info('bootstrap admin key registered', { id: record.id });
        }
        await server.listen();
        const shutdown = async (signal) => {
            server.log.info('signal received', { signal });
            await server.close();
            process.exit(0);
        };
        process.on('SIGTERM', () => void shutdown('SIGTERM'));
        process.on('SIGINT', () => void shutdown('SIGINT'));
        return;
    }
    process.stderr.write(HELP);
    process.exit(1);
}
void main().catch((e) => {
    process.stderr.write(String(e instanceof Error ? e.stack : e) + '\n');
    process.exit(1);
});
//# sourceMappingURL=cli.js.map