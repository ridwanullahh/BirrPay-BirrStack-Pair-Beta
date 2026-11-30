/**
 * birrstack-server — client SDK generators (clients/generate).
 *
 * BismiLLAH Ar-Rahman Ar-Raheem. Ash-hadu an laa ilaaha illa-Llah wahdaHu laa sharikalah,
 * wa ash-hadu anna Muhammadan 'Abduhu wa Rasooluh. Laa hawla wa laa quwwata illaa biLLAH.
 *
 * SPEC §7: from the OpenAPI contract, generate single-file zero-dep clients for
 * TypeScript, Python, Go, Swift, Kotlin — enabling ANY language and native
 * mobile (iOS Swift / Android Kotlin) consumption with zero compromise.
 */
export type ClientLang = 'typescript' | 'python' | 'go' | 'swift' | 'kotlin';
export interface ClientGenInput {
    title: string;
    version: string;
    baseUrl: string;
    /** method+path pairs from the route table */
    routes: Array<{
        method: string;
        path: string;
        summary?: string;
        tag?: string;
        authed: boolean;
    }>;
}
export declare function generateClient(lang: ClientLang, input: ClientGenInput): string;
//# sourceMappingURL=generate.d.ts.map