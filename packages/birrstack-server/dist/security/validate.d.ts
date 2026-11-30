/**
 * birrstack-server — schema validator/sanitizer (security/validate).
 *
 * BismiLLAH Ar-Rahman Ar-Raheem. Ash-hadu an laa ilaaha illa-Llah wahdaHu laa sharikalah,
 * wa ash-hadu anna Muhammadan 'Abduhu wa Rasooluh. Laa hawla wa laa quwwata illaa biLLAH.
 *
 * Tiny declarative schema DSL (SPEC §5.5). Runs BEFORE handlers; strips unknown
 * fields by default; caps string lengths; controls recursion depth. Zero deps,
 * zero regex backtracking hazards (all patterns are caller-provided literals).
 */
export type FieldType = 'string' | 'number' | 'boolean' | 'array' | 'object' | 'enum' | 'datetime' | 'id' | 'json' | 'email';
export interface FieldSpec {
    type: FieldType;
    required?: boolean;
    min?: number;
    max?: number;
    pattern?: string;
    fields?: Schema;
    items?: FieldSpec;
    values?: string[];
    default?: unknown;
    nullable?: boolean;
    description?: string;
}
export interface Schema {
    fields: Record<string, FieldSpec>;
    /** keep unknown fields (default: false — strip them) */
    allowUnknown?: boolean;
}
export interface ValidationResult {
    ok: boolean;
    value?: Record<string, unknown>;
    errors?: ValidationError[];
}
export interface ValidationError {
    path: string;
    code: string;
    message: string;
}
/** Validate + sanitize `input` against schema. Never throws. */
export declare function validate(schema: Schema, input: unknown): ValidationResult;
//# sourceMappingURL=validate.d.ts.map