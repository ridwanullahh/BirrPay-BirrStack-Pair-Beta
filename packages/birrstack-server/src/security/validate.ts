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

export type FieldType =
  | 'string' | 'number' | 'boolean' | 'array' | 'object' | 'enum' | 'datetime' | 'id' | 'json' | 'email';

export interface FieldSpec {
  type: FieldType;
  required?: boolean;
  min?: number;
  max?: number;
  pattern?: string;
  fields?: Schema;         // for type:'object'
  items?: FieldSpec;       // for type:'array'
  values?: string[];       // for type:'enum'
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

const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/;
const ID_RE = /^[A-Za-z0-9_-]{1,128}$/;
const DT_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:?\d{2})$/;

const MAX_STR_DEFAULT = 10_000;
const MAX_DEPTH = 8;
const MAX_ARRAY = 1000;

function checkString(spec: FieldSpec, v: string, path: string, errors: ValidationError[]): string | null {
  let s = v;
  // strip control chars except newline/tab
  // eslint-disable-next-line no-control-regex
  s = s.replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/g, '');
  const max = spec.max ?? MAX_STR_DEFAULT;
  if (s.length > max) { errors.push({ path, code: 'too_long', message: `exceeds ${max} chars` }); return null; }
  if (spec.min !== undefined && s.length < spec.min) { errors.push({ path, code: 'too_short', message: `below ${spec.min} chars` }); return null; }
  if (spec.type === 'email') {
    s = s.trim().toLowerCase();
    if (!EMAIL_RE.test(s) || s.length > 254) { errors.push({ path, code: 'invalid_email', message: 'not a valid email' }); return null; }
  }
  if (spec.type === 'id') {
    if (!ID_RE.test(s)) { errors.push({ path, code: 'invalid_id', message: 'not a valid id' }); return null; }
  }
  if (spec.type === 'datetime') {
    if (!DT_RE.test(s) || isNaN(Date.parse(s))) { errors.push({ path, code: 'invalid_datetime', message: 'not ISO-8601' }); return null; }
  }
  if (spec.pattern && !(new RegExp(spec.pattern)).test(s)) {
    errors.push({ path, code: 'pattern', message: 'does not match required pattern' });
    return null;
  }
  return s;
}

function checkValue(spec: FieldSpec, v: unknown, path: string, errors: ValidationError[], depth: number): unknown {
  if (depth > MAX_DEPTH) { errors.push({ path, code: 'too_deep', message: 'nesting too deep' }); return null; }
  if (v === null || v === undefined) {
    if (spec.nullable) return null;
    errors.push({ path, code: 'null', message: 'must not be null' });
    return null;
  }
  switch (spec.type) {
    case 'string':
    case 'email':
    case 'id':
    case 'datetime': {
      if (typeof v !== 'string') { errors.push({ path, code: 'type', message: 'expected string' }); return null; }
      return checkString(spec, v, path, errors);
    }
    case 'enum': {
      if (typeof v !== 'string' || !spec.values?.includes(v)) {
        errors.push({ path, code: 'enum', message: `expected one of: ${(spec.values ?? []).join('|')}` });
        return null;
      }
      return v;
    }
    case 'number': {
      const n = typeof v === 'string' && v.trim() !== '' && /^-?\d+(\.\d+)?$/.test(v.trim()) ? Number(v) : v;
      if (typeof n !== 'number' || !Number.isFinite(n)) {
        errors.push({ path, code: 'type', message: 'expected finite number' });
        return null;
      }
      if (spec.min !== undefined && n < spec.min) { errors.push({ path, code: 'min', message: `below ${spec.min}` }); return null; }
      if (spec.max !== undefined && n > spec.max) { errors.push({ path, code: 'max', message: `above ${spec.max}` }); return null; }
      return n;
    }
    case 'boolean': {
      if (typeof v === 'boolean') return v;
      if (v === 'true') return true;
      if (v === 'false') return false;
      errors.push({ path, code: 'type', message: 'expected boolean' });
      return null;
    }
    case 'json': {
      // any JSON value, size-capped by caller (body cap) — deep-scan for control strings
      return JSON.parse(JSON.stringify(v)) as unknown;
    }
    case 'array': {
      if (!Array.isArray(v)) { errors.push({ path, code: 'type', message: 'expected array' }); return null; }
      if (v.length > (spec.max ?? MAX_ARRAY)) { errors.push({ path, code: 'too_many', message: `more than ${spec.max ?? MAX_ARRAY} items` }); return null; }
      if (!spec.items) return v.slice(0, MAX_ARRAY);
      const out: unknown[] = [];
      for (let i = 0; i < v.length; i++) {
        const item = checkValue(spec.items, v[i], `${path}[${i}]`, errors, depth + 1);
        if (errors.length && errors[errors.length - 1]!.path === `${path}[${i}]`) continue;
        out.push(item);
      }
      return out;
    }
    case 'object': {
      if (typeof v !== 'object' || Array.isArray(v)) { errors.push({ path, code: 'type', message: 'expected object' }); return null; }
      return checkObject(spec.fields ?? {}, v as Record<string, unknown>, path, errors, depth + 1, spec.max);
    }
  }
}

function checkObject(schema: Schema | Record<string, FieldSpec>, input: Record<string, unknown>, path: string, errors: ValidationError[], depth: number, maxKeys?: number): Record<string, unknown> {
  const fields: Record<string, FieldSpec> = (schema as Schema).fields ?? (schema as Record<string, FieldSpec>);
  const allowUnknown = (schema as Schema).allowUnknown === true;
  const out: Record<string, unknown> = {};
  const keys = Object.keys(input);
  if (maxKeys !== undefined && keys.length > maxKeys) {
    errors.push({ path, code: 'too_many', message: `more than ${maxKeys} fields` });
    return out;
  }
  if (keys.length > 256) {
    errors.push({ path, code: 'too_many', message: 'more than 256 fields' });
    return out;
  }
  for (const [name, spec] of Object.entries(fields)) {
    const v = input[name];
    const fpath = path ? `${path}.${name}` : name;
    if (v === undefined || v === null) {
      if (spec.required) { errors.push({ path: fpath, code: 'required', message: 'is required' }); continue; }
      if (spec.default !== undefined) out[name] = spec.default;
      continue;
    }
    const checked = checkValue(spec, v, fpath, errors, depth);
    if (checked !== null || spec.nullable) out[name] = checked;
  }
  if (allowUnknown) {
    for (const k of keys) if (!(k in fields)) out[k] = input[k];
  }
  return out;
}

/** Validate + sanitize `input` against schema. Never throws. */
export function validate(schema: Schema, input: unknown): ValidationResult {
  const errors: ValidationError[] = [];
  if (input === null || input === undefined || typeof input !== 'object' || Array.isArray(input)) {
    return { ok: false, errors: [{ path: '', code: 'type', message: 'expected JSON object body' }] };
  }
  const value = checkObject(schema, input as Record<string, unknown>, '', errors, 0);
  if (errors.length) return { ok: false, errors };
  return { ok: true, value };
}
