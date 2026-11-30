// Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
// License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
// Attribution required in modified versions: see NOTICE

// Helpers for editing a policy's `data` with the SchemaForm instead of raw JSON.
// A kind gets the form only when its schema is "simple": every property is something
// SchemaForm can render (boolean, integer/number, string, string enum, list of
// strings, each optionally nullable). Anything else ($ref, non-string enum, nested
// objects, ...) keeps the JSON textarea.
import type { JsonSchema } from './api/types'

type Data = Record<string, unknown>

interface FieldShape {
  /** boolean | integer | number | string | array:string */
  type: string
  nullable: boolean
  /** Allowed values of a string enum (pydantic Literal). */
  enum?: string[]
}

// Keywords SchemaForm has no widget for: a property using one is not simple.
const UNSUPPORTED = ['$ref', 'const', 'oneOf', 'allOf', 'not', 'patternProperties']

function fieldShape(s: JsonSchema): FieldShape | null {
  const variants = s.anyOf ?? [s]
  const nonNull = variants.filter((v) => v.type !== 'null')
  if (nonNull.length !== 1) return null
  const main = nonNull[0]!
  if (UNSUPPORTED.some((k) => k in main) || UNSUPPORTED.some((k) => k in s)) return null
  const nullable = variants.length > nonNull.length
  switch (main.type) {
    case 'boolean':
    case 'integer':
    case 'number':
    case 'string':
      if (!main.enum) return { type: main.type, nullable }
      // A string enum (pydantic Literal['a', 'b']) is a select; anything else in it is not simple.
      return main.enum.length && main.enum.every((v) => typeof v === 'string')
        ? { type: main.type, nullable, enum: main.enum as string[] }
        : null
    case 'array':
      return main.items?.type === 'string' && !UNSUPPORTED.some((k) => k in main.items!) && !main.items.enum
        ? { type: 'array:string', nullable }
        : null
  }
  return null
}

function shapes(schema: JsonSchema | null | undefined): Record<string, FieldShape> | null {
  const props = schema?.properties
  if (!props) return null
  const keys = Object.keys(props)
  if (!keys.length) return null
  const out: Record<string, FieldShape> = {}
  for (const k of keys) {
    const shape = fieldShape(props[k]!)
    if (!shape) return null
    out[k] = shape
  }
  return out
}

/** Can SchemaForm edit this policy schema completely? (false for null: no policy_model.) */
export function isSimpleSchema(schema: JsonSchema | null | undefined): boolean {
  return shapes(schema) !== null
}

/** The schema's declared defaults for its properties (only those that declare one). */
export function schemaDefaults(schema: JsonSchema | null | undefined): Data {
  const out: Data = {}
  for (const [k, s] of Object.entries(schema?.properties ?? {})) {
    if ('default' in s) out[k] = JSON.parse(JSON.stringify(s.default ?? null)) // JSON clone: safe on reactive proxies
  }
  return out
}

/** Does every schema field present in `data` hold a value of the field's type? Keys the
 *  schema doesn't know are fine (the form keeps them untouched). */
export function dataFitsSchema(schema: JsonSchema | null | undefined, data: unknown): boolean {
  const sh = shapes(schema)
  if (!sh || typeof data !== 'object' || data === null || Array.isArray(data)) return false
  for (const [k, v] of Object.entries(data as Data)) {
    const f = sh[k]
    if (!f) continue
    if (v === null) {
      if (!f.nullable) return false
      continue
    }
    switch (f.type) {
      case 'boolean':
        if (typeof v !== 'boolean') return false
        break
      case 'integer':
        if (!Number.isInteger(v)) return false
        break
      case 'number':
        if (typeof v !== 'number') return false
        break
      case 'string':
        if (typeof v !== 'string' || (f.enum && !f.enum.includes(v))) return false
        break
      case 'array:string':
        if (!Array.isArray(v) || !v.every((x) => typeof x === 'string')) return false
        break
    }
  }
  return true
}

/** Keys of `data` the schema has no field for (the form can't show them, but keeps them). */
export function extraKeys(schema: JsonSchema | null | undefined, data: Data): string[] {
  const known = schema?.properties ?? {}
  return Object.keys(data).filter((k) => !(k in known))
}
