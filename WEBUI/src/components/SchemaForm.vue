<!--
  Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
  License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
  Attribution required in modified versions: see NOTICE
-->
<script setup lang="ts">
// Renders a form for a module's settings from its JSON schema (pydantic model).
// Supports the field types settings typically use: string, string enum (a select),
// integer, number, boolean, list of strings, and Optional[...] of those.
// Labels: `<i18nPrefix>.<field>` and `<i18nPrefix>.<field>.help` when translated,
// otherwise the schema's (English) title and description. Enum option labels:
// `<i18nPrefix>.<field>.<value>`, otherwise the raw value.
import { reactive, useId } from 'vue'
import type { JsonSchema } from '../api/types'
import { t, tOr } from '../i18n'

// `required`: keys of fields the form must have filled in beyond what the schema says (e.g. a field that is
// only mandatory in some installs); such a field gets the browser's required check and no "optional" tag.
// `hints`: a read-only line shown under a field's description, by field key (e.g. the value an empty field falls back to).
const props = defineProps<{ schema: JsonSchema; disabled?: boolean; i18nPrefix?: string; required?: string[]; hints?: Record<string, string> }>()
const uid = useId()
const model = defineModel<Record<string, unknown>>({ required: true })

interface Field {
  key: string
  title: string
  description: string
  type: string
  nullable: boolean
  /** Allowed values of a string enum: shown as a select. */
  options: { value: string; label: string }[] | null
  default: unknown
}

function fields(): Field[] {
  return Object.entries(props.schema.properties ?? {}).map(([key, s]) => {
    const variants = s.anyOf ?? [s]
    const main = variants.find((v) => v.type !== 'null') ?? s
    const type = main.type === 'array' ? `array:${main.items?.type ?? 'string'}` : (main.type ?? 'string')
    const title = s.title ?? key
    const description = s.description ?? ''
    const values = main.type === 'string' && main.enum?.every((v) => typeof v === 'string') ? (main.enum as string[]) : null
    return {
      key,
      title: props.i18nPrefix ? tOr(`${props.i18nPrefix}.${key}`, title) : title,
      description: props.i18nPrefix ? tOr(`${props.i18nPrefix}.${key}.help`, description) : description,
      type,
      nullable: variants.some((v) => v.type === 'null'),
      options: values?.length
        ? values.map((value) => ({ value, label: props.i18nPrefix ? tOr(`${props.i18nPrefix}.${key}.${value}`, value) : value }))
        : null,
      default: s.default,
    }
  })
}

function setNumber(f: Field, raw: string) {
  model.value[f.key] = raw === '' ? (f.nullable ? null : 0) : Number(raw)
}
// A list field is a textarea with one item per line. While it is being edited it
// shows the text as typed (with its empty lines and spaces, else Enter and a space
// between words would vanish at once); the value is updated on every keystroke, and
// the text is tidied up when the field is left.
const listDrafts = reactive<Record<string, string>>({})
const parseList = (raw: string) => raw.split('\n').map((s) => s.trim()).filter(Boolean)
function listText(f: Field): string {
  const value = ((model.value[f.key] as string[] | null) ?? []).join('\n')
  const draft = listDrafts[f.key]
  // a draft only while it still matches the value (not after the form was reloaded)
  return draft !== undefined && parseList(draft).join('\n') === value ? draft : value
}
function setList(f: Field, raw: string) {
  listDrafts[f.key] = raw
  model.value[f.key] = parseList(raw)
}
function endList(f: Field) {
  delete listDrafts[f.key]
}
function setText(f: Field, raw: string) {
  model.value[f.key] = raw === '' && f.nullable ? null : raw
}
</script>

<template>
  <div class="stack">
    <div v-for="f in fields()" :key="f.key" class="field">
      <label v-if="f.type === 'boolean'" class="check">
        <input
          type="checkbox"
          :checked="!!model[f.key]"
          :disabled="props.disabled"
          @change="model[f.key] = ($event.target as HTMLInputElement).checked"
        />
        {{ f.title }}
      </label>
      <template v-else>
        <label :for="`${uid}-${f.key}`">{{ f.title }} <span v-if="f.nullable" class="muted">{{ t('common.optional') }}</span></label>
        <input
          :id="`${uid}-${f.key}`"
          v-if="f.type === 'integer' || f.type === 'number'"
          type="number"
          :step="f.type === 'integer' ? 1 : 'any'"
          :value="model[f.key] ?? ''"
          :disabled="props.disabled"
          @input="setNumber(f, ($event.target as HTMLInputElement).value)"
        />
        <textarea
          :id="`${uid}-${f.key}`"
          v-else-if="f.type.startsWith('array')"
          class="mono"
          style="min-height: 70px"
          autocapitalize="off"
          autocorrect="off"
          spellcheck="false"
          :value="listText(f)"
          :disabled="props.disabled"
          @input="setList(f, ($event.target as HTMLTextAreaElement).value)"
          @blur="endList(f)"
        ></textarea>
        <select
          :id="`${uid}-${f.key}`"
          v-else-if="f.options"
          :value="(f.key in model ? model[f.key] : f.default) ?? ''"
          :disabled="props.disabled"
          @change="setText(f, ($event.target as HTMLSelectElement).value)"
        >
          <option v-if="f.nullable" value="">–</option>
          <option v-for="o in f.options" :key="o.value" :value="o.value">{{ o.label }}</option>
        </select>
        <input
          :id="`${uid}-${f.key}`"
          v-else
          :value="model[f.key] ?? ''"
          :disabled="props.disabled"
          :required="props.required?.includes(f.key)"
          autocapitalize="off"
          autocorrect="off"
          spellcheck="false"
          @input="setText(f, ($event.target as HTMLInputElement).value)"
        />
      </template>
      <span v-if="f.description" class="muted small">{{ f.description }}</span>
      <span v-if="props.hints?.[f.key]" class="small">{{ props.hints[f.key] }}</span>
    </div>
  </div>
</template>
