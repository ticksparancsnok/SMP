// Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
// License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
// Attribution required in modified versions: see NOTICE

// List fields (one item per line): the textarea keeps the text as typed while it is
// edited, the value is the parsed list at every keystroke, and the text is tidied
// when the field is left.
import { mount } from '@vue/test-utils'
import { describe, expect, it } from 'vitest'
import { reactive } from 'vue'
import type { JsonSchema } from '../api/types'
import SchemaForm from './SchemaForm.vue'

const schema = {
  type: 'object',
  properties: { domains: { type: 'array', items: { type: 'string' }, title: 'Domains' } },
} as unknown as JsonSchema

function mountForm(domains: string[] = []) {
  // the settings pages pass a reactive object the form edits in place
  const model = reactive<Record<string, unknown>>({ domains })
  const wrapper = mount(SchemaForm, { props: { schema, modelValue: model } })
  return { wrapper, model, textarea: wrapper.get<HTMLTextAreaElement>('textarea') }
}

describe('SchemaForm list fields', () => {
  it('keeps Enter and spaces while typing and updates the list on every input', async () => {
    const { model, textarea } = mountForm()

    await textarea.setValue('a')
    expect(model.domains).toEqual(['a'])

    await textarea.setValue('a\n')
    expect(textarea.element.value).toBe('a\n')
    expect(model.domains).toEqual(['a'])

    await textarea.setValue('a\nfoo ')
    expect(textarea.element.value).toBe('a\nfoo ')
    expect(model.domains).toEqual(['a', 'foo'])

    await textarea.setValue('a\nfoo bar')
    expect(textarea.element.value).toBe('a\nfoo bar')
    expect(model.domains).toEqual(['a', 'foo bar'])
  })

  it('tidies the text when the field is left', async () => {
    const { model, textarea } = mountForm()

    await textarea.setValue(' a \n\n b \n')
    expect(textarea.element.value).toBe(' a \n\n b \n')
    expect(model.domains).toEqual(['a', 'b'])

    await textarea.trigger('blur')
    expect(textarea.element.value).toBe('a\nb')
    expect(model.domains).toEqual(['a', 'b'])
  })

  it('shows a reloaded value instead of an earlier draft', async () => {
    const { wrapper, model, textarea } = mountForm(['old'])

    await textarea.setValue('old\nnew\n')
    expect(textarea.element.value).toBe('old\nnew\n')

    // the same settings object reloaded (e.g. after saving)
    model.domains = ['x', 'y']
    await wrapper.vm.$nextTick()
    expect(textarea.element.value).toBe('x\ny')

    await textarea.setValue('x\ny\n')
    expect(textarea.element.value).toBe('x\ny\n')

    // a fresh settings object from the server
    await wrapper.setProps({ modelValue: reactive({ domains: ['z'] }) })
    expect(textarea.element.value).toBe('z')
  })
})
