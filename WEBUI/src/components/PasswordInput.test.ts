// Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
// License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
// Attribution required in modified versions: see NOTICE

// The eye shows and hides the text; attributes reach the input and v-model works.
import { mount } from '@vue/test-utils'
import { describe, expect, it } from 'vitest'
import PasswordInput from './PasswordInput.vue'

describe('PasswordInput', () => {
  it('toggles the type and passes attributes to the input', async () => {
    const w = mount(PasswordInput, { attrs: { id: 'p', autocomplete: 'current-password' }, props: { modelValue: 'x' } })
    const input = w.get('input')
    expect(input.attributes('id')).toBe('p')
    expect(input.attributes('autocomplete')).toBe('current-password')
    expect(input.attributes('type')).toBe('password')
    await w.get('button').trigger('click')
    expect(input.attributes('type')).toBe('text')
    expect(w.get('button').attributes('aria-pressed')).toBe('true')
    await w.get('button').trigger('click')
    expect(input.attributes('type')).toBe('password')
  })

  it('updates v-model', async () => {
    const w = mount(PasswordInput, { props: { modelValue: '' } })
    await w.get('input').setValue('secret')
    expect(w.emitted('update:modelValue')?.[0]).toEqual(['secret'])
  })
})
