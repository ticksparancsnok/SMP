// Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
// License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
// Attribution required in modified versions: see NOTICE

// The registry policy rows: add, edit, change type, remove; the model is {items}.
import { mount } from '@vue/test-utils'
import { describe, expect, it } from 'vitest'
import RegistryItems, { type RegistryItem as Item } from './RegistryItems.vue'

function mountItems(items: Item[] = []) {
  const wrapper = mount(RegistryItems, {
    props: { modelValue: { items }, 'onUpdate:modelValue': (v: unknown) => wrapper.setProps({ modelValue: v as { items: Item[] } }) },
  })
  const model = () => (wrapper.props('modelValue') as { items: Item[] }).items
  return { wrapper, model }
}

describe('RegistryItems', () => {
  it('adds a text row and edits it', async () => {
    const { wrapper, model } = mountItems()
    await wrapper.find('button.ghost').trigger('click')
    expect(model()).toEqual([{ key: '', name: '', type: 'string', data: '' }])
    const [key, name, data] = wrapper.findAll('input')
    await key!.setValue('SOFTWARE\\Policies\\X')
    await name!.setValue('Home')
    await data!.setValue('https://school.example')
    expect(model()).toEqual([{ key: 'SOFTWARE\\Policies\\X', name: 'Home', type: 'string', data: 'https://school.example' }])
  })

  it('stores a number as a number and converts it when the type changes', async () => {
    const { wrapper, model } = mountItems([{ key: 'K', name: 'N', type: 'string', data: '7' }])
    await wrapper.find('select').setValue('dword')
    expect(model()).toEqual([{ key: 'K', name: 'N', type: 'dword', data: 7 }])
    await wrapper.find('input[type=number]').setValue('4294967295')
    expect(model()[0]!.data).toBe(4294967295)
    await wrapper.find('select').setValue('string')
    expect(model()[0]!.data).toBe('4294967295')
  })

  it('removes a row', async () => {
    const { wrapper, model } = mountItems([
      { key: 'A', name: '', type: 'string', data: 'x' },
      { key: 'B', name: '', type: 'dword', data: 1 },
    ])
    await wrapper.find('button.danger').trigger('click')
    expect(model()).toEqual([{ key: 'B', name: '', type: 'dword', data: 1 }])
  })
})
