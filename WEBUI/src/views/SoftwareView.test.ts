// Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
// License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
// Attribution required in modified versions: see NOTICE

// The package dialog says when a detection rule doesn't look at the version (an older version is then taken over).
import { flushPromises, mount } from '@vue/test-utils'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { t } from '../i18n'
import SoftwareView from './SoftwareView.vue'

const api = vi.hoisted(() => ({ get: vi.fn(), post: vi.fn(), put: vi.fn(), patch: vi.fn(), del: vi.fn(), uploadWithProgress: vi.fn() }))
vi.mock('../api/client', async (importOriginal) => ({ ...(await importOriginal<typeof import('../api/client')>()), api }))
vi.mock('../session', () => ({ session: { me: null, modules: [] }, can: () => true, canAnywhere: () => true }))

const tool = {
  id: 'p1', name: 'Tool', version: '2.0', publisher: '', notes: '', upload_id: 'u1', kind: 'exe', file_name: 'tool.exe',
  size: 1000, sha256: 'ab'.repeat(32), install_args: '/S', uninstall_command: '"C:\\Tool\\un.exe" /S',
  detection: { type: 'registry', key: 'HKLM\\SOFTWARE\\Tool', value: null, equals: null, at_least: null },
  reboot: 'never', success_codes: [], timeout_s: 3600, removable: true, counts: {}, assignments: 0,
  created_at: '2026-12-01T00:00:00Z', updated_at: '2026-12-01T00:00:00Z',
}

beforeEach(() => {
  vi.resetAllMocks()
  api.get.mockImplementation((path: string) => Promise.resolve(path === '/software/packages' ? [tool] : []))
})

describe('SoftwareView package dialog', () => {
  it('warns that a rule without a version takes an older version over', async () => {
    const wrapper = mount(SoftwareView, { global: { stubs: { Modal: { template: '<div><slot /></div>' }, RemotePicker: true } } })
    await flushPromises()
    const edit = wrapper.findAll('button').find((b) => b.text() === t('common.edit'))
    expect(edit).toBeTruthy()
    await edit!.trigger('click')
    const warning = () => wrapper.find('.version-warning')
    expect(warning().exists()).toBe(true) // only the key
    expect(warning().text()).toBe(t('software.no_version_hint'))

    await wrapper.find('input[placeholder="DisplayVersion"]').setValue('DisplayVersion')
    expect(warning().exists()).toBe(true) // the value exists: still any version
    await wrapper.find('input[placeholder="24.08"]').setValue('2.0')
    expect(warning().exists()).toBe(false) // at least 2.0

    await wrapper.find('select').setValue('file')
    expect(warning().exists()).toBe(true)
    wrapper.unmount()
  })
})
