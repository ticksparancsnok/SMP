// Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
// License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
// Attribution required in modified versions: see NOTICE

// The package dialog says when a detection rule doesn't look at the version (an older version is then taken over),
// and builds the rules: a file's minimum version, a registry version compared with DisplayVersion by default.
import { flushPromises, mount } from '@vue/test-utils'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { t } from '../i18n'
import { toasts } from '../notify'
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
    await wrapper.find('input[placeholder="3.0.21"]').setValue('2.0')
    expect(warning().exists()).toBe(false) // the file's version at least 2.0
    wrapper.unmount()
  })

  /** Edits a package with this rule: `edit` changes the dialog, the rule saved is returned. */
  async function saved(detection: Record<string, unknown>, edit: (w: ReturnType<typeof mount>) => Promise<void> = async () => {}) {
    api.get.mockImplementation((path: string) => Promise.resolve(path === '/software/packages' ? [{ ...tool, detection }] : []))
    api.patch.mockResolvedValue({})
    const wrapper = mount(SoftwareView, { global: { stubs: { Modal: { template: '<div><slot /></div>' }, RemotePicker: true } } })
    await flushPromises()
    await wrapper.findAll('button').find((b) => b.text() === t('common.edit'))!.trigger('click')
    await edit(wrapper)
    await wrapper.find('form.stack').trigger('submit')
    await flushPromises()
    wrapper.unmount()
    return api.patch.mock.calls.at(-1)![1].detection
  }

  it('saves a file rule with its minimum version, and one without as before', async () => {
    const rule = { type: 'file', path: 'C:\\Tool\\tool.exe', min_version: '2.0' }
    expect(await saved(rule, async (w) => {
      expect((w.find('input[placeholder="3.0.21"]').element as HTMLInputElement).value).toBe('2.0')
      expect(w.find('.version-warning').exists()).toBe(false)
    })).toEqual(rule)
    expect(await saved(rule, async (w) => {
      await w.find('input[placeholder="3.0.21"]').setValue('  ')
      expect(w.find('.version-warning').exists()).toBe(true)
    })).toEqual({ ...rule, min_version: null })
    // a rule from before minimum versions existed
    expect(await saved({ type: 'file', path: 'C:\\Tool\\tool.exe' })).toEqual({ ...rule, min_version: null })
  })

  it('compares DisplayVersion when a registry rule gets a version without a value name', async () => {
    // a saved rule without a value stays exactly as it was
    expect(await saved(tool.detection)).toEqual(tool.detection)
    expect(await saved(tool.detection, async (w) => {
      const data = w.find('input[placeholder="24.08"]')
      expect((data.element as HTMLInputElement).disabled).toBe(false) // a version can be typed at once
      await data.setValue('2.0')
    })).toEqual({ ...tool.detection, value: 'DisplayVersion', at_least: '2.0' })
    // a value name the admin typed is kept
    expect(await saved(tool.detection, async (w) => {
      await w.find('input[placeholder="DisplayVersion"]').setValue('Version')
      await w.find('input[placeholder="24.08"]').setValue('2.0')
    })).toEqual({ ...tool.detection, value: 'Version', at_least: '2.0' })
  })
})

describe('SoftwareView unassign', () => {
  it("a late upload of a closed dialog doesn't end up in the next one", async () => {
    let finish!: (v: unknown) => void
    api.uploadWithProgress.mockReturnValue(new Promise((res) => (finish = res)))
    api.patch.mockResolvedValue({})
    const wrapper = mount(SoftwareView, { global: { stubs: { Modal: { template: '<div><slot /></div>' }, RemotePicker: true } } })
    await flushPromises()
    await wrapper.findAll('button').find((b) => b.text() === t('software.new'))!.trigger('click')
    const input = wrapper.find('input[type="file"]')
    Object.defineProperty(input.element, 'files', { value: [new File(['abc'], 'other.exe')], configurable: true })
    await input.trigger('change')
    await wrapper.findAll('button').find((b) => b.text() === t('common.cancel'))!.trigger('click')
    await wrapper.findAll('button').find((b) => b.text() === t('common.edit'))!.trigger('click')
    finish({ id: 'u2', file_name: 'other.exe', kind: 'exe', size: 3 })
    await flushPromises()
    expect(wrapper.text()).not.toContain('other.exe')
    await wrapper.find('form.stack').trigger('submit')
    await flushPromises()
    expect(api.patch.mock.calls.at(-1)![1]).not.toHaveProperty('upload_id')
    wrapper.unmount()
  })

  it('Undo brings back only its own row, also after another package was opened', async () => {
    const row = (id: string, package_id: string) => ({ id, package_id, target_type: 'device', target_id: id, target_name: `PC-${id}`, action: 'install' })
    api.get.mockImplementation((path: string) =>
      Promise.resolve(
        path === '/software/packages' ? [tool, { ...tool, id: 'p2', name: 'Other' }]
        : path === '/software/packages/p1/assignments' ? [row('a1', 'p1'), row('a2', 'p1')]
        : path === '/software/packages/p2/assignments' ? [row('b1', 'p2')]
        : [],
      ),
    )
    const wrapper = mount(SoftwareView, { global: { stubs: { Modal: { template: '<div><slot /></div>' }, RemotePicker: true } } })
    await flushPromises()
    const vm = wrapper.vm as unknown as { selectedId: string; assignments: never[]; deleteAssignment(a: never): void }
    vm.selectedId = 'p1'
    await flushPromises()
    vm.deleteAssignment(vm.assignments[0]!)
    vm.deleteAssignment(vm.assignments[1]!)
    await flushPromises()
    expect(wrapper.text()).not.toContain('PC-a')
    toasts.find((x) => x.undo)!.undo!()
    await flushPromises()
    expect(wrapper.text()).toContain('PC-a1')
    expect(wrapper.text()).not.toContain('PC-a2') // still waiting for its own Undo
    vm.selectedId = 'p2'
    await flushPromises()
    toasts.find((x) => x.undo)!.undo!()
    await flushPromises()
    expect(wrapper.text()).toContain('PC-b1')
    expect(wrapper.text()).not.toContain('PC-a')
    wrapper.unmount()
  })
})
