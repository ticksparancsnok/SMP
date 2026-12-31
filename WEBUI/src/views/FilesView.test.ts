// Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
// License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
// Attribution required in modified versions: see NOTICE

// My files: folders first, uploads name the version they replace ("new" for a new file), a file of the same name
// asks first (replace / keep both), and a change made meanwhile elsewhere (409 files.conflict) asks the same.
import { flushPromises, mount } from '@vue/test-utils'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { ApiError } from '../api/client'
import { t } from '../i18n'
import { ask } from '../notify'
import FilesView from './FilesView.vue'

const api = vi.hoisted(() => ({ get: vi.fn(), post: vi.fn(), del: vi.fn(), uploadWithProgress: vi.fn() }))
vi.mock('../api/client', async (importOriginal) => ({ ...(await importOriginal<typeof import('../api/client')>()), api }))
vi.mock('../notify', async (importOriginal) => ({ ...(await importOriginal<typeof import('../notify')>()), ask: vi.fn() }))
const route = vi.hoisted(() => ({ query: {} as Record<string, string> }))
vi.mock('vue-router', () => ({ useRoute: () => route, useRouter: () => ({ push: vi.fn() }) }))

const OLD = 'aa'.repeat(32)
const NEWER = 'bb'.repeat(32)
const tree = () => ({
  revision: 3,
  used_bytes: 1536,
  quota_bytes: 500 * 1024 ** 2,
  max_file_bytes: 1024,
  entries: [
    { path: 'essay.docx', is_folder: false, size: 1024, sha256: OLD, modified_at: '2026-12-01T10:00:00Z' },
    { path: 'Essays/old.docx', is_folder: false, size: 512, sha256: OLD, modified_at: '2026-12-01T10:00:00Z' },
  ],
})
const stored = (path: string) => ({ path, is_folder: false, size: 3, sha256: NEWER, modified_at: '2026-12-02T10:00:00Z' })

/** The query of each upload: [path, base]. */
const sent = () =>
  api.uploadWithProgress.mock.calls.map(([url]) => {
    const q = new URLSearchParams(String(url).split('?')[1])
    return [q.get('path'), q.get('base')]
  })

async function mountView() {
  const wrapper = mount(FilesView, { global: { stubs: { Modal: { template: '<div><slot /></div>' } } } })
  await flushPromises()
  return wrapper
}

async function choose(wrapper: Awaited<ReturnType<typeof mountView>>, ...names: string[]) {
  const input = wrapper.find('input[type="file"]')
  Object.defineProperty(input.element, 'files', { value: names.map((n) => new File(['abc'], n)), configurable: true })
  await input.trigger('change')
  await flushPromises()
}

const button = (wrapper: Awaited<ReturnType<typeof mountView>>, text: string) =>
  wrapper.findAll('button').find((b) => b.text() === text)!

beforeEach(() => {
  vi.resetAllMocks()
  route.query = {}
  api.get.mockImplementation(() => Promise.resolve(tree()))
  api.uploadWithProgress.mockImplementation((url: string) =>
    Promise.resolve(stored(new URLSearchParams(url.split('?')[1]).get('path')!)))
})

describe('FilesView', () => {
  it('lists folders first, then files, with the usage', async () => {
    const wrapper = await mountView()
    const names = wrapper.findAll('tbody td.name').map((td) => td.text())
    expect(names).toEqual(['📁 Essays', '📄 essay.docx'])
    expect(wrapper.find('tbody a').attributes('href')).toBe('/api/v1/files/content?path=essay.docx')
    expect(wrapper.text()).toContain(t('files.usage', { used: '1,5 KB', quota: '500 MB' }))
  })

  it('uploads a new file with base=new into the folder shown', async () => {
    route.query = { dir: 'Essays' }
    const wrapper = await mountView()
    await choose(wrapper, 'new.txt')
    expect(sent()).toEqual([['Essays/new.txt', 'new']])
    expect(api.uploadWithProgress.mock.calls[0]![4]).toBe('PUT')
    expect(wrapper.text()).toContain(t('files.uploaded'))
  })

  it('asks before uploading over a file: keep both, or replace that version', async () => {
    const wrapper = await mountView()
    await choose(wrapper, 'essay.docx')
    expect(api.uploadWithProgress).not.toHaveBeenCalled()
    expect(wrapper.text()).toContain(t('files.exists_ask', { name: 'essay.docx' }))
    await button(wrapper, t('files.keep_both')).trigger('click')
    await flushPromises()
    expect(sent()).toEqual([['essay (2).docx', 'new']])

    await choose(wrapper, 'essay.docx')
    await button(wrapper, t('files.replace')).trigger('click')
    await flushPromises()
    expect(sent()[1]).toEqual(['essay.docx', OLD])
  })

  it('checks the size before sending', async () => {
    const wrapper = await mountView()
    const input = wrapper.find('input[type="file"]')
    Object.defineProperty(input.element, 'files', { value: [new File(['x'.repeat(2000)], 'big.bin')], configurable: true })
    await input.trigger('change')
    await flushPromises()
    expect(api.uploadWithProgress).not.toHaveBeenCalled()
    expect(wrapper.text()).toContain(t('code.files.too_large', { max_bytes: 1024 }))
  })

  it('on a conflict, replace sends the version the server has now', async () => {
    api.uploadWithProgress.mockRejectedValueOnce(
      new ApiError(409, 'changed', 'files.conflict', { current: NEWER }))
    const wrapper = await mountView()
    await choose(wrapper, 'other.txt')
    expect(wrapper.text()).toContain(t('files.conflict_ask'))
    await button(wrapper, t('files.replace')).trigger('click')
    await flushPromises()
    expect(sent()).toEqual([['other.txt', 'new'], ['other.txt', NEWER]])
  })

  it('deletes a file by its version and a folder with its contents', async () => {
    vi.mocked(ask).mockResolvedValue(true)
    api.del.mockResolvedValue(undefined)
    const wrapper = await mountView()
    const deletes = wrapper.findAll('button').filter((b) => b.text() === t('common.delete'))
    await deletes[1]!.trigger('click') // the file (folders come first)
    await flushPromises()
    await deletes[0]!.trigger('click')
    await flushPromises()
    expect(api.del.mock.calls.map(([p]) => p)).toEqual([
      `/files/content?path=essay.docx&base=${OLD}`,
      '/files/folder?path=Essays',
    ])
  })

  it('says why a delete was refused, also after the list is loaded again', async () => {
    vi.mocked(ask).mockResolvedValue(true)
    api.del.mockRejectedValue(new ApiError(409, 'changed', 'files.conflict'))
    const wrapper = await mountView()
    for (const b of wrapper.findAll('button').filter((b) => b.text() === t('common.delete'))) {
      await b.trigger('click')
      await flushPromises()
      expect(wrapper.find('.alert.err').exists()).toBe(true)
    }
  })

  it('moves a file into another folder', async () => {
    api.post.mockResolvedValue(undefined)
    const wrapper = await mountView()
    const moves = wrapper.findAll('button').filter((b) => b.text() === t('files.move'))
    await moves[1]!.trigger('click')
    await wrapper.find('#files-move-name').setValue('final.docx')
    await wrapper.find('#files-move-folder').setValue('Essays')
    await wrapper.findAll('form').at(-1)!.trigger('submit')
    await flushPromises()
    expect(api.post).toHaveBeenCalledWith('/files/move', { from_path: 'essay.docx', to_path: 'Essays/final.docx' })
  })
})
