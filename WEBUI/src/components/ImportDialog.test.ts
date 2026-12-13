// Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
// License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
// Attribution required in modified versions: see NOTICE

// Only the newest preview counts: one for an earlier file, answered later, is dropped.
import { flushPromises, shallowMount } from '@vue/test-utils'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import ImportDialog from './ImportDialog.vue'

const api = vi.hoisted(() => ({ get: vi.fn(), post: vi.fn(), upload: vi.fn(), download: vi.fn() }))
vi.mock('../api/client', async (importOriginal) => ({ ...(await importOriginal<typeof import('../api/client')>()), api }))
vi.mock('../session', () => ({ can: () => true }))

const result = (...created: string[]) => ({ created, skipped: [], groups_created: [], errors: [], warnings: [] })

describe('ImportDialog preview', () => {
  let answers: ((v: unknown) => void)[]
  beforeEach(() => {
    vi.resetAllMocks()
    answers = []
    api.upload.mockImplementation(() => new Promise((res) => answers.push(res)))
  })

  it('shows the preview of the file chosen last', async () => {
    const wrapper = shallowMount(ImportDialog, { props: { buildings: [] } })
    const vm = wrapper.vm as unknown as {
      onFile: (ev: { target: { files: File[] } }) => void
      preview: { created: string[] } | null
      busy: boolean
    }
    vm.onFile({ target: { files: [new File(['x'], 'old.xlsx')] } })
    vm.onFile({ target: { files: [new File(['x'], 'new.xlsx')] } })
    expect(answers).toHaveLength(2)
    answers[1]!(result('new-user'))
    await flushPromises()
    answers[0]!(result('old-user')) // the earlier file's answer, late
    await flushPromises()
    expect(vm.preview?.created).toEqual(['new-user'])
    expect(vm.busy).toBe(false)
  })
})
