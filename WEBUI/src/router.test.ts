// Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
// License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
// Attribution required in modified versions: see NOTICE

// After an upgrade, a page whose code is gone from the server is loaded afresh instead
// of the menu silently doing nothing; but only once, so a server that is down doesn't loop.
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { isChunkLoadError, reloadForChunkError } from './router'

vi.mock('./session', () => ({ session: {}, canAnywhere: () => true, isStaff: () => true, loadSession: () => {}, PLANNED: [] }))

const chunkError = () => new TypeError('Failed to fetch dynamically imported module: https://smp.example/assets/UsersView-abc123.js')

beforeEach(() => {
  sessionStorage.clear()
})

describe('reloading after an upgrade', () => {
  it('recognises the errors of a missing chunk', () => {
    expect(isChunkLoadError(chunkError())).toBe(true)
    expect(isChunkLoadError(new TypeError('Importing a module script failed.'))).toBe(true) // Safari
    expect(isChunkLoadError(new TypeError('error loading dynamically imported module'))).toBe(true) // Firefox
    expect(isChunkLoadError(new Error('Request failed'))).toBe(false)
    expect(isChunkLoadError('Failed to fetch dynamically imported module')).toBe(false)
  })

  it('loads the target page from the server once', () => {
    const go = vi.fn()
    expect(reloadForChunkError(chunkError(), '/users?q=a', go)).toBe(true)
    expect(go).toHaveBeenCalledWith('/users?q=a')
    // the new page fails the same way: no reload loop
    expect(reloadForChunkError(chunkError(), '/users?q=a', go)).toBe(false)
    expect(go).toHaveBeenCalledTimes(1)
    // another page may still be reloaded
    expect(reloadForChunkError(chunkError(), '/devices', go)).toBe(true)
  })

  it('leaves other navigation errors alone', () => {
    const go = vi.fn()
    expect(reloadForChunkError(new Error('boom'), '/users', go)).toBe(false)
    expect(go).not.toHaveBeenCalled()
  })
})
