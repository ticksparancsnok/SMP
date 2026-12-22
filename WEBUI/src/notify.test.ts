// Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
// License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
// Attribution required in modified versions: see NOTICE

// Toasts expire; undoable() sends its delete after 8 s, not after Undo, and on flushUndo;
// a failed delete brings the item back; ask() answers true/false.
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { ask, flushUndo, question, toast, toasts, undoable } from './notify'

function item(commit = vi.fn().mockResolvedValue(undefined)) {
  return { hide: vi.fn(), restore: vi.fn(), commit }
}

beforeEach(() => vi.useFakeTimers())
afterEach(() => {
  flushUndo()
  toasts.splice(0)
  question.current = null
  vi.useRealTimers()
})

describe('toast', () => {
  it('goes after 4 s, an error after 8 s', () => {
    toast('a')
    toast('b', { error: true })
    vi.advanceTimersByTime(4000)
    expect(toasts.map((x) => x.text)).toEqual(['b'])
    expect(toasts[0]!.error).toBe(true)
    vi.advanceTimersByTime(4000)
    expect(toasts).toHaveLength(0)
  })
})

describe('undoable', () => {
  it('hides at once and sends after 8 s', async () => {
    const o = item()
    undoable('gone', o)
    expect(o.hide).toHaveBeenCalledOnce()
    vi.advanceTimersByTime(7999)
    expect(o.commit).not.toHaveBeenCalled()
    vi.advanceTimersByTime(1)
    expect(o.commit).toHaveBeenCalledOnce()
    expect(o.restore).not.toHaveBeenCalled()
    expect(toasts).toHaveLength(0)
  })

  it('Undo restores and sends nothing', () => {
    const o = item()
    undoable('gone', o)
    toasts[0]!.undo!()
    vi.advanceTimersByTime(20000)
    expect(o.restore).toHaveBeenCalledOnce()
    expect(o.commit).not.toHaveBeenCalled()
    expect(toasts).toHaveLength(0)
  })

  it('flushUndo sends every pending one now, once', () => {
    const a = item()
    const b = item()
    undoable('a', a)
    undoable('b', b)
    flushUndo()
    flushUndo()
    vi.advanceTimersByTime(20000)
    expect(a.commit).toHaveBeenCalledOnce()
    expect(b.commit).toHaveBeenCalledOnce()
    expect(toasts).toHaveLength(0)
  })

  it('a failed send restores the item and shows the error', async () => {
    const o = item(vi.fn().mockRejectedValue(new Error('boom')))
    undoable('gone', o)
    flushUndo()
    await vi.advanceTimersByTimeAsync(0)
    expect(o.restore).toHaveBeenCalledOnce()
    expect(toasts.at(-1)).toMatchObject({ error: true })
  })
})

describe('ask', () => {
  it('answers true on OK, false on Cancel', async () => {
    const yes = ask('Sure?', { danger: true })
    expect(question.current).toMatchObject({ text: 'Sure?', danger: true })
    question.current!.answer(true)
    expect(await yes).toBe(true)
    expect(question.current).toBeNull()
    const no = ask('Sure?')
    question.current!.answer(false)
    expect(await no).toBe(false)
  })

  it('a second question answers the first with false', async () => {
    const first = ask('one')
    const second = ask('two')
    expect(await first).toBe(false)
    expect(question.current?.text).toBe('two')
    question.current!.answer(true)
    expect(await second).toBe(true)
  })
})
