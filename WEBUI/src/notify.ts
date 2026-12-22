// Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
// License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
// Attribution required in modified versions: see NOTICE

// Short messages ("Saved", "Removed - Undo") and the confirm question, shown by Notices.vue.
import { markRaw, reactive } from 'vue'
import { errorText } from './api/client'
import { t } from './i18n'

export interface Toast {
  id: number
  text: string
  error: boolean
  undo?: () => void // set: the toast has an Undo button
}
export interface Question {
  text: string
  ok: string
  danger: boolean
  answer: (yes: boolean) => void
}

const TOAST_MS = 4000
const ERROR_MS = 8000
const UNDO_MS = 8000

export const toasts = reactive<Toast[]>([])
export const question = reactive<{ current: Question | null }>({ current: null })

let nextId = 1
/** Shows a toast for `ms`; returns the function that removes it early. `onTimeout` runs when the time is over. */
function show(text: string, error: boolean, ms: number, undo?: () => void, onTimeout?: () => void): () => void {
  const id = nextId++
  toasts.push({ id, text, error, undo })
  const close = () => {
    clearTimeout(timer)
    const i = toasts.findIndex((x) => x.id === id)
    if (i >= 0) toasts.splice(i, 1)
  }
  const timer = setTimeout(() => {
    close()
    onTimeout?.()
  }, ms)
  return close
}

export function toast(text: string, opts?: { error?: boolean }): void {
  const error = !!opts?.error
  show(text, error, error ? ERROR_MS : TOAST_MS)
}

export const saved = () => toast(t('common.saved'))

// A delete that is sent only when the Undo time is over (or the page is left), so Undo
// needs no request at all. Closing the browser drops it: the item stays (the safe side).
const pending = new Set<() => Promise<void>>()

export function undoable(text: string, o: { hide(): void; restore(): void; commit(): Promise<unknown> }): void {
  o.hide()
  let close = () => {}
  const send = () => {
    pending.delete(send)
    close()
    return o.commit().then(
      () => {},
      (e) => {
        o.restore()
        toast(errorText(e), { error: true })
      },
    )
  }
  const undo = () => {
    pending.delete(send)
    close()
    o.restore()
  }
  close = show(text, false, UNDO_MS, undo, send)
  pending.add(send)
}

/** Sends every waiting delete now; resolves when all are answered (it never rejects: a failed one shows its error). */
export async function flushUndo(): Promise<void> {
  await Promise.all([...pending].map((run) => run()))
}

export function ask(text: string, o?: { ok?: string; danger?: boolean }): Promise<boolean> {
  question.current?.answer(false)
  return new Promise((resolve) => {
    const q: Question = {
      text,
      ok: o?.ok ?? t('common.ok'),
      danger: !!o?.danger,
      answer: (yes) => {
        if (question.current === q) question.current = null
        resolve(yes)
      },
    }
    question.current = markRaw(q) // raw, so the === above holds
  })
}
