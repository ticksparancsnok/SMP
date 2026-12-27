// Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
// License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
// Attribution required in modified versions: see NOTICE

// Passwords shown only once: leaving the page (another view, a reload, closing the tab) asks first.
import { onBeforeUnmount, onMounted } from 'vue'
import { onBeforeRouteLeave } from 'vue-router'
import { ask } from './notify'
import { session } from './session'

/** For a component's setup. `question`: what to ask before leaving now, `false` to refuse, `null` when nothing would be lost. */
export function guardLeaving(question: () => string | false | null): void {
  onBeforeRouteLeave(async () => {
    const q = session.me ? question() : null // (signed out: the page goes anyway)
    return q === null || (q !== false && (await ask(q, { danger: true })))
  })
  const unload = (e: BeforeUnloadEvent) => {
    if (question() !== null) e.preventDefault() // the browser asks, in its own words
  }
  onMounted(() => window.addEventListener('beforeunload', unload))
  onBeforeUnmount(() => window.removeEventListener('beforeunload', unload))
}
