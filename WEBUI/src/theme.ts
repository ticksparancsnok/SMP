// Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
// License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
// Attribution required in modified versions: see NOTICE

// Colour theme: dark (default), light or high contrast. Remembered in this browser only;
// the palettes are in assets/main-style.css (:root[data-theme=…]).
import { ref, watch } from 'vue'

export const THEMES = ['dark', 'light', 'contrast'] as const
export type Theme = (typeof THEMES)[number]

const STORAGE_KEY = 'smp.theme'

function saved(): Theme {
  try {
    const v = localStorage.getItem(STORAGE_KEY)
    if ((THEMES as readonly string[]).includes(v ?? '')) return v as Theme
  } catch {
    // storage blocked (private mode, policy): just use the default
  }
  return 'dark'
}

export const theme = ref<Theme>(saved())

watch(
  theme,
  (th) => {
    try {
      localStorage.setItem(STORAGE_KEY, th)
    } catch {
      /* not remembered, still switched */
    }
    document.documentElement.dataset.theme = th
  },
  { immediate: true },
)
