<!--
  Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
  License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
  Attribution required in modified versions: see NOTICE
-->
<script setup lang="ts">
// Dark | light | high-contrast toggle, next to the language switch (same look: app.css .lang-switch).
import { t } from '../i18n'
import { theme, THEMES } from '../theme'

// 16×16 icons drawn in the text colour: moon, sun, half-filled circle
const ICONS = {
  dark: 'M13 9.5A5.5 5.5 0 0 1 6.5 3a5.5 5.5 0 1 0 6.5 6.5Z',
  light:
    'M8 5a3 3 0 1 0 0 6 3 3 0 0 0 0-6ZM8 1v2M8 13v2M1 8h2M13 8h2M3 3l1.4 1.4M11.6 11.6 13 13M3 13l1.4-1.4M11.6 4.4 13 3',
  contrast: 'M8 2a6 6 0 1 0 0 12A6 6 0 0 0 8 2Zm0 0v12',
} as const
</script>

<template>
  <div class="lang-switch" role="group" :aria-label="t('theme.label')">
    <button
      v-for="th in THEMES"
      :key="th"
      type="button"
      :class="{ active: theme === th }"
      :aria-pressed="theme === th"
      :aria-label="t(`theme.${th}`)"
      :title="t(`theme.${th}`)"
      @click="theme = th"
    >
      <svg viewBox="0 0 16 16" width="14" height="14" aria-hidden="true">
        <path v-if="th === 'contrast'" d="M8 2a6 6 0 0 1 0 12Z" fill="currentColor" />
        <path :d="ICONS[th]" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" />
      </svg>
    </button>
  </div>
</template>
