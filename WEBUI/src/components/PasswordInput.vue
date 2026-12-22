<!--
  Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
  License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
  Attribution required in modified versions: see NOTICE
-->
<script setup lang="ts">
// A password <input> with an eye button that shows the text. Attributes (id, autocomplete, required, ...) go to the input.
import { ref } from 'vue'
import { t } from '../i18n'

defineOptions({ inheritAttrs: false })
const model = defineModel<string>({ default: '' })
const shown = ref(false)
</script>

<template>
  <div class="pw">
    <input v-bind="$attrs" v-model="model" :type="shown ? 'text' : 'password'" />
    <button
      type="button"
      class="pw-eye"
      :aria-pressed="shown"
      :aria-label="shown ? t('password.hide') : t('password.show')"
      :title="shown ? t('password.hide') : t('password.show')"
      @click="shown = !shown"
    >
      <svg viewBox="0 0 16 16" width="16" height="16" aria-hidden="true">
        <g fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round">
          <path d="M1 8s2.5-4.5 7-4.5S15 8 15 8s-2.5 4.5-7 4.5S1 8 1 8Z" />
          <circle cx="8" cy="8" r="2" />
          <path v-if="shown" d="M2.5 13.5l11-11" />
        </g>
      </svg>
    </button>
  </div>
</template>

<style scoped>
.pw {
  position: relative;
}
.pw input {
  padding-right: 38px;
}
/* Edge draws its own reveal button: never two eyes */
.pw input::-ms-reveal {
  display: none;
}
.pw .pw-eye {
  position: absolute;
  top: 0;
  right: 0;
  height: 100%;
  width: 36px;
  padding: 0;
  display: flex;
  align-items: center;
  justify-content: center;
  background: transparent;
  color: var(--muted);
}
.pw .pw-eye:hover,
.pw .pw-eye[aria-pressed='true'] {
  color: var(--text);
}
</style>
