<script setup lang="ts">
import { ref } from 'vue'

const light = ref(document.documentElement.dataset.theme === 'light')
function toggle() {
  light.value = !light.value
  const theme = light.value ? 'light' : 'dark'
  document.documentElement.dataset.theme = theme
  document.querySelector('meta[name="theme-color"]')?.setAttribute('content', light.value ? '#ffffff' : '#0c0e13')
  try {
    localStorage.setItem('veritygate.theme', theme)
  } catch { /* Keep the current theme when storage is disabled. */ }
}
</script>

<template>
  <button type="button" class="button button-quiet theme-toggle" @click="toggle"
          :title="light ? '切换到深色模式' : '切换到浅色模式'">
    <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor"
         stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
      <path v-if="light" d="M21 13A9 9 0 0 1 11 3a9 9 0 1 0 10 10Z"/>
      <g v-else>
        <circle cx="12" cy="12" r="4"/>
        <path d="M12 2v2m0 16v2M2 12h2m16 0h2M5 5l1.5 1.5m11 11L19 19M5 19l1.5-1.5m11-11L19 5"/>
      </g>
    </svg>
    {{ light ? '深色模式' : '浅色模式' }}
  </button>
</template>
