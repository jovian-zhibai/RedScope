<!--
  RedScope 品牌标（与 public/favicon.svg 同一份几何）。

  为什么是准星而不是字母 R：16px 下带内腔的字母会糊成一坨；准星只用
  两种笔画宽度（圆环 / 十字 / 中心点），缩到 16px 仍分得清。
  这里的 path 和 favicon.svg 必须保持一致 —— 改一处就要改另一处。
-->
<template>
  <svg
    :width="size"
    :height="size"
    viewBox="0 0 64 64"
    class="brand-mark"
    role="img"
    :aria-label="label"
  >
    <rect width="64" height="64" rx="12" :fill="tileColor" />
    <g :stroke="inkColor" stroke-width="6" fill="none">
      <circle cx="32" cy="32" r="14" />
      <path d="M32 4v11M32 49v11M4 32h11M49 32h11" />
    </g>
    <circle cx="32" cy="32" r="4.2" :fill="inkColor" />
  </svg>
</template>

<script setup>
defineProps({
  size: { type: [Number, String], default: 22 },
  label: { type: String, default: 'RedScope' },
  tileColor: { type: String, default: 'var(--rs-danger)' },
  inkColor: { type: String, default: 'var(--rs-bg-void)' },
})
</script>

<style scoped>
.brand-mark { display: block; flex: none; }
</style>
