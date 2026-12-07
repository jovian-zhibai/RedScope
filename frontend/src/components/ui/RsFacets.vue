<!--
  DS · 组件 — 统计条 / 筛选面（RsFacets）

  为什么要有它：列表页的「先看总量和分布，再决定筛什么」是同一个动作，
  但之前在 5 个页面里各写了一遍静态数字条 —— 数字看得见，点不了。
  用户看到「严重 12」还得去下面的下拉里再选一次「严重」，白走一步。

  这个组件的规则：
    · 每一项是一个按钮；`key` 为空表示纯展示（比如「修复率」，没有可筛的值）
    · 点中的项进入选中态，再点一次取消 —— 筛选必须能退出来
    · 数字和标签是两块，不挤在一行；数字用等宽数字对齐
    · 语义靠「形状 + 文字」：选中态有边框和底色，不只靠颜色

  用法：
    <RsFacets v-model="sev" :items="[
      { key: '', label: '全部', value: total },
      { key: 'critical', label: '严重', value: 12, tone: 'danger' },
    ]" />
-->
<template>
  <div class="rs-facets" role="group" :aria-label="label">
    <button
      v-for="it in items"
      :key="it.key || it.label"
      type="button"
      class="rs-facet"
      :class="[
        it.tone ? `is-${it.tone}` : '',
        { 'is-on': it.key ? modelValue === it.key : false, 'is-static': !it.key },
      ]"
      :aria-pressed="it.key ? modelValue === it.key : undefined"
      :disabled="!it.key && !it.clickable"
      @click="pick(it)"
    >
      <span class="rs-facet__label">{{ it.label }}</span>
      <span class="rs-facet__value">{{ it.value }}<span v-if="it.unit" class="rs-facet__unit">{{ it.unit }}</span></span>
      <span v-if="it.hint" class="rs-facet__hint">{{ it.hint }}</span>
    </button>
  </div>
</template>

<script setup>
const props = defineProps({
  items: { type: Array, default: () => [] },
  modelValue: { type: String, default: '' },
  label: { type: String, default: '统计与筛选' },
})
const emit = defineEmits(['update:modelValue', 'pick'])

// 纯展示项（没有 key）点了不改变筛选，但允许抛事件给页面做别的事
function pick(item) {
  if (!item.key) {
    if (item.clickable) emit('pick', item)
    return
  }
  emit('update:modelValue', props.modelValue === item.key ? '' : item.key)
  emit('pick', item)
}
</script>

<style scoped>
.rs-facets {
  display: flex;
  flex-wrap: wrap;
  gap: var(--rs-space-8);
  margin-bottom: var(--rs-space-16);
}

.rs-facet {
  flex: 1 1 0;
  min-width: 132px;
  display: flex;
  flex-direction: column;
  gap: 2px;
  padding: var(--rs-space-8) var(--rs-space-12);
  text-align: left;
  background: var(--rs-bg-card);
  border: 1px solid var(--rs-border-subtle);
  border-radius: var(--rs-r-2);
  transition: border-color var(--rs-dur-fast) var(--rs-ease-in),
    background-color var(--rs-dur-fast) var(--rs-ease-in);
}

.rs-facet:not(.is-static) {
  cursor: pointer;
}

.rs-facet:not(.is-static):hover {
  border-color: var(--rs-border-strong);
  background: var(--rs-bg-hover);
}

.rs-facet:focus-visible {
  outline: none;
  border-color: var(--rs-border-focus);
  box-shadow: var(--rs-shadow-glow);
}

.rs-facet.is-static {
  cursor: default;
}

.rs-facet__label {
  font-size: var(--rs-fs-meta);
  color: var(--rs-text-tertiary);
  white-space: nowrap;
}

.rs-facet__value {
  font-family: var(--rs-font-mono);
  font-size: var(--rs-fs-metric);
  font-weight: 600;
  line-height: 1.15;
  font-variant-numeric: tabular-nums;
  color: var(--rs-text-primary);
  white-space: nowrap;
}

.rs-facet__unit {
  margin-left: 2px;
  font-size: var(--rs-fs-meta);
  font-weight: 500;
  color: var(--rs-text-tertiary);
}

.rs-facet__hint {
  font-size: var(--rs-fs-label);
  color: var(--rs-text-tertiary);
}

/* 语义色只落在数字上，不铺底色 */
.rs-facet.is-danger .rs-facet__value { color: var(--rs-danger); }
.rs-facet.is-warning .rs-facet__value { color: var(--rs-warning); }
.rs-facet.is-success .rs-facet__value { color: var(--rs-success); }
.rs-facet.is-accent .rs-facet__value { color: var(--rs-accent); }

/* 选中态：底色 + 边框 + 左侧一条 2px 实心标记（形状，不只颜色） */
.rs-facet.is-on {
  position: relative;
  background: var(--rs-accent-dim);
  border-color: var(--rs-accent);
}

.rs-facet.is-on::before {
  content: '';
  position: absolute;
  top: 8px;
  bottom: 8px;
  left: -1px;
  width: 2px;
  border-radius: 1px;
  background: var(--rs-accent);
}

.rs-facet.is-on .rs-facet__label {
  color: var(--rs-text-secondary);
}

@media (max-width: 1024px) {
  .rs-facet { flex: 1 1 calc(50% - var(--rs-space-8)); min-width: 0; }
}

@media (max-width: 640px) {
  .rs-facet { flex: 1 1 100%; }
}

@media (prefers-reduced-motion: reduce) {
  .rs-facet { transition: none; }
}
</style>