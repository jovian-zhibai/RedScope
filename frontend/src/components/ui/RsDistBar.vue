<!--
  DS · 分布条
  比「一个总数」多一层信息：东西由什么构成的。
  纯 CSS 实现，无依赖。

  用法：
    <RsDistBar :items="[{ label:'严重', value:3, tone:'danger' }, ...]" />
    或行内模式（嵌在表格单元格里）：compact
-->
<template>
  <div class="rs-dist" :class="{ 'rs-dist--compact': compact }">
    <div v-if="!compact" class="rs-dist__bar" role="img" :aria-label="ariaLabel">
      <span
        v-for="(it, i) in items"
        :key="i"
        class="rs-dist__seg"
        :class="`is-${it.tone || 'accent'}`"
        :style="{ flexGrow: it.value || 0, flexBasis: 0 }"
        :title="`${it.label}：${it.value}`"
      />
    </div>

    <ul class="rs-dist__legend">
      <li v-for="(it, i) in items" :key="i" class="rs-dist__item">
        <i class="rs-dist__dot" :class="`is-${it.tone || 'accent'}`" />
        <span class="rs-dist__label">{{ it.label }}</span>
        <span class="rs-dist__value">{{ it.value }}</span>
        <span v-if="showPct && total" class="rs-dist__pct">{{ pct(it.value) }}%</span>
      </li>
    </ul>
  </div>
</template>

<script setup>
import { computed } from 'vue'

const props = defineProps({
  /** [{ label, value, tone?: 'danger'|'warning'|'accent'|'success'|'violet' }] */
  items: { type: Array, default: () => [] },
  compact: { type: Boolean, default: false },
  showPct: { type: Boolean, default: true },
})

const total = computed(() => props.items.reduce((a, b) => a + (b.value || 0), 0))
const pct = (v) => (total.value ? Math.round(((v || 0) / total.value) * 100) : 0)
const ariaLabel = computed(
  () => `分布：${props.items.map((i) => `${i.label} ${i.value}`).join('，')}`,
)
</script>

<style scoped>
.rs-dist { display: flex; flex-direction: column; gap: var(--rs-space-8); min-width: 0; }

.rs-dist__bar {
  display: flex;
  gap: 2px;
  height: 8px;
  border-radius: var(--rs-r-pill);
  overflow: hidden;
  background: var(--rs-bg-inset);
}

.rs-dist__seg { min-width: 2px; }

.rs-dist__seg.is-danger, .rs-dist__dot.is-danger { background: var(--rs-danger); }
.rs-dist__seg.is-warning, .rs-dist__dot.is-warning { background: var(--rs-warning); }
.rs-dist__seg.is-accent, .rs-dist__dot.is-accent { background: var(--rs-accent); }
.rs-dist__seg.is-success, .rs-dist__dot.is-success { background: var(--rs-success); }
.rs-dist__seg.is-violet, .rs-dist__dot.is-violet { background: var(--rs-violet); }
.rs-dist__seg.is-muted, .rs-dist__dot.is-muted { background: var(--rs-text-placeholder); }

.rs-dist__legend {
  display: flex;
  flex-wrap: wrap;
  gap: var(--rs-space-4) var(--rs-space-12);
  margin: 0;
  padding: 0;
  list-style: none;
}

.rs-dist__item {
  display: inline-flex;
  align-items: baseline;
  gap: var(--rs-space-4);
  font-size: var(--rs-fs-meta);
  color: var(--rs-text-secondary);
  min-width: 0;
}

.rs-dist__dot {
  width: 6px;
  height: 6px;
  border-radius: 50%;
  flex: none;
  transform: translateY(-2px);
}

.rs-dist__value {
  font-family: var(--rs-font-mono);
  font-variant-numeric: tabular-nums;
  font-weight: 600;
  color: var(--rs-text-primary);
}

.rs-dist__pct {
  font-family: var(--rs-font-mono);
  font-size: var(--rs-fs-label);
  color: var(--rs-text-tertiary);
}

.rs-dist--compact .rs-dist__legend {
  gap: var(--rs-space-2) var(--rs-space-8);
}
</style>