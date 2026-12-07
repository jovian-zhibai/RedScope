<!--
  DS · 组件 6/8 — 四态容器（空 / 加载 / 失败 / 有数据）

  这是四个状态的**唯一入口**。规则写死在这里，页面不许绕过：
    · state 四值互斥，模板里只渲染一个分支
    · state === 'ready' 时才渲染默认插槽（真实内容）
    · 失败态直接输出后端 detail 原文 —— 它是人话，别再包一层「操作失败」
    · 空态必须同时有「为什么空」和「下一步做什么」
    · 加载态必须说清在等什么，长操作请改用 RsProgress

  用法：
    <RsState :state="s" :title="..." :description="..." :error="err"
             action-text="去项目管理" @action="go" @retry="load" />
-->
<template>
  <!-- 加载中：骨架感 + 文字，绝不留纯空白 -->
  <div
    v-if="state === 'loading'"
    :class="['rs-state', 'rs-state--loading', { 'rs-state--inline': inline, 'rs-state--bare': bare }]"
    role="status"
    aria-live="polite"
    aria-busy="true"
  >
    <svg class="rs-state__icon" viewBox="0 0 24 24" fill="none" aria-hidden="true">
      <circle cx="12" cy="12" r="9" stroke="currentColor" stroke-width="1.5" stroke-opacity=".3" />
      <path d="M21 12a9 9 0 0 0-9-9" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" />
    </svg>
    <p class="rs-state__title">{{ loadingTitle }}</p>
    <p v-if="description" class="rs-state__desc">{{ description }}</p>
    <slot name="loading" />
  </div>

  <!-- 失败：红框 + detail 原文 + 重试 -->
  <div
    v-else-if="state === 'error'"
    :class="['rs-state', 'rs-state--error', { 'rs-state--inline': inline, 'rs-state--bare': bare }]"
    role="alert"
  >
    <svg class="rs-state__icon" viewBox="0 0 24 24" fill="none" aria-hidden="true">
      <path
        d="M12 3.6 21 19H3L12 3.6Z"
        stroke="currentColor"
        stroke-width="1.5"
        stroke-linejoin="round"
      />
      <path d="M12 9.6v4.2" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" />
      <circle cx="12" cy="16.6" r=".9" fill="currentColor" />
    </svg>
    <p class="rs-state__title">{{ errorTitle || '请求没成功' }}</p>
    <!-- 失败态的说明不能复用空态那句「还没有数据」——
         用户看到「请求失败：还没有数据」会以为数据被删了 -->
    <p v-if="errorDescription || detailText" class="rs-state__desc">
      {{ errorDescription || '后端没有正常返回。下面是它给的原因，修好后点重试。' }}
    </p>
    <!-- 后端 detail 原文，可选中复制去提单 -->
    <pre v-if="detailText" class="rs-state__detail">{{ detailText }}</pre>
    <div class="rs-state__actions">
      <el-button size="small" type="primary" @click="emit('retry')">
        {{ retryText }}
      </el-button>
      <slot name="actions" />
    </div>
  </div>

  <!-- 空：虚线框 + 灰图标 + 引导 CTA -->
  <div
    v-else-if="state === 'empty'"
    :class="['rs-state', { 'rs-state--inline': inline, 'rs-state--bare': bare }]"
  >
    <svg class="rs-state__icon" viewBox="0 0 24 24" fill="none" aria-hidden="true">
      <rect
        x="3.5"
        y="5.5"
        width="17"
        height="13"
        rx="1.5"
        stroke="currentColor"
        stroke-width="1.5"
        stroke-dasharray="3 2.5"
      />
      <path d="M8 12h8" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-opacity=".5" />
    </svg>
    <p class="rs-state__title">{{ title || '还没有数据' }}</p>
    <p v-if="description" class="rs-state__desc">{{ description }}</p>
    <div v-if="actionText || $slots.actions" class="rs-state__actions">
      <el-button v-if="actionText" size="small" type="primary" @click="emit('action')">
        {{ actionText }}
      </el-button>
      <slot name="actions" />
    </div>
  </div>

  <!-- 有数据：真实内容 -->
  <slot v-else />
</template>

<script setup>
import { computed } from 'vue'

const props = defineProps({
  /** 四值互斥。ready 时渲染默认插槽 */
  state: {
    type: String,
    required: true,
    validator: (v) => ['loading', 'error', 'empty', 'ready'].includes(v),
  },
  /** 失败/空态标题。空态不传时用「还没有数据」 */
  title: { type: String, default: '' },
  /** 说明第二行：空态写「为什么空 + 下一步」，失败态写排查方向 */
  description: { type: String, default: '' },
  /** 原始错误：Error 实例 / axios error / 字符串 / 后端 detail 对象 都可以 */
  error: { type: [Object, String, Array], default: null },
  /** 失败态标题。不传就统一说「请求没成功」，避免沿用空态文案 */
  errorTitle: { type: String, default: '' },
  /** 失败态说明：写排查方向，不写「这里什么都没有」 */
  errorDescription: { type: String, default: '' },
  /** 空态引导按钮文案 */
  actionText: { type: String, default: '' },
  /** 加载态标题，默认说明「在等什么」 */
  loadingTitle: { type: String, default: '正在加载…' },
  retryText: { type: String, default: '重试' },
  /** 嵌在卡片里时压缩留白 */
  inline: { type: Boolean, default: false },
  /** 紧贴表格下方时去掉边框 */
  bare: { type: Boolean, default: false },
})

const emit = defineEmits(['retry', 'action'])

/**
 * 把各种形状的错误收敛成一段可直接看的人话。
 * 优先级：后端 detail（人写的）→ axios message → Error.message → 兜底。
 * 422 的 detail 是数组（pydantic 逐字段提示），拼成 "字段: 原因"。
 */
const detailText = computed(() => {
  const e = props.error
  if (!e) return ''

  const detail =
    e?.response?.data?.detail ??
    e?.detail ??
    null

  if (typeof detail === 'string') return detail

  if (Array.isArray(detail)) {
    return detail
      .map((d) => {
        if (typeof d === 'string') return d
        const loc = Array.isArray(d?.loc) ? d.loc.filter((x) => x !== 'body').join('.') : ''
        const msg = d?.msg || ''
        return loc ? `${loc}: ${msg}` : msg
      })
      .filter(Boolean)
      .join('\n')
  }

  if (detail && typeof detail === 'object') return JSON.stringify(detail, null, 2)

  if (typeof e === 'string') return e
  if (e?.message) return e.message

  return '未知错误'
})
</script>
