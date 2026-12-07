<!--
  DS · 组件 8/8 — 表单字段壳

  三段式：标签（含必填标记）→ 控件 → 错误位。
  错误位**永远占 18px**：出错时只换文字，不把下方字段顶下去。
  这一条能干掉「填到一半布局跳一下、点错按钮」的所有投诉。

  用法：
    <RsField label="客户名称" required help="实战模式必填，写进授权书"
             :error="errors.client_name">
      <el-input v-model="form.client_name" />
    </RsField>
-->
<template>
  <div class="rs-field">
    <label v-if="label" class="rs-field__label" :for="forId">
      <span>{{ label }}</span>
      <span v-if="required" class="rs-field__required" aria-hidden="true">*</span>
      <span v-if="required" class="rs-sr-only">（必填）</span>
    </label>

    <slot />

    <!-- 错误优先；没有错误时退帮助文案，两者都在时只保留错误 -->
    <p v-if="error" class="rs-field__error">{{ error }}</p>
    <p v-else-if="help" class="rs-field__help">{{ help }}</p>
    <p v-else class="rs-field__error" aria-hidden="true"></p>
  </div>
</template>

<script setup>
defineProps({
  label: { type: String, default: '' },
  required: { type: Boolean, default: false },
  /** 常态帮助文案：说明格式、影响、去哪查 */
  help: { type: String, default: '' },
  /** 校验失败文案；有值时替代 help 显示 */
  error: { type: String, default: '' },
  /** 关联控件的 id，让点标签能聚焦输入框 */
  forId: { type: String, default: '' },
})
</script>