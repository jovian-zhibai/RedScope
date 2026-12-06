<template>
  <div class="placeholder-page">
    <div class="ph-card">
      <el-icon class="ph-icon"><Tools /></el-icon>
      <h3 class="ph-title">{{ title }}</h3>
      <p class="ph-desc">{{ description }}</p>
      <div class="ph-note">
        这个入口目前是规划中的功能，尚未实现。保留导航是为了让产品路线可见，
        点进来能看到说明而不是一片空白。
      </div>
      <el-button size="small" @click="$router.back()">返回上一页</el-button>
    </div>
  </div>
</template>

<script setup>
import { computed } from 'vue'
import { useRoute } from 'vue-router'

const route = useRoute()
const title = computed(() => route.meta?.title || '功能规划中')
const description = computed(() => route.meta?.description || '该功能尚未实现。')
</script>

<style scoped>
.placeholder-page {
  padding: 48px 24px;
  display: flex;
  justify-content: center;
}
.ph-card {
  max-width: 520px;
  text-align: center;
}
.ph-icon {
  font-size: 40px;
  color: var(--rs-text-secondary, #8b8d98);
  margin-bottom: 12px;
}
.ph-title {
  margin: 0 0 8px;
  font-size: 17px;
  font-weight: 600;
}
.ph-desc {
  margin: 0 0 16px;
  font-size: 13px;
  line-height: 1.8;
  color: var(--rs-text-secondary, #8b8d98);
}
.ph-note {
  margin-bottom: 20px;
  padding: 10px 12px;
  font-size: 12px;
  line-height: 1.7;
  text-align: left;
  border-left: 3px solid var(--rs-warning, #f5a623);
  background: rgba(245, 166, 35, 0.08);
  color: var(--rs-text-secondary, #8b8d98);
}
</style>
