<template>
  <div class="nf-wrap">
    <div class="nf-code">404</div>
    <div class="nf-title">这个页面不存在</div>
    <p class="nf-desc">
      地址可能拼错了，或者这个功能在 V1 界面里，已经随新版界面上线一并移除。
    </p>
    <div class="nf-actions">
      <router-link to="/v2" class="nf-btn nf-btn-primary">回到态势总览</router-link>
      <span class="nf-btn" @click="goBack">返回上一页</span>
    </div>
    <p class="nf-hint">
      常用入口：<router-link to="/v2/projects">项目管理</router-link> ·
      <router-link to="/v2/vulns">漏洞管理</router-link> ·
      <router-link to="/v2/settings">系统设置</router-link>
    </p>
  </div>
</template>

<script setup>
import { useRouter } from 'vue-router'
const router = useRouter()
const goBack = () => (window.history.length > 1 ? router.back() : router.push('/v2'))
</script>

<style scoped>
.nf-wrap {
  min-height: 100vh;
  display: flex;
  flex-direction: column;
  align-items: center;
  justify-content: center;
  gap: 12px;
  background: var(--rs2-bg, #0d1117);
  color: var(--rs2-text, #c9d1d9);
  font-family: 'JetBrains Mono', 'SF Mono', Menlo, monospace;
  padding: 24px;
  text-align: center;
}
.nf-code {
  font-size: 88px;
  font-weight: 800;
  letter-spacing: 4px;
  color: var(--rs2-accent, #4493f8);
  opacity: 0.85;
  line-height: 1;
}
.nf-title { font-size: 18px; font-weight: 600; }
.nf-desc { font-size: 13px; opacity: 0.7; max-width: 460px; line-height: 1.7; margin: 0; }
.nf-actions { display: flex; gap: 12px; margin-top: 8px; }
.nf-btn {
  padding: 8px 18px;
  border: 1px solid var(--rs2-border, #30363d);
  border-radius: 4px;
  font-size: 13px;
  cursor: pointer;
  text-decoration: none;
  color: inherit;
  transition: all 0.15s;
}
.nf-btn:hover { border-color: var(--rs2-accent, #4493f8); color: var(--rs2-accent, #4493f8); }
.nf-btn-primary {
  background: var(--rs2-accent, #4493f8);
  border-color: var(--rs2-accent, #4493f8);
  color: #fff;
}
.nf-btn-primary:hover { opacity: 0.88; color: #fff; }
.nf-hint { font-size: 12px; opacity: 0.55; margin-top: 20px; }
.nf-hint a { color: var(--rs2-accent, #4493f8); text-decoration: none; }
</style>