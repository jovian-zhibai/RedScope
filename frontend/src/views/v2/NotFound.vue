<template>
  <div class="nf-wrap">
    <div class="nf-code" aria-hidden="true">404</div>
    <h1 class="nf-title">这个页面不存在</h1>
    <p class="nf-desc">
      地址可能拼错了，或者这个功能已经随新版界面一并移除。
    </p>
    <div class="nf-actions">
      <router-link to="/v2" class="nf-btn nf-btn--primary">回到态势总览</router-link>
      <button type="button" class="nf-btn" @click="goBack">返回上一页</button>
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
  display: flex;
  flex-direction: column;
  align-items: center;
  justify-content: center;
  gap: var(--rs-space-12);
  min-height: 100vh;
  padding: var(--rs-space-24);
  text-align: center;
  background: var(--rs-bg-void);
  color: var(--rs-text-primary);
}

.nf-code {
  font-family: var(--rs-font-mono);
  font-variant-numeric: tabular-nums;
  font-size: clamp(72px, 12vw, 112px);
  font-weight: 800;
  line-height: 1;
  letter-spacing: 0.02em;
  color: var(--rs-accent);
  opacity: 0.22;
}

.nf-title {
  font-size: var(--rs-fs-h2);
  font-weight: 600;
  line-height: var(--rs-lh-tight);
}

.nf-desc {
  max-width: 46ch;
  margin: 0;
  font-size: var(--rs-fs-body);
  line-height: var(--rs-lh-body);
  color: var(--rs-text-secondary);
}

.nf-actions {
  display: flex;
  gap: var(--rs-space-12);
  margin-top: var(--rs-space-8);
}

.nf-btn {
  padding: var(--rs-space-8) var(--rs-space-16);
  border: 1px solid var(--rs-border-subtle);
  border-radius: var(--rs-r-2);
  background: var(--rs-bg-card);
  color: var(--rs-text-primary);
  font-family: inherit;
  font-size: var(--rs-fs-body);
  text-decoration: none;
  cursor: pointer;
  transition: border-color var(--rs-dur-fast) var(--rs-ease-in),
    color var(--rs-dur-fast) var(--rs-ease-in);
}

.nf-btn:hover {
  border-color: var(--rs-accent);
  color: var(--rs-accent);
}

.nf-btn--primary {
  background: var(--rs-accent);
  border-color: var(--rs-accent);
  color: var(--rs-on-accent);
  font-weight: 600;
}

.nf-btn--primary:hover {
  opacity: 0.9;
  color: var(--rs-on-accent);
}

.nf-hint {
  margin-top: var(--rs-space-20);
  font-size: var(--rs-fs-meta);
  color: var(--rs-text-tertiary);
}

.nf-hint a {
  color: var(--rs-accent);
  text-decoration: none;
}
</style>