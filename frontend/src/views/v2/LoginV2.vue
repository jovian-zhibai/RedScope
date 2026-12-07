<template>
  <div class="v2-login-page">
    <div class="v2-login-bg" />
    <div class="v2-login-grid" />
    <div class="rs-login-accent" />

    <div class="v2-login-card">
      <div class="rs-login-brand">
        <span class="rs-login-brand__red">RED</span><span class="rs-login-brand__rest">SCOPE</span>
      </div>
      <p class="rs-login-tagline">从资产测绘到报告交付</p>

      <el-form :model="form" @submit.prevent="login" class="rs-login-form">
        <div class="rs-login-field">
          <label class="rs-login-label" for="login-username">用户名</label>
          <el-input
            id="login-username"
            v-model="form.username"
            placeholder="输入用户名"
            size="large"
            autocomplete="username"
            @keyup.enter="login"
          />
        </div>
        <div class="rs-login-field">
          <label class="rs-login-label" for="login-password">密码</label>
          <el-input
            id="login-password"
            v-model="form.password"
            placeholder="输入密码"
            type="password"
            size="large"
            show-password
            autocomplete="current-password"
            @keyup.enter="login"
          />
        </div>

        <!-- 登录失败要当场说清楚原因，不能只弹一个会消失的 toast -->
        <p v-if="errorText" class="rs-login-error" role="alert">{{ errorText }}</p>

        <el-button type="primary" size="large" class="rs-login-submit" :loading="loading" @click="login">
          {{ loading ? '正在验证…' : '登录' }}
        </el-button>
      </el-form>

      <p class="rs-login-foot">REDSCOPE · STEEL INTEL</p>
    </div>
  </div>
</template>

<script setup>
import { ref } from 'vue'
import { useRouter, useRoute } from 'vue-router'
import { ElMessage } from 'element-plus'
import api from '../../stores/api'

const router = useRouter()
const route = useRoute()
const form = ref({ username: '', password: '' })
const loading = ref(false)
const errorText = ref('')

const login = async () => {
  errorText.value = ''
  if (!form.value.username || !form.value.password) {
    errorText.value = '用户名和密码都不能为空'
    ElMessage.warning('请输入用户名和密码')
    return
  }
  loading.value = true
  try {
    const res = await api.post('/auth/login', form.value)
    localStorage.setItem('token', res.access_token)
    router.push(route.query.redirect || '/v2')
  } catch (e) {
    // 401 是账号密码错，其余按后端原话显示
    const status = e?.response?.status
    errorText.value =
      status === 401
        ? '用户名或密码不正确'
        : e.response?.data?.detail || e.friendlyMessage || e.message || '登录失败，请稍后再试'
    ElMessage.error(errorText.value)
  } finally { loading.value = false }
}
</script>

<style scoped>
.rs-login-accent {
  position: absolute;
  top: 0;
  left: 0;
  right: 0;
  height: 3px;
  opacity: 0.75;
  background: linear-gradient(90deg, var(--rs-accent) 0%, var(--rs-danger) 100%);
}

.rs-login-brand {
  text-align: center;
  font-family: var(--rs-font-mono);
  font-size: 28px;
  font-weight: 900;
  letter-spacing: 0.14em;
  line-height: 1.2;
}

.rs-login-brand__red { color: var(--rs-danger); }
.rs-login-brand__rest { color: var(--rs-text-secondary); }

.rs-login-tagline {
  margin-top: var(--rs-space-8);
  text-align: center;
  font-size: var(--rs-fs-meta);
  color: var(--rs-text-tertiary);
}

.rs-login-form { margin-top: var(--rs-space-32); }

.rs-login-field { margin-bottom: var(--rs-space-16); }

.rs-login-label {
  display: block;
  margin-bottom: var(--rs-space-6);
  font-size: var(--rs-fs-meta);
  font-weight: 500;
  color: var(--rs-text-secondary);
}

.rs-login-error {
  margin-bottom: var(--rs-space-12);
  min-height: 18px;
  font-size: var(--rs-fs-meta);
  line-height: var(--rs-lh-body);
  color: var(--rs-danger);
}

.rs-login-submit {
  width: 100%;
  height: 42px;
  font-size: var(--rs-fs-body);
  font-weight: 600;
}

.rs-login-foot {
  margin-top: var(--rs-space-24);
  text-align: center;
  font-family: var(--rs-font-mono);
  font-size: var(--rs-fs-label);
  letter-spacing: 0.08em;
  color: var(--rs-text-placeholder);
}
</style>