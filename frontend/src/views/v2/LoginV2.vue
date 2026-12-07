<template>
  <div class="v2-login-page">
    <div class="v2-login-card">
      <BrandMark :size="44" class="rs-login-mark" />
      <div class="rs-login-brand">
        <span class="rs-login-brand__red">RED</span><span class="rs-login-brand__rest">SCOPE</span>
      </div>
      <p class="rs-login-tagline">从资产测绘到报告交付</p>

      <!-- 登录 / 注册：注册接口是开放的（POST /auth/register），但后端可能关掉。
           关掉时不要伪装成网络错误，原样显示后端那句「注册已关闭，请联系管理员」。 -->
      <div class="rs-login-tabs" role="tablist" aria-label="登录或注册">
        <button
          type="button"
          role="tab"
          class="rs-login-tab"
          :class="{ 'is-on': mode === 'login' }"
          :aria-selected="mode === 'login'"
          @click="switchMode('login')"
        >登录</button>
        <button
          type="button"
          role="tab"
          class="rs-login-tab"
          :class="{ 'is-on': mode === 'register' }"
          :aria-selected="mode === 'register'"
          @click="switchMode('register')"
        >注册</button>
      </div>

      <el-form :model="form" @submit.prevent="submit" class="rs-login-form">
        <div class="rs-login-field">
          <label class="rs-login-label" for="login-username">用户名</label>
          <el-input
            id="login-username"
            v-model="form.username"
            placeholder="输入用户名"
            size="large"
            :autocomplete="mode === 'login' ? 'username' : 'new-username'"
            @keyup.enter="submit"
          />
        </div>

        <div v-if="mode === 'register'" class="rs-login-field">
          <label class="rs-login-label" for="login-display">显示名称<span class="rs-login-optional">选填</span></label>
          <el-input
            id="login-display"
            v-model="form.display_name"
            placeholder="报告署名会用这个名字"
            size="large"
            autocomplete="name"
            @keyup.enter="submit"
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
            :autocomplete="mode === 'login' ? 'current-password' : 'new-password'"
            @keyup.enter="submit"
          />
          <p v-if="mode === 'register'" class="rs-login-hint">至少 8 位，且必须同时包含字母和数字。</p>
        </div>

        <!-- 失败要当场说清原因，不能只弹一个会消失的 toast -->
        <p v-if="errorText" class="rs-login-error" role="alert">{{ errorText }}</p>

        <el-button type="primary" size="large" class="rs-login-submit" :loading="loading" @click="submit">
          {{ loading ? (mode === 'login' ? '正在验证…' : '正在创建…') : (mode === 'login' ? '登录' : '创建账号并登录') }}
        </el-button>
      </el-form>

      <p class="rs-login-legal">仅限已获书面授权的安全测试使用。未经授权对他人系统进行测试属违法行为。</p>
      <p class="rs-login-foot">REDSCOPE · STEEL INTEL</p>
    </div>
  </div>
</template>

<script setup>
import { ref } from 'vue'
import { useRouter, useRoute } from 'vue-router'
import { ElMessage } from 'element-plus'
import api from '../../stores/api'
import BrandMark from '../../components/BrandMark.vue'

const router = useRouter()
const route = useRoute()
const mode = ref('login')
const form = ref({ username: '', password: '', display_name: '' })
const loading = ref(false)
const errorText = ref('')

const switchMode = (next) => {
  mode.value = next
  errorText.value = ''
}

/** 只接受站内路径：//evil.com 和 https://... 都会被当成站内拼进 router.push */
function safeRedirect(raw) {
  const target = Array.isArray(raw) ? raw[0] : raw
  if (typeof target !== 'string') return '/v2'
  if (!target.startsWith('/') || target.startsWith('//')) return '/v2'
  return target
}

/** 本地先挡一次：用户名 3 位、密码 8 位且字母数字都有，和后台规则一致 */
function validateRegister() {
  const username = form.value.username.trim()
  if (username.length < 3) return '用户名至少 3 个字符'
  if (form.value.password.length < 8) return '密码长度不能少于 8 位'
  if (/^\d+$/.test(form.value.password)) return '密码不能是纯数字'
  if (/^[A-Za-z]+$/.test(form.value.password)) return '密码需要同时包含字母和数字'
  return ''
}

const submit = async () => {
  errorText.value = ''
  if (!form.value.username.trim() || !form.value.password) {
    errorText.value = '用户名和密码都不能为空'
    return
  }
  if (mode.value === 'register') {
    const localError = validateRegister()
    if (localError) { errorText.value = localError; return }
  }

  loading.value = true
  try {
    // 两个接口显式写出来：登录和注册的错误语义不同，
    // 用变量拼 URL 会让「这里到底调了哪个接口」在代码里看不出来。
    const username = form.value.username.trim()
    const res = mode.value === 'login'
      ? await api.post('/auth/login', { username, password: form.value.password })
      : await api.post('/auth/register', {
          username,
          password: form.value.password,
          display_name: form.value.display_name.trim() || null,
        })
    localStorage.setItem('token', res.access_token)
    ElMessage.success(mode.value === 'login' ? '登录成功' : '账号已创建')
    router.push(safeRedirect(route.query.redirect))
  } catch (e) {
    const status = e?.response?.status
    const detail = e?.response?.data?.detail
    if (mode.value === 'register' && status === 403) {
      // 后端明确关了注册：把原话给用户，并指回登录
      errorText.value = typeof detail === 'string' ? detail : '注册已关闭，请联系管理员创建账号'
    } else if (status === 401) {
      errorText.value = '用户名或密码不正确'
    } else if (status === 409 || status === 400) {
      errorText.value = typeof detail === 'string' ? detail : '提交的信息不符合要求'
    } else {
      errorText.value = typeof detail === 'string' ? detail : (e.friendlyMessage || '请求失败，请稍后再试')
    }
  } finally { loading.value = false }
}
</script>

<style scoped>
.rs-login-mark {
  margin: 0 auto var(--rs-space-12);
  border-radius: var(--rs-r-2);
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

.rs-login-tabs {
  display: flex;
  gap: var(--rs-space-4);
  margin-top: var(--rs-space-24);
  padding: 2px;
  background: var(--rs-bg-card);
  border: 1px solid var(--rs-border-subtle);
  border-radius: var(--rs-r-2);
}

.rs-login-tab {
  flex: 1;
  height: 30px;
  border: 0;
  border-radius: var(--rs-r-1);
  background: transparent;
  color: var(--rs-text-tertiary);
  font-family: inherit;
  font-size: var(--rs-fs-body);
  cursor: pointer;
  transition: background-color var(--rs-dur-fast) var(--rs-ease-in),
    color var(--rs-dur-fast) var(--rs-ease-in);
}

.rs-login-tab:hover { color: var(--rs-text-primary); }

.rs-login-tab.is-on {
  background: var(--rs-bg-elevated);
  color: var(--rs-text-primary);
  font-weight: 600;
  box-shadow: var(--rs-card-shadow);
}

.rs-login-tab:focus-visible {
  outline: none;
  box-shadow: var(--rs-shadow-glow);
}

.rs-login-form { margin-top: var(--rs-space-20); }

.rs-login-field { margin-bottom: var(--rs-space-16); }

.rs-login-label {
  display: block;
  margin-bottom: var(--rs-space-6);
  font-size: var(--rs-fs-meta);
  font-weight: 500;
  color: var(--rs-text-secondary);
}

.rs-login-optional {
  margin-left: var(--rs-space-6);
  color: var(--rs-text-placeholder);
  font-weight: 400;
}

.rs-login-hint {
  margin-top: var(--rs-space-4);
  font-size: var(--rs-fs-label);
  color: var(--rs-text-tertiary);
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

.rs-login-legal {
  margin-top: var(--rs-space-20);
  font-size: var(--rs-fs-label);
  line-height: var(--rs-lh-body);
  color: var(--rs-text-tertiary);
  text-align: center;
}

.rs-login-foot {
  margin-top: var(--rs-space-12);
  text-align: center;
  font-family: var(--rs-font-mono);
  font-size: var(--rs-fs-label);
  letter-spacing: 0.08em;
  color: var(--rs-text-placeholder);
}

@media (prefers-reduced-motion: reduce) {
  .rs-login-tab { transition: none; }
}
</style>