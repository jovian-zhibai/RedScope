<template>
  <div class="v2-layout">
    <div v-if="navOpen" class="v2-nav-mask" @click="navOpen = false" />
    <aside class="v2-sidebar" :class="{ 'is-collapsed': collapsed && !isNarrow, 'is-open': navOpen }">
      <div class="v2-sidebar-brand">
        <span class="v2-brand-mark" aria-hidden="true">R</span>
        <span class="v2-brand-name">RedScope</span>
        <span class="v2-brand-ver">v2</span>
      </div>

      <nav class="v2-nav" aria-label="主导航">
        <div v-for="g in NAV_GROUPS" :key="g.title" class="v2-nav-group">
          <button
            type="button"
            class="v2-nav-title"
            :aria-expanded="!collapsedGroups.includes(g.title)"
            @click="toggleGroup(g.title)"
          >
            <span>{{ g.title }}</span>
            <svg class="v2-nav-caret" :class="{ 'is-closed': collapsedGroups.includes(g.title) }" viewBox="0 0 24 24" aria-hidden="true">
              <path d="m6 9 6 6 6-6" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" />
            </svg>
          </button>
          <div v-show="!collapsedGroups.includes(g.title)" class="v2-nav-items">
            <router-link
              v-for="item in g.items"
              :key="item.to"
              :to="item.to"
              class="v2-nav-item"
              :class="{ 'is-on': isNavActive(route.path, item.to) }"
              :aria-current="isNavActive(route.path, item.to) ? 'page' : undefined"
              :title="item.desc"
            >
              <el-icon class="v2-nav-icon"><component :is="item.icon" /></el-icon>
              <span class="v2-nav-text">{{ item.label }}</span>
              <span v-if="badgeOf(item.to)" class="v2-nav-badge">{{ badgeOf(item.to) }}</span>
            </router-link>
          </div>
        </div>
      </nav>

      <div class="v2-sidebar-foot">
        <span class="v2-foot-dot" :class="statusLights[0]?.color" />
        <span class="v2-foot-text">{{ healthLabel }}</span>
      </div>
    </aside>

    <header class="v2-topbar">
      <div class="v2-topbar-left">
        <button
          type="button"
          class="v2-icon-btn"
          :aria-label="isNarrow ? '打开导航' : (collapsed ? '展开导航' : '收起导航')"
          :aria-expanded="isNarrow ? navOpen : !collapsed"
          @click="toggleSidebar"
        >
          <span aria-hidden="true">{{ collapsed ? '»' : '«' }}</span>
        </button>
        <nav class="v2-crumbs" aria-label="面包屑">
          <template v-for="(crumb, i) in breadcrumbs" :key="i">
            <span v-if="i > 0" class="v2-crumb-sep">/</span>
            <router-link v-if="crumb.path && i < breadcrumbs.length - 1" :to="crumb.path" class="v2-crumb">{{ crumb.label }}</router-link>
            <span v-else class="v2-crumb is-current">{{ crumb.label }}</span>
          </template>
        </nav>
      </div>

      <div class="v2-topbar-right">
        <!-- 搜索框只是命令面板的入口：真正的跳转/检索/动作都在 ⌘K 里 -->
        <button
          ref="paletteTrigger"
          type="button"
          class="v2-palette-trigger"
          aria-keyshortcuts="Control+K Meta+K"
          @click="paletteOpen = true"
        >
          <el-icon class="v2-palette-icon"><Search /></el-icon>
          <span class="v2-palette-text">搜索或跳转</span>
          <kbd class="v2-kbd">⌘K</kbd>
        </button>

        <!-- 服务健康：三盏灯合成一组，鼠标悬停看具体说明。
             数据来自 /health，不是写死的 HTML（旧的假绿灯比没有更危险） -->
        <div class="v2-health" :title="statusLights.map(s => s.title).join(' · ')">
          <span v-for="s in statusLights" :key="s.key" class="v2-health-item">
            <span class="v2-status-dot" :class="s.color" />
            {{ s.key }}
          </span>
        </div>

        <button type="button" class="v2-icon-btn" :aria-label="isDark ? '切到亮色' : '切到暗色'" @click="toggleTheme">
          <span aria-hidden="true">{{ isDark ? '☀' : '☾' }}</span>
        </button>

        <el-dropdown trigger="click">
          <button type="button" class="v2-avatar" :aria-label="`账号：${userInitial}`">{{ userInitial }}</button>
          <template #dropdown>
            <el-dropdown-menu>
              <el-dropdown-item @click="$router.push('/v2/profile')">个人资料</el-dropdown-item>
              <el-dropdown-item @click="$router.push('/v2/settings')">系统设置</el-dropdown-item>
              <el-dropdown-item divided @click="logout">退出登录</el-dropdown-item>
            </el-dropdown-menu>
          </template>
        </el-dropdown>
      </div>
    </header>

    <div ref="mainRef" class="v2-main">
      <!-- 页面切换：退场 100ms + 进场 180ms ≈ 280ms。
           用 out-in 而不是同时进行：两页同时在文档流里会让内容高度塌一下，
           对着一张会跳的表格做渐隐，比不做动效更难受。 -->
      <router-view v-slot="{ Component, route: current }">
        <transition name="page" mode="out-in">
          <component :is="Component" :key="current.path" @quick-create="showQuickCreate = true" />
        </transition>
      </router-view>
    </div>

    <CommandPalette v-model="paletteOpen" :actions="paletteActions" />

    <el-dialog v-model="showQuickCreate" title="新建项目" width="520px" class="rs-dialog--md">
      <el-form :model="quickForm" label-width="100px">
        <el-form-item label="项目名称" required>
          <el-input v-model="quickForm.name" placeholder="如：XX公司渗透测试" @keyup.enter="quickCreateProject" />
        </el-form-item>
        <el-form-item label="项目模式">
          <el-radio-group v-model="quickForm.mode">
            <el-radio-button value="combat">实战</el-radio-button>
            <el-radio-button value="range">靶场</el-radio-button>
            <el-radio-button value="research">研究</el-radio-button>
          </el-radio-group>
        </el-form-item>
        <!-- 实战模式的客户名和授权期是合规凭证，缺了后端会 400，这里先说清楚 -->
        <el-form-item v-if="quickForm.mode === 'combat'" label="客户名称" required>
          <el-input v-model="quickForm.client_name" placeholder="委托方全称" />
        </el-form-item>
        <p v-if="quickForm.mode === 'combat'" class="v2-form-hint">
          实战模式下客户名称和授权期都是必填，创建后可在项目详情页补授权期。
        </p>
      </el-form>
      <template #footer>
        <el-button @click="showQuickCreate = false">取消</el-button>
        <el-button type="primary" @click="quickCreateProject" :loading="quickCreating">创建并进入</el-button>
      </template>
    </el-dialog>

    <div v-if="showTerminal" class="v2-terminal-panel">
      <div class="v2-terminal-header">
        <div class="v2-term-tabs">
          <button
            v-for="(s, i) in termSessions"
            :key="s"
            type="button"
            class="v2-term-tab"
            :class="{ 'is-on': activeSession === s }"
            @click="activeSession = s"
          >
            {{ s }}
            <span v-if="termSessions.length > 1" class="v2-term-close" @click.stop="closeSession(i)">×</span>
          </button>
          <button type="button" class="v2-term-add" aria-label="新建终端会话" @click="addSession">+</button>
        </div>
        <button type="button" class="v2-term-hide" aria-label="收起终端" @click="showTerminal = false">✕</button>
      </div>
      <TerminalPanel :key="activeSession" :session-id="activeSession" />
    </div>

    <button type="button" class="v2-terminal-bar" @click="showTerminal = !showTerminal">
      {{ showTerminal ? '▼ 收起终端' : '▲ 终端 (Ctrl+`)' }}
    </button>
  </div>
</template>

<script setup>
import { computed, onMounted, onUnmounted, ref, watch } from 'vue'
import { useRouter, useRoute } from 'vue-router'
import { ElMessage } from 'element-plus'
import api from '../stores/api'
import { NAV_GROUPS, isNavActive } from '../navigation'
import CommandPalette from '../components/CommandPalette.vue'
import TerminalPanel from '../components/TerminalPanel.vue'

const router = useRouter()
const route = useRoute()

const isDark = ref(localStorage.getItem('rs_theme') !== 'light')
// 导航默认展开：hover 才展开会导致「想点二级项，鼠标一动侧栏又缩回去」
const collapsed = ref(localStorage.getItem('rs_nav_collapsed') === '1')

// 窄屏（≤1024）没有横向空间同时放侧栏和内容：侧栏改成抽屉，
// 之前的做法是侧栏始终占 224px，414 宽的手机上正文只剩 190px。
const isNarrow = ref(false)
const navOpen = ref(false)
let mq = null
const syncViewport = () => {
  isNarrow.value = mq.matches
  if (!mq.matches) navOpen.value = false
}

const toggleSidebar = () => {
  if (isNarrow.value) {
    navOpen.value = !navOpen.value
    return
  }
  collapsed.value = !collapsed.value
  localStorage.setItem('rs_nav_collapsed', collapsed.value ? '1' : '0')
}

// 分组折叠：20 个入口全铺开会把侧栏撑得比内容还长
const collapsedGroups = ref(readCollapsedGroups())
function readCollapsedGroups() {
  try {
    const raw = JSON.parse(localStorage.getItem('rs_nav_groups') || '[]')
    return Array.isArray(raw) ? raw : []
  } catch { return [] }
}
function toggleGroup(title) {
  const set = new Set(collapsedGroups.value)
  if (set.has(title)) set.delete(title)
  else set.add(title)
  collapsedGroups.value = [...set]
  localStorage.setItem('rs_nav_groups', JSON.stringify(collapsedGroups.value))
}

// 服务健康状态：null = 还没查到（灰），true = 正常（绿），false = 异常（红）
const health = ref({ db: null, redis: null, scan: null })
const activeScans = ref(0)

const healthLabel = computed(() => {
  const bad = statusLights.value.filter((s) => s.color === 'red').length
  if (!statusLights.value.some((s) => s.color)) return '状态检测中'
  return bad ? `${bad} 项服务异常` : '所有服务正常'
})

const statusLights = computed(() => [
  { key: 'DB',    color: health.value.db === null ? '' : (health.value.db ? 'green' : 'red'),
    title: health.value.db === null ? '数据库状态未知' : (health.value.db ? '数据库正常' : '数据库连接失败') },
  { key: 'REDIS', color: health.value.redis === null ? '' : (health.value.redis ? 'green' : 'red'),
    title: health.value.redis === null ? '缓存状态未知' : (health.value.redis ? '缓存正常' : '缓存连接失败') },
  { key: 'SCAN',  color: health.value.scan === null ? '' : (health.value.scan ? 'amber' : 'red'),
    title: health.value.scan === null ? '扫描服务状态未知'
         : (health.value.scan ? `扫描服务正常${activeScans.value ? '，' + activeScans.value + ' 个任务运行中' : ''}` : '扫描服务不可达') },
])

async function refreshHealth() {
  try {
    const h = await api.get('/health')
    health.value.db = h.database === 'ok'
    health.value.redis = h.redis === 'ok'
    health.value.scan = true          // 能拿到响应说明后端活着
  } catch {
    health.value.db = false
    health.value.redis = false
    health.value.scan = false
  }
  try {
    const s = await api.get('/dashboard/summary')
    activeScans.value = (s.active_scans || []).length
  } catch { /* 摘要失败不影响状态灯 */ }
}

/** 侧栏角标：运行中的扫描任务数，回到 0 自动消失 */
const badgeOf = (to) => (to === '/v2/scanning' && activeScans.value ? String(activeScans.value) : '')

let healthTimer = null
const showTerminal = ref(false)
const paletteOpen = ref(false)
const mainRef = ref(null)
const paletteTrigger = ref(null)

const showQuickCreate = ref(false)
const quickCreating = ref(false)
const quickForm = ref({ name: '', mode: 'combat', client_name: '' })

const termSessions = ref(['main'])
const activeSession = ref('main')
let sessionCounter = 1

const addSession = () => { sessionCounter++; const name = `shell-${sessionCounter}`; termSessions.value.push(name); activeSession.value = name }
const closeSession = (index) => {
  const removed = termSessions.value.splice(index, 1)
  if (activeSession.value === removed[0]) activeSession.value = termSessions.value[Math.min(index, termSessions.value.length - 1)] || 'main'
  if (termSessions.value.length === 0) { termSessions.value = ['main']; activeSession.value = 'main' }
}

const toggleTheme = () => {
  isDark.value = !isDark.value
  document.documentElement.className = isDark.value ? 'dark' : 'light'
  localStorage.setItem('rs_theme', isDark.value ? 'dark' : 'light')
}

const userInitial = computed(() => {
  try { const token = localStorage.getItem('token'); if (!token) return 'U'; const payload = JSON.parse(atob(token.split('.')[1])); return (payload.username || 'U')[0].toUpperCase() } catch { return 'U' }
})

const logout = () => { localStorage.removeItem('token'); router.push('/v2/login') }

// 命令面板里的动作：外壳自己的状态，页面不该知道
const paletteActions = computed(() => [
  {
    key: 'new-project', label: '新建项目', desc: '建一个项目并进入它', kbd: 'Ctrl N',
    run: () => { showQuickCreate.value = true },
  },
  {
    key: 'toggle-theme', label: isDark.value ? '切到亮色主题' : '切到暗色主题', desc: '只影响这台机器', kbd: '☀',
    run: toggleTheme,
  },
  {
    key: 'terminal', label: showTerminal.value ? '收起终端' : '打开终端', desc: '当前项目的交互式 shell', kbd: 'Ctrl `',
    run: () => { showTerminal.value = !showTerminal.value },
  },
  {
    key: 'health', label: '重新检测服务状态', desc: '数据库 / 缓存 / 扫描队列', kbd: '↻',
    run: () => { refreshHealth(); ElMessage.success('已重新检测服务状态') },
  },
])

const projectNameCache = ref({})
const breadcrumbs = computed(() => {
  const crumbs = [{ label: 'REDSCOPE', path: '/v2' }]
  const path = route.path
  const projectId = route.params.id

  if (path.startsWith('/v2/projects') && projectId) {
    crumbs.push({ label: 'PROJECTS', path: '/v2/projects' })
    crumbs.push({ label: projectNameCache.value[projectId] || `#${projectId}`, path: `/v2/projects/${projectId}` })
    const sub = path.split('/').slice(4)[0]
    if (sub) {
      const subLabels = { assets: 'ASSETS', scanning: 'SCAN OPS', findings: 'VULNS', operations: 'OPS', testing: 'TESTING', redblue: 'RED vs BLUE', 'llm-test': 'LLM SEC' }
      crumbs.push({ label: subLabels[sub] || sub.toUpperCase() })
    }
  } else if (route.meta.title) {
    crumbs.push({ label: route.meta.title })
  }
  return crumbs
})

// 换页回到顶部：不然从长表格点进详情，会停在上一个页面的滚动位置，
// 看起来像「新页面只有一半内容」
watch(() => route.path, () => {
  if (mainRef.value) mainRef.value.scrollTop = 0
  navOpen.value = false
})

watch(() => route.params.id, async (id) => {
  if (id && !projectNameCache.value[id]) {
    try {
      const res = await api.get(`/projects/${id}`)
      projectNameCache.value[id] = res.name
    } catch { /* 面包屑拿不到名字就显示 #id，不阻塞页面 */ }
  }
}, { immediate: true })

const quickCreateProject = async () => {
  if (!quickForm.value.name.trim()) { ElMessage.warning('请输入项目名称'); return }
  if (quickForm.value.mode === 'combat' && !quickForm.value.client_name.trim()) {
    ElMessage.warning('实战模式必须填客户名称')
    return
  }
  quickCreating.value = true
  try {
    const res = await api.post('/projects', {
      ...quickForm.value,
      name: quickForm.value.name.trim(),
      client_name: quickForm.value.client_name.trim(),
    })
    showQuickCreate.value = false
    quickForm.value = { name: '', mode: 'combat', client_name: '' }
    ElMessage.success('项目已创建')
    router.push(`/v2/projects/${res.id}`)
  } catch (e) {
    ElMessage.error(e.response?.data?.detail || '创建失败')
  } finally { quickCreating.value = false }
}

const handleKeydown = (e) => {
  const mod = e.metaKey || e.ctrlKey
  if (mod && e.key.toLowerCase() === 'k') {
    e.preventDefault()
    paletteOpen.value = !paletteOpen.value
    return
  }
  if (mod && e.key === '`') { e.preventDefault(); showTerminal.value = !showTerminal.value; return }
  if (mod && e.key.toLowerCase() === 'n') { e.preventDefault(); showQuickCreate.value = true }
}

onMounted(() => {
  mq = window.matchMedia('(max-width: 1024px)')
  syncViewport()
  mq.addEventListener('change', syncViewport)
  window.addEventListener('keydown', handleKeydown)
  document.documentElement.className = isDark.value ? 'dark' : 'light'
  refreshHealth()
  healthTimer = setInterval(refreshHealth, 30000)   // 30 秒刷新，别太频繁
})
onUnmounted(() => {
  mq?.removeEventListener('change', syncViewport)
  window.removeEventListener('keydown', handleKeydown)
  if (healthTimer) clearInterval(healthTimer)
})
</script>

<style scoped>
.v2-nav-title {
  display: flex;
  align-items: center;
  justify-content: space-between;
  width: 100%;
  padding: var(--rs-space-4) var(--rs-space-8);
  background: transparent;
  border: none;
  cursor: pointer;
  color: var(--rs-text-tertiary);
  font-size: var(--rs-fs-label);
  font-weight: 600;
  letter-spacing: 0.06em;
  text-transform: uppercase;
}

.v2-nav-title:hover { color: var(--rs-text-secondary); }

.v2-nav-caret {
  width: 12px;
  height: 12px;
  transition: transform var(--rs-dur-base) var(--rs-ease-in);
}

.v2-nav-caret.is-closed { transform: rotate(-90deg); }

.v2-nav-items { display: flex; flex-direction: column; gap: 1px; }

.v2-palette-trigger {
  display: flex;
  align-items: center;
  gap: var(--rs-space-8);
  min-width: 220px;
  height: 28px;
  padding: 0 var(--rs-space-8);
  background: var(--rs-bg-card);
  border: 1px solid var(--rs-border-subtle);
  border-radius: var(--rs-r-2);
  cursor: pointer;
  color: var(--rs-text-tertiary);
}

.v2-palette-trigger:hover { border-color: var(--rs-border-strong); color: var(--rs-text-secondary); }

.v2-palette-trigger:focus-visible {
  outline: none;
  border-color: var(--rs-border-focus);
  box-shadow: var(--rs-shadow-glow);
}

.v2-palette-icon { font-size: 13px; }

.v2-palette-text {
  flex: 1;
  text-align: left;
  font-size: var(--rs-fs-meta);
}

.v2-form-hint {
  margin: 0 0 var(--rs-space-12) 100px;
  font-size: var(--rs-fs-meta);
  color: var(--rs-text-tertiary);
}

.v2-term-tabs { display: flex; align-items: center; gap: var(--rs-space-4); }

.v2-term-tab {
  display: inline-flex;
  align-items: center;
  gap: var(--rs-space-4);
  padding: 2px var(--rs-space-8);
  background: transparent;
  border: 1px solid transparent;
  border-radius: var(--rs-r-1);
  cursor: pointer;
  color: var(--rs-text-tertiary);
  font-family: var(--rs-font-mono);
  font-size: var(--rs-fs-label);
}

.v2-term-tab.is-on {
  background: var(--rs-accent-dim);
  border-color: var(--rs-accent);
  color: var(--rs-text-primary);
}

.v2-term-close { opacity: 0.6; }
.v2-term-close:hover { opacity: 1; }

.v2-term-add,
.v2-term-hide {
  background: transparent;
  border: none;
  cursor: pointer;
  color: var(--rs-text-tertiary);
  font-size: var(--rs-fs-body);
}

.v2-term-hide { margin-left: auto; }

@media (max-width: 900px) {
  .v2-palette-text { display: none; }
  .v2-palette-trigger { min-width: 0; }
  .v2-health { display: none; }
}

@media (prefers-reduced-motion: reduce) {
  .v2-nav-caret { transition: none; }
}
</style>