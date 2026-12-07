<!--
  DS · 全局命令面板（⌘K / Ctrl+K）

  为什么不是「搜索框下拉」：顶栏那个下拉只能搜四类实体，且必须先把鼠标挪过去。
  红的现场是左手在终端、右手在鼠标，中间要不停跳页面。命令面板把三种动作合成一个入口：

      去某页（30 个路由 + 当前项目的 8 个二级页）
      找东西（项目 / 漏洞 / 资产 / 情报，走 /search）
      做动作（新建项目、切主题、开终端…）

  键盘契约：↑↓ 移动、Enter 执行、Esc 关闭、打开时焦点在输入框、关闭后焦点回到触发按钮。
-->
<template>
  <Teleport to="body">
    <div v-if="modelValue" class="rs-cmd" @mousedown.self="close">
      <div
        ref="panelRef"
        class="rs-cmd__panel"
        role="dialog"
        aria-modal="true"
        aria-label="命令面板"
        @keydown="onKeydown"
      >
        <div class="rs-cmd__search">
          <svg class="rs-cmd__search-icon" viewBox="0 0 24 24" fill="none" aria-hidden="true">
            <circle cx="11" cy="11" r="6.5" stroke="currentColor" stroke-width="1.6" />
            <path d="m16 16 4.5 4.5" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" />
          </svg>
          <input
            ref="inputRef"
            v-model="query"
            class="rs-cmd__input"
            type="text"
            role="combobox"
            aria-expanded="true"
            :aria-activedescendant="activeId"
            aria-controls="rs-cmd-list"
            placeholder="跳转页面、搜索漏洞 / 资产 / 项目，或执行动作"
            autocomplete="off"
            spellcheck="false"
          />
          <kbd class="rs-cmd__kbd">ESC</kbd>
        </div>

        <div id="rs-cmd-list" class="rs-cmd__list" role="listbox" aria-label="命令与结果">
          <template v-for="group in visibleGroups" :key="group.title">
            <div class="rs-cmd__group-title" role="presentation">{{ group.title }}</div>
            <button
              v-for="item in group.items"
              :id="`rs-cmd-${item.id}`"
              :data-cmd-id="item.id"
              :key="item.id"
              type="button"
              role="option"
              :aria-selected="flat[activeIndex]?.id === item.id"
              class="rs-cmd__item"
              :class="{ 'is-active': flat[activeIndex]?.id === item.id }"
              @mousemove="setActive(item.id)"
              @click="runItem(item)"
            >
              <span class="rs-cmd__item-main">
                <span class="rs-cmd__item-label">{{ item.label }}</span>
                <span v-if="item.desc" class="rs-cmd__item-desc">{{ item.desc }}</span>
              </span>
              <span v-if="item.meta" class="rs-cmd__item-meta">{{ item.meta }}</span>
            </button>
          </template>

          <p v-if="searching" class="rs-cmd__status" role="status">正在搜索「{{ query }}」…</p>
          <p v-else-if="!flat.length" class="rs-cmd__status">
            没有匹配的页面或结果。换个词，或者直接回车去「项目列表」。
          </p>
        </div>

        <div class="rs-cmd__foot">
          <span><kbd>↑</kbd><kbd>↓</kbd> 选择</span>
          <span><kbd>Enter</kbd> 执行</span>
          <span><kbd>ESC</kbd> 关闭</span>
          <span class="rs-cmd__foot-hint">共 {{ flat.length }} 项</span>
        </div>
      </div>
    </div>
  </Teleport>
</template>

<script setup>
import { computed, nextTick, ref, watch } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import api from '../stores/api'
import { ALL_PAGES, PROJECT_PAGES } from '../navigation'

const props = defineProps({
  modelValue: { type: Boolean, default: false },
  /** 由外壳注入的动作，避免面板自己去碰主题/终端这些外壳状态 */
  actions: { type: Array, default: () => [] },
})
const emit = defineEmits(['update:modelValue'])

const router = useRouter()
const route = useRoute()

const panelRef = ref(null)
const inputRef = ref(null)
const query = ref('')
const activeIndex = ref(0)
const searching = ref(false)
const results = ref({ projects: [], findings: [], assets: [], knowledge: [] })

let lastFocused = null
let searchTimer = null
let searchSeq = 0

const normalize = (s) => (s || '').toLowerCase().trim()

/** 没有输入时：动作 + 页面 + 当前项目的二级页 */
const idleGroups = computed(() => {
  const groups = []
  if (props.actions.length) {
    groups.push({
      title: '动作',
      items: props.actions.map((a) => ({
        id: `action-${a.key}`,
        label: a.label,
        desc: a.desc,
        meta: a.kbd,
        run: a.run,
      })),
    })
  }
  groups.push({
    title: '页面',
    items: ALL_PAGES.map((page) => ({
      id: `page-${page.to}`,
      label: page.label,
      desc: page.desc,
      meta: page.group,
      run: () => router.push(page.to),
    })),
  })

  const pid = route.params.id
  if (pid) {
    groups.push({
      title: '当前项目',
      items: PROJECT_PAGES.map((page) => ({
        id: `project-${page.path}`,
        label: page.label,
        desc: page.desc,
        meta: `#${pid}`,
        run: () => router.push(`/v2/projects/${pid}${page.path}`),
      })),
    })
  }
  return groups
})

/** 有输入时：页面按关键词过滤 + 服务端搜索结果 */
const filteredGroups = computed(() => {
  const q = normalize(query.value)
  const groups = []

  const actions = props.actions.filter((a) => normalize(a.label).includes(q))
  if (actions.length) {
    groups.push({
      title: '动作',
      items: actions.map((a) => ({
        id: `action-${a.key}`, label: a.label, desc: a.desc, meta: a.kbd, run: a.run,
      })),
    })
  }

  const pages = ALL_PAGES.filter(
    (p) => normalize(p.label).includes(q) || normalize(p.desc).includes(q) || normalize(p.to).includes(q),
  )
  if (pages.length) {
    groups.push({
      title: '页面',
      items: pages.map((page) => ({
        id: `page-${page.to}`,
        label: page.label,
        desc: page.desc,
        meta: page.group,
        run: () => router.push(page.to),
      })),
    })
  }

  const entityGroups = [
    { key: 'projects', title: '项目', to: (r) => `/v2/projects/${r.id}`, label: (r) => r.name, desc: () => '进入项目详情' },
    {
      key: 'findings',
      title: '漏洞',
      to: (r) => `/v2/projects/${r.project_id}/findings`,
      label: (r) => r.title,
      desc: (r) => [r.severity, r.vuln_type].filter(Boolean).join(' · ') || '漏洞',
    },
    {
      key: 'assets',
      title: '资产',
      to: (r) => `/v2/projects/${r.project_id}/assets`,
      label: (r) => r.host,
      desc: (r) => [r.application, r.port].filter(Boolean).join(' · ') || '资产',
    },
    {
      key: 'knowledge',
      title: '情报',
      to: () => '/v2/knowledge',
      label: (r) => [r.cve_id, r.title].filter(Boolean).join(' '),
      desc: (r) => r.severity || '漏洞情报',
    },
  ]

  for (const g of entityGroups) {
    const rows = results.value[g.key] || []
    if (!rows.length) continue
    groups.push({
      title: g.title,
      items: rows.map((r) => ({
        id: `${g.key}-${r.id}`,
        label: g.label(r) || '(无标题)',
        desc: g.desc(r),
        meta: '打开',
        run: () => router.push(g.to(r)),
      })),
    })
  }

  return groups
})

const visibleGroups = computed(() => (normalize(query.value) ? filteredGroups.value : idleGroups.value))
const flat = computed(() => visibleGroups.value.flatMap((g) => g.items))
const activeId = computed(() => {
  const item = flat.value[activeIndex.value]
  return item ? `rs-cmd-${item.id}` : undefined
})

const setActive = (id) => {
  const idx = flat.value.findIndex((i) => i.id === id)
  if (idx >= 0) activeIndex.value = idx
}

const move = (delta) => {
  const total = flat.value.length
  if (!total) return
  activeIndex.value = (activeIndex.value + delta + total) % total
  nextTick(() => {
    const id = flat.value[activeIndex.value]?.id
    const el = id ? panelRef.value?.querySelector(`[data-cmd-id="${id}"]`) : null
    el?.scrollIntoView?.({ block: 'nearest' })
  })
}

const runItem = (item) => {
  if (!item) return
  close()
  item.run?.()
}

const onKeydown = (e) => {
  if (e.key === 'ArrowDown') { e.preventDefault(); move(1) }
  else if (e.key === 'ArrowUp') { e.preventDefault(); move(-1) }
  else if (e.key === 'Enter') { e.preventDefault(); runItem(flat.value[activeIndex.value]) }
  else if (e.key === 'Escape') { e.preventDefault(); close() }
  else if (e.key === 'Tab') {
    // 面板里只有一个输入框，Tab 出去会跑到背后的页面 —— 自己圈住焦点
    e.preventDefault()
  }
}

const close = () => emit('update:modelValue', false)

/** 搜索：2 个字符起才发请求，250ms 防抖，结果按序号丢弃过期响应 */
function scheduleSearch() {
  clearTimeout(searchTimer)
  const q = query.value.trim()
  if (q.length < 2) {
    results.value = { projects: [], findings: [], assets: [], knowledge: [] }
    searching.value = false
    return
  }
  searching.value = true
  const seq = ++searchSeq
  searchTimer = setTimeout(async () => {
    try {
      const res = await api.get('/search', { params: { q } })
      if (seq !== searchSeq) return // 后来的请求已经覆盖，丢掉这份
      results.value = {
        projects: res.projects || [],
        findings: res.findings || [],
        assets: res.assets || [],
        knowledge: res.knowledge || [],
      }
    } catch {
      if (seq === searchSeq) results.value = { projects: [], findings: [], assets: [], knowledge: [] }
    } finally {
      if (seq === searchSeq) searching.value = false
    }
  }, 250)
}

watch(query, () => {
  activeIndex.value = 0
  scheduleSearch()
})

// immediate：如果面板是被挂载时就打开的（记住的上次状态、测试），也要抢到焦点
watch(() => props.modelValue, async (open) => {
  if (open) {
    lastFocused = document.activeElement
    query.value = ''
    activeIndex.value = 0
    results.value = { projects: [], findings: [], assets: [], knowledge: [] }
    searching.value = false
    await nextTick()
    inputRef.value?.focus()
  } else {
    clearTimeout(searchTimer)
    const back = lastFocused
    lastFocused = null
    await nextTick()
    if (back && typeof back.focus === 'function' && document.contains(back)) back.focus()
  }
}, { immediate: true })

// 路由变化（点结果跳走了）时自动收起，避免面板盖在新页面上
watch(() => route.fullPath, () => { if (props.modelValue) close() })
</script>

<style scoped>
.rs-cmd {
  position: fixed;
  inset: 0;
  z-index: var(--rs-z-modal);
  display: flex;
  align-items: flex-start;
  justify-content: center;
  padding: 12vh var(--rs-space-16) var(--rs-space-16);
  background: var(--rs-overlay);
  backdrop-filter: blur(2px);
}

.rs-cmd__panel {
  width: min(680px, 100%);
  max-height: 68vh;
  display: flex;
  flex-direction: column;
  background: var(--rs-bg-elevated);
  border: 1px solid var(--rs-border-strong);
  border-radius: var(--rs-r-3);
  box-shadow: var(--rs-shadow-3);
  overflow: hidden;
}

.rs-cmd__search {
  display: flex;
  align-items: center;
  gap: var(--rs-space-8);
  padding: var(--rs-space-12) var(--rs-space-16);
  border-bottom: 1px solid var(--rs-border-subtle);
}

.rs-cmd__search-icon {
  width: 16px;
  height: 16px;
  flex: none;
  color: var(--rs-text-tertiary);
}

.rs-cmd__input {
  flex: 1;
  min-width: 0;
  height: 26px;
  border: none;
  outline: none;
  background: transparent;
  color: var(--rs-text-primary);
  font-family: var(--rs-font-sans);
  font-size: var(--rs-fs-h3);
}

.rs-cmd__input::placeholder { color: var(--rs-text-placeholder); }

.rs-cmd__kbd,
.rs-cmd__foot kbd {
  padding: 1px 5px;
  border: 1px solid var(--rs-border-subtle);
  border-radius: var(--rs-r-1);
  background: var(--rs-bg-card);
  color: var(--rs-text-tertiary);
  font-family: var(--rs-font-mono);
  font-size: var(--rs-fs-label);
}

.rs-cmd__list {
  flex: 1;
  min-height: 0;
  overflow-y: auto;
  padding: var(--rs-space-6) var(--rs-space-6) var(--rs-space-8);
}

.rs-cmd__group-title {
  padding: var(--rs-space-8) var(--rs-space-8) var(--rs-space-4);
  font-size: var(--rs-fs-label);
  font-weight: 600;
  letter-spacing: 0.06em;
  text-transform: uppercase;
  color: var(--rs-text-tertiary);
}

.rs-cmd__item {
  display: flex;
  align-items: center;
  gap: var(--rs-space-8);
  width: 100%;
  padding: var(--rs-space-8);
  text-align: left;
  background: transparent;
  border: none;
  border-radius: var(--rs-r-1);
  cursor: pointer;
  color: var(--rs-text-primary);
}

.rs-cmd__item.is-active {
  background: var(--rs-accent-dim);
  box-shadow: inset 2px 0 0 var(--rs-accent);
}

.rs-cmd__item-main {
  display: flex;
  flex-direction: column;
  gap: 1px;
  min-width: 0;
  flex: 1;
}

.rs-cmd__item-label {
  font-size: var(--rs-fs-body);
  font-weight: 500;
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}

.rs-cmd__item-desc {
  font-size: var(--rs-fs-meta);
  color: var(--rs-text-tertiary);
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}

.rs-cmd__item-meta {
  flex: none;
  font-family: var(--rs-font-mono);
  font-size: var(--rs-fs-label);
  color: var(--rs-text-placeholder);
}

.rs-cmd__status {
  padding: var(--rs-space-16) var(--rs-space-12);
  font-size: var(--rs-fs-meta);
  color: var(--rs-text-tertiary);
  text-align: center;
}

.rs-cmd__foot {
  display: flex;
  align-items: center;
  gap: var(--rs-space-12);
  padding: var(--rs-space-8) var(--rs-space-16);
  border-top: 1px solid var(--rs-border-subtle);
  font-size: var(--rs-fs-label);
  color: var(--rs-text-tertiary);
}

.rs-cmd__foot-hint { margin-left: auto; }

@media (max-width: 640px) {
  .rs-cmd { padding-top: 6vh; }
  .rs-cmd__panel { max-height: 80vh; }
  .rs-cmd__item-desc { display: none; }
}
</style>