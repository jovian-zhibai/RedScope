<!--
  战术库（GET /playbooks）

  为什么单独一页：以前一个打法只能在它所在项目的「工作 Session」里翻出来，
  换个项目就得回去翻记录。战术库把全部项目里标记为 Playbook 的终端录制
  汇总到一处 —— 这是「下次遇到同类环境直接照着打」的地方。

  后端只返回摘要（名称 / 命令数 / 所属项目 / 时间），没有逐条命令的详情接口，
  所以这里不编造命令列表：点「去项目」看完整录制，是唯一诚实的入口。
-->
<template>
  <div>
    <div class="rs-page-head">
      <div class="rs-page-head__main">
        <h2 class="rs-page-head__title">战术库</h2>
        <p class="rs-page-head__desc">
          跨项目复用的打法记录。在任意的「工作 Session」里把一次操作存成 Playbook，
          就会汇到这里 —— 下次遇到同类环境不用重打一遍。
        </p>
      </div>
      <div class="rs-page-head__actions">
        <el-button :loading="loading" @click="load">刷新</el-button>
        <el-button type="primary" @click="$router.push('/v2/projects')">去项目里录制</el-button>
      </div>
    </div>

    <RsFacets :items="facetItems" label="战术库统计" />

    <div class="rs-toolbar">
      <el-input v-model="keyword" placeholder="搜索战术名 / 项目名" clearable class="rs-w-280">
        <template #prefix><el-icon><Search /></el-icon></template>
      </el-input>
      <span class="rs-toolbar__spacer" />
      <span class="rs-toolbar__hint">共 {{ filtered.length }} 条记录</span>
    </div>

    <el-table v-loading="loading" :data="filtered" class="rs-w-full" row-key="id">
      <template #empty>
        <div v-if="loading" class="h-160" />
        <RsState
          v-else
          :state="loadError ? 'error' : 'empty'"
          :error="loadError"
          :title="keyword ? '没有匹配的战术' : '战术库还是空的'"
          :description="
            keyword
              ? '换个关键词再试；也可能是这条记录的项目名变了。'
              : '进任意项目 → 工作 Session → 保存录制，勾上「保存为 Playbook」，这里就会出现。'
          "
          :action-text="keyword ? '清空搜索' : '去项目管理'"
          inline
          bare
          @retry="load"
          @action="keyword ? (keyword = '') : $router.push('/v2/projects')"
        />
      </template>

      <el-table-column label="战术名称" :min-width="isCompact ? 180 : 260">
        <template #default="{ row }">
          <div class="rs-cell-stack">
            <span class="rs-cell-title">{{ row.title || '未命名录制' }}</span>
            <span class="rs-cell-sub">Playbook · 终端录制</span>
          </div>
        </template>
      </el-table-column>

      <el-table-column label="命令数" width="100" align="right">
        <template #default="{ row }"><span class="rs-num">{{ row.commands_count ?? 0 }}</span></template>
      </el-table-column>

      <el-table-column v-if="!isCompact" label="所属项目" min-width="180">
        <template #default="{ row }">
          <router-link class="rs-link" :to="`/v2/projects/${row.project_id}?tab=sessions`">
            {{ projectName(row.project_id) }}
          </router-link>
        </template>
      </el-table-column>

      <el-table-column v-if="!isCompact" label="保存时间" width="170">
        <template #default="{ row }"><span class="rs-mono rs-cell-sub">{{ fmt(row.recorded_at) }}</span></template>
      </el-table-column>

      <el-table-column v-if="!isCompact" label="操作" width="110" align="right">
        <template #default="{ row }">
          <el-button size="small" text type="primary" @click="$router.push(`/v2/projects/${row.project_id}?tab=sessions`)">
            去项目
          </el-button>
        </template>
      </el-table-column>
    </el-table>
  </div>
</template>

<script setup>
import { computed, onMounted, ref } from 'vue'
import api from '../stores/api'
import { useCompact } from '../composables/useCompact'
import { RsState, RsFacets } from '../components/ui'

const { isCompact, isNarrow } = useCompact()
const loading = ref(true)
const loadError = ref('')
const records = ref([])
const projects = ref([])
const keyword = ref('')

const load = async () => {
  loading.value = true
  loadError.value = ''
  try {
    // 项目名要显示成人看得懂的，而不是 #12 —— 顺带把项目列表拿回来做映射
    const [res, projRes] = await Promise.all([
      api.get('/playbooks'),
      api.get('/projects').catch(() => ({ items: [] })),
    ])
    records.value = res.items || []
    projects.value = projRes.items || []
  } catch (e) {
    loadError.value = e.response?.data?.detail || e.friendlyMessage || e.message || '加载战术库失败'
  } finally {
    loading.value = false
  }
}

const projectName = (id) => projects.value.find((p) => p.id === id)?.name || `项目 #${id}`

const filtered = computed(() => {
  const kw = keyword.value.trim().toLowerCase()
  if (!kw) return records.value
  return records.value.filter(
    (r) => (r.title || '').toLowerCase().includes(kw) || projectName(r.project_id).toLowerCase().includes(kw),
  )
})

const facetItems = computed(() => {
  const totalCommands = records.value.reduce((sum, r) => sum + (r.commands_count || 0), 0)
  const projectCount = new Set(records.value.map((r) => r.project_id)).size
  return [
    { label: '战术总数', value: records.value.length },
    { label: '覆盖项目', value: projectCount, tone: 'accent' },
    { label: '累计命令', value: totalCommands, tone: 'success' },
  ]
})

const fmt = (iso) => {
  if (!iso) return '—'
  const d = new Date(iso)
  if (Number.isNaN(d.getTime())) return '—'
  const pad = (n) => String(n).padStart(2, '0')
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}`
}

onMounted(load)
</script>