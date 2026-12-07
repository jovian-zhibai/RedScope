<template>
  <div>
    <div class="rs-section">
      <div>
        <h3 class="rs-section__title">授权边界</h3>
        <p class="rs-section__hint">白名单里的目标才会被扫描；黑名单永远不碰。规则变更会留痕，报告里能交代清楚测了哪些。</p>
      </div>
      <el-button size="small" type="primary" @click="showAdd = true" v-if="mode === 'combat'">添加规则</el-button>
    </div>

    <div v-if="mode === 'range'" class="rs-hint" style="margin-bottom: 12px;">
      靶场模式：边界检查已关闭，只对公网 IP 做提醒。
    </div>
    <div v-if="mode === 'research'" class="rs-hint" style="margin-bottom: 12px;">
      研究模式：无边界限制。
    </div>

    <el-table :data="rules" style="width: 100%;" v-if="rules.length" v-loading="loading">
      <el-table-column prop="rule_type" label="类型" width="80">
        <template #default="{ row }">
          <el-tag :type="row.rule_type === 'include' ? 'success' : 'danger'" size="small">
            {{ row.rule_type === 'include' ? '白名单' : '黑名单' }}
          </el-tag>
        </template>
      </el-table-column>
      <el-table-column prop="target_type" label="目标类型" width="100" />
      <el-table-column prop="target_value" label="目标值" min-width="200" />
      <el-table-column prop="description" label="备注" min-width="150" />
      <el-table-column label="操作" width="80">
        <template #default="{ row }">
          <el-button type="danger" size="small" text @click="deleteRule(row.id)">删除</el-button>
        </template>
      </el-table-column>
    </el-table>
    <RsState
      v-else-if="mode === 'combat'"
      state="empty"
      title="还没有边界规则"
      description="实战项目必须先划范围：把客户授权的网段加进白名单，扫描才不会越界 —— 这是合规底线。"
      action-text="添加第一条规则"
      inline
      @action="showAdd = true"
    />
    <RsState v-else state="empty" title="当前模式不需要边界规则" description="靶场与研究模式不做边界拦截。" inline />

    <!-- Change Log -->
    <div v-if="changelog.length" style="margin-top: 20px;">
      <h3 class="rs-section__title" style="margin-bottom: 8px;">变更历史</h3>
      <el-timeline>
        <el-timeline-item v-for="log in changelog" :key="log.id" :timestamp="log.changed_at?.replace('T', ' ').slice(0, 19)" placement="top">
          <span style="font-size: 13px;">
            <el-tag :type="log.action === 'add' ? 'success' : 'danger'" size="small">{{ log.action === 'add' ? '新增' : '删除' }}</el-tag>
            {{ log.target_value }}
            <span v-if="log.reason" style="color: var(--rs-text-secondary); margin-left: 8px;">{{ log.reason }}</span>
          </span>
        </el-timeline-item>
      </el-timeline>
    </div>

    <el-dialog v-model="showAdd" title="添加边界规则" width="480px">
      <el-form :model="form" label-width="80px">
        <el-form-item label="类型">
          <el-radio-group v-model="form.rule_type">
            <el-radio value="include">白名单(允许)</el-radio>
            <el-radio value="exclude">黑名单(禁止)</el-radio>
          </el-radio-group>
        </el-form-item>
        <el-form-item label="目标类型">
          <el-select v-model="form.target_type">
            <el-option value="domain" label="域名" /><el-option value="ip" label="IP" />
            <el-option value="cidr" label="CIDR网段" /><el-option value="url" label="URL" /><el-option value="port" label="端口" />
          </el-select>
        </el-form-item>
        <el-form-item label="目标值"><el-input v-model="form.target_value" placeholder="如 *.example.com 或 192.168.1.0/24" /></el-form-item>
        <el-form-item label="备注"><el-input v-model="form.description" placeholder="如: 客户支付系统不能碰" /></el-form-item>
      </el-form>
      <template #footer>
        <el-button @click="showAdd = false">取消</el-button>
        <el-button type="primary" @click="addRule">添加</el-button>
      </template>
    </el-dialog>
  </div>
</template>

<script setup>
import { ref, onMounted } from 'vue'
import api from '../stores/api'
import { RsState } from './ui'

const props = defineProps({ projectId: Number, mode: String })
const rules = ref([])
const changelog = ref([])
const loading = ref(false)
const showAdd = ref(false)
const form = ref({ rule_type: 'include', target_type: 'cidr', target_value: '', description: '' })

const load = async () => {
  const [r, cl] = await Promise.all([
    api.get(`/projects/${props.projectId}/scope`),
    api.get(`/projects/${props.projectId}/scope/changelog`),
  ])
  rules.value = r.items || []
  changelog.value = cl.items || []
}
const addRule = async () => { await api.post(`/projects/${props.projectId}/scope`, form.value); showAdd.value = false; await load() }
const deleteRule = async (id) => { await api.delete(`/projects/${props.projectId}/scope/${id}`); await load() }
onMounted(load)
</script>
