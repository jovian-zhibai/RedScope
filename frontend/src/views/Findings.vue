<template>
  <div>
    <div class="rs-page-head">
      <div class="rs-page-head__main">
        <el-button text size="small" @click="$router.push(`/v2/projects/${pid}?tab=findings`)">← 返回项目</el-button>
        <h2 class="rs-page-head__title">漏洞列表</h2>
        <p class="rs-page-head__desc">
          客户说「都修完了」时，用「批量标记待复测」推进队列再逐条验证 —— 复测通过才会从修复建议里消失。
          低置信度的条目是待验证线索，别直接写进报告。
        </p>
      </div>
      <div class="rs-page-head__actions">
        <el-button v-if="selectedIds.length" size="small" @click="batchMarkFixed">批量标记已修复 ({{ selectedIds.length }})</el-button>
        <el-button v-if="selectedIds.length" size="small" @click="batchMarkFP">批量标记误报 ({{ selectedIds.length }})</el-button>
        <!-- 客户说「都修完了」的时候用：一次几十条推进队列，再逐条验证 -->
        <el-button v-if="selectedIds.length" size="small" type="warning" @click="batchMarkRetest">
          批量标记待复测 ({{ selectedIds.length }})
        </el-button>
        <el-button size="small" @click="openRetestQueue">
          复测队列<el-badge v-if="retestCount" :value="retestCount" class="rs-ml-8" />
        </el-button>
        <el-button size="small" @click="linkAssets" :loading="linking">关联资产</el-button>
        <el-button type="primary" size="small" @click="showAdd = true"><el-icon><Plus /></el-icon> 手动录入</el-button>
      </div>
    </div>

    <!-- 统计条 = 筛选面：点「严重 12」直接把 severity 设成 critical，
         不用再去下面的下拉里选一次。修复率没有可筛的值，只展示。 -->
    <RsFacets v-model="severityFacet" :items="facetItems" label="漏洞统计与筛选" />

    <div class="rs-toolbar">
      <el-select v-model="filterSev" placeholder="全部等级" clearable class="rs-w-130" @change="currentPage = 1; load()">
        <el-option value="critical" label="严重" /><el-option value="high" label="高危" />
        <el-option value="medium" label="中危" /><el-option value="low" label="低危" />
      </el-select>
      <el-select v-model="filterStatus" placeholder="全部状态" clearable class="rs-w-140" @change="currentPage = 1; load()">
        <el-option value="unfixed" label="未修复" /><el-option value="fixing" label="修复中" />
        <el-option value="retest_pending" label="待复测" /><el-option value="reopen" label="复发" />
        <el-option value="fixed" label="已修复" />
      </el-select>
      <span class="rs-toolbar__spacer" />
      <!-- 列显隐：这张表在 1280 下要横向滚，得让人自己取舍 -->
      <el-popover placement="bottom-end" :width="200" trigger="click">
        <template #reference>
          <el-button size="small">列显示</el-button>
        </template>
        <div class="rs-colpick">
          <el-checkbox
            v-for="c in optionalColumns"
            :key="c.key"
            :model-value="!hidden[c.key]"
            @change="toggleColumn(c.key)"
          >{{ c.label }}</el-checkbox>
        </div>
      </el-popover>
      <span class="rs-toolbar__hint">共 {{ totalFindings }} 条</span>
    </div>

    <el-table v-loading="loading" :data="findings" class="rs-w-full" @selection-change="onSelect" @row-click="openDetail">
      <template #empty>
        <div v-if="loading" class="fv-loading" />
        <RsState
          v-else
          :state="loadError ? 'error' : 'empty'"
          :error="loadError"
          :title="filterSev || filterStatus ? '当前筛选下没有漏洞' : '还没有发现漏洞'"
          :description="
            filterSev || filterStatus
              ? '放宽筛选条件再看看；也可能是漏洞还没扫描出来。'
              : '跑一轮扫描，或在右上角手动录入已知漏洞。'
          "
          :action-text="filterSev || filterStatus ? '清空筛选' : ''"
          inline
          bare
          @retry="load"
          @action="filterSev = ''; filterStatus = ''; currentPage = 1; load()"
        />
      </template>
      <el-table-column v-if="!isCompact" type="selection" width="40" />
      <!-- 名称列带类型副标题，省掉一个独立列；风险列把等级 + CVSS/综合分合成一格 -->
      <el-table-column label="漏洞" :min-width="isCompact ? 150 : 260">
        <template #default="{ row }">
          <div class="rs-cell-stack">
            <span class="rs-cell-title rs-ellipsis" :title="row.title">{{ row.title }}</span>
            <span class="rs-cell-sub">{{ row.vuln_type || '未分类' }}<template v-if="row.found_by"> · {{ row.found_by }}</template></span>
          </div>
        </template>
      </el-table-column>
      <el-table-column label="风险" :width="isCompact ? 86 : 98">
        <template #default="{ row }">
          <div class="fv-risk">
            <span class="rs-sev" :class="row.severity">{{ sevShort[row.severity] || row.severity }}</span>
            <span
              v-if="row.combined_risk_score || row.cvss_score"
              class="rs-num fv-risk__score"
              :class="riskClass(row.combined_risk_score || row.cvss_score)"
            >{{ row.combined_risk_score || row.cvss_score }}</span>
          </div>
        </template>
      </el-table-column>
      <el-table-column v-if="!hidden.confidence && !isCompact" prop="confidence" label="置信度" width="82">
        <template #default="{ row }">
          <el-tooltip v-if="row.confidence" :content="row.confidence_reason || '无判定依据'" placement="top">
            <el-tag :type="row.confidence === 'high' ? 'success' : row.confidence === 'medium' ? 'warning' : 'info'" size="small">
              {{ {high:'高', medium:'中', low:'低'}[row.confidence] || row.confidence }}
            </el-tag>
          </el-tooltip>
          <span v-else class="rs-cell-sub">—</span>
        </template>
      </el-table-column>
      <el-table-column v-if="!hidden.foundBy && !isCompact" prop="found_by" label="来源" width="88" show-overflow-tooltip />
      <el-table-column prop="fix_status" label="修复状态" width="96">
        <template #default="{ row }">
          <el-tag :type="row.fix_status === 'fixed' ? 'success' : row.fix_status === 'fixing' ? 'warning' : 'danger'" size="small">
            {{ {unfixed:'未修复', fixing:'修复中', fixed:'已修复', reopen:'复发', retest_pending:'待复测'}[row.fix_status] || row.fix_status }}
          </el-tag>
        </template>
      </el-table-column>
      <el-table-column v-if="!hidden.verified && !isCompact" prop="is_verified" label="已验证" width="80">
        <template #default="{ row }">
          <span class="rs-status" :class="row.is_verified ? 'done' : 'pending'">
            {{ row.is_verified ? '已复测' : '未验证' }}
          </span>
        </template>
      </el-table-column>
      <el-table-column v-if="!isCompact" label="操作" width="132">
        <template #default="{ row }">
          <el-button size="small" @click.stop="openDetail(row)">详情</el-button>
          <el-button size="small" type="danger" @click.stop="deleteFinding(row)">删除</el-button>
        </template>
      </el-table-column>
    </el-table>

    <!-- Finding Detail Drawer -->
    <el-pagination v-if="totalFindings > pageSize" :current-page="currentPage" :page-size="pageSize" :total="totalFindings" @current-change="(p) => { currentPage = p; load() }" layout="prev, pager, next, total" class="rs-mt-16 fv-pager" />

    <el-drawer v-model="showDetail" :title="detailFinding?.title" size="600px">
      <div v-if="detailFinding">
        <div class="fv-row rs-mb-16">
          <span class="severity-badge" :class="detailFinding.severity">{{ detailFinding.severity }}</span>
          <el-tag size="small">{{ detailFinding.vuln_type }}</el-tag>
          <el-tag v-if="detailFinding.cvss_score" size="small" type="warning">CVSS {{ detailFinding.cvss_score }}</el-tag>
        </div>

        <h4 class="fv-h4">漏洞描述</h4>
        <div class="rs-pre-wrap">{{ detailFinding.description || '无描述' }}</div>

        <template v-if="detailFinding.confidence">
          <h4 class="fv-h4">置信度</h4>
          <div class="fv-row">
            <el-tag :type="detailFinding.confidence === 'high' ? 'success' : detailFinding.confidence === 'medium' ? 'warning' : 'info'" size="small">
              {{ {high:'高置信度', medium:'中置信度', low:'低置信度'}[detailFinding.confidence] || detailFinding.confidence }}
            </el-tag>
            <span v-if="detailFinding.confidence_reason" class="fv-note">
              {{ detailFinding.confidence_reason }}
            </span>
          </div>
          <div v-if="detailFinding.confidence === 'low'" class="fv-note fv-note--warning rs-mt-8">
            ⚠ 此项为待验证线索，建议人工确认后再决定是否上报
          </div>
        </template>

        <template v-if="detailFinding.detail">
          <h4 class="fv-h4">问题说明</h4>
          <div class="rs-pre-wrap">{{ detailFinding.detail }}</div>
        </template>

        <template v-if="detailFinding.solution">
          <h4 class="fv-h4">修复建议</h4>
          <div class="rs-pre-wrap">{{ detailFinding.solution }}</div>
        </template>

        <h4 class="fv-h4">复现步骤</h4>
        <div class="rs-pre-wrap">
          <template v-if="detailFinding.curl_command">{{ detailFinding.curl_command }}</template>
          <template v-else-if="detailFinding.evidence">技术细节见该条目的 evidence 字段</template>
          <template v-else>无复现步骤</template>
        </div>

        <div class="fv-split">
          <el-button size="small" @click="aiGenerateDesc" :loading="aiGenerating">AI 生成描述/修复建议</el-button>
        </div>

        <h4 class="fv-h4">修复状态</h4>
        <div class="fv-row fv-row--wrap">
          <el-button size="small" :type="detailFinding.fix_status === 'fixed' ? 'success' : ''" @click="updateStatus(detailFinding.id, 'fixed')">已修复</el-button>
          <el-button size="small" :type="detailFinding.fix_status === 'fixing' ? 'warning' : ''" @click="updateStatus(detailFinding.id, 'fixing')">修复中</el-button>
          <el-button size="small" :type="detailFinding.fix_status === 'unfixed' ? 'danger' : ''" @click="updateStatus(detailFinding.id, 'unfixed')">未修复</el-button>
          <el-button size="small" type="info" @click="showRiskAccept = true">客户接受风险</el-button>
          <el-button size="small" @click="rescanFinding(detailFinding.id)" :loading="rescanning">一键复测</el-button>
        </div>

        <!-- Risk Acceptance -->
        <div v-if="detailFinding.fix_status === 'accepted'" class="rs-hint rs-hint--warning rs-mt-12">
          <div class="fv-note fv-note--warning">客户已接受该风险</div>
        </div>

        <!-- Screenshots for this finding -->
        <div class="rs-mt-16">
          <h4 class="fv-h4">截图证据</h4>
          <el-upload
            :action="`/api/v1/projects/${pid}/screenshots?finding_id=${detailFinding.id}`"
            :headers="uploadHeaders"
            :on-success="onFindingScreenshot"
            :show-file-list="false"
            accept=".png,.jpg,.jpeg,.gif"
          >
            <el-button size="small">上传截图</el-button>
          </el-upload>
          <div v-if="findingScreenshots.length" class="rs-thumbs rs-mt-8">
            <button
              v-for="s in findingScreenshots"
              :key="s.id"
              type="button"
              class="rs-thumb"
              @click="previewImage(s.view_url)"
            >
              <span class="rs-thumb__frame">
                <img :src="s.view_url" :alt="s.caption || '漏洞截图'" loading="lazy" />
              </span>
              <span class="rs-thumb__cap" :title="s.caption || s.filename">{{ s.caption || s.filename || '漏洞截图' }}</span>
            </button>
          </div>
        </div>

        <div class="fv-box rs-mt-16">
          <div class="rs-flex-between">
            <h4 class="fv-h4 fv-h4--flat">整改复测</h4>
            <el-tag :type="detailFinding.retest_result === 'fixed' ? 'success' : detailFinding.retest_result === 'still' ? 'danger' : 'info'" size="small">
              {{ detailFinding.retest_result === 'fixed' ? '复测通过' : detailFinding.retest_result === 'still' ? '仍存在' : '未复测' }}
            </el-tag>
          </div>
          <div v-if="detailFinding.retested_at" class="fv-note fv-note--sm rs-mt-6">
            上次复测：{{ detailFinding.retested_at.slice(0, 19).replace('T', ' ') }}
          </div>

          <div class="rs-mt-8">
            <el-input v-model="retestForm.curl" type="textarea" :rows="2" placeholder="复测用的命令（可留空）" />
            <el-input v-model="retestForm.response" type="textarea" :rows="2" placeholder="复测输出 / 关键证据（可留空）" class="rs-mt-6" />
            <el-input v-model="retestForm.note" placeholder="结论说明，比如：参数化查询已生效" class="rs-mt-6" />
          </div>
          <div class="rs-mt-8">
            <el-button size="small" type="success" :loading="retesting" @click="doRetest('fixed')">复测通过（已修复）</el-button>
            <el-button size="small" type="danger" :loading="retesting" @click="doRetest('still')">仍然存在</el-button>
          </div>
        </div>

        <div class="rs-mt-16">
          <div class="rs-flex-between rs-mb-8">
            <h4 class="fv-h4 fv-h4--flat">取证记录</h4>
            <el-button size="small" type="primary" plain @click="showEvidenceForm = !showEvidenceForm">
              {{ showEvidenceForm ? '收起' : '+ 添加' }}
            </el-button>
          </div>

          <div v-if="showEvidenceForm" class="fv-box rs-mb-12">
            <div class="fv-note fv-note--sm rs-mb-6">
              复现命令（在你自己的终端跑，平台不代为请求）
            </div>
            <el-input
              v-model="evidenceForm.curl" type="textarea" :rows="4"
              placeholder='curl -i -X POST http://target/api -H "Content-Type: application/json" -d @payload.json'
            />
            <div class="fv-note fv-note--sm fv-field-label">响应或关键输出</div>
            <el-input v-model="evidenceForm.response" type="textarea" :rows="4" placeholder="粘贴状态码、响应体或命令输出" />
            <div class="fv-note fv-note--sm fv-field-label">说明</div>
            <el-input v-model="evidenceForm.note" placeholder="这条证据证明了什么" />
            <div class="rs-mt-8">
              <el-button size="small" type="primary" :loading="savingEvidence" @click="saveEvidence">保存</el-button>
            </div>
          </div>

          <div v-if="evidenceItems.length">
            <div v-for="(it, i) in evidenceItems" :key="i" class="ev-item">
              <div class="ev-head">
                <span class="ev-ts">{{ it.ts }}</span>
                <span v-if="it.note" class="ev-note">{{ it.note }}</span>
                <el-button size="small" text type="danger" @click="removeEvidence(i)">删除</el-button>
              </div>
              <div v-if="it.curl" class="ev-label">命令</div>
              <pre v-if="it.curl" class="ev-pre cmd" @click="copyText(it.curl)">{{ it.curl }}</pre>
              <div v-if="it.response" class="ev-label">输出</div>
              <pre v-if="it.response" class="ev-pre">{{ it.response }}</pre>
            </div>
          </div>
          <div v-else class="rs-note">
            还没有取证记录。报告里的"复现步骤"主要靠这里。
          </div>

          <!-- 兼容旧的单对象结构 -->
          <div v-if="legacyEvidence" class="rs-mt-12">
            <div class="ev-label">旧格式证据</div>
            <pre class="ev-pre">{{ JSON.stringify(legacyEvidence, null, 2) }}</pre>
          </div>
        </div>
      </div>
    </el-drawer>

    <!-- Risk Acceptance Dialog -->
    <el-dialog v-model="showRiskAccept" title="客户风险接受" width="480px">
      <el-form :model="riskForm" label-width="80px">
        <el-form-item label="客户名称"><el-input v-model="riskForm.client_name" /></el-form-item>
        <el-form-item label="接受人"><el-input v-model="riskForm.accepted_by" placeholder="客户方负责人" /></el-form-item>
        <el-form-item label="接受原因"><el-input v-model="riskForm.reason" type="textarea" :rows="3" placeholder="客户不修复的理由" /></el-form-item>
      </el-form>
      <template #footer>
        <el-button @click="showRiskAccept = false">取消</el-button>
        <el-button type="warning" @click="acceptRisk">确认接受风险</el-button>
      </template>
    </el-dialog>

    <!-- Add Finding Dialog -->
    <el-dialog v-model="showAdd" title="手动录入漏洞" width="560px">
      <el-form :model="form" label-width="100px">
        <el-form-item label="漏洞名称" required><el-input v-model="form.title" /></el-form-item>
        <el-form-item label="漏洞类型"><el-select v-model="form.vuln_type">
          <el-option v-for="t in ['sqli','xss','rce','file_upload','ssrf','xxe','auth_bypass','info_leak','csrf','lfi']" :key="t" :value="t" :label="t" />
        </el-select></el-form-item>
        <el-form-item label="严重程度"><el-select v-model="form.severity">
          <el-option value="critical" label="严重" /><el-option value="high" label="高危" />
          <el-option value="medium" label="中危" /><el-option value="low" label="低危" /><el-option value="info" label="信息" />
        </el-select></el-form-item>
        <el-form-item label="漏洞描述"><el-input v-model="form.description" type="textarea" :rows="3" /></el-form-item>
        <el-form-item label="复现步骤"><el-input v-model="form.detail" type="textarea" :rows="3" /></el-form-item>
        <el-form-item label="修复建议"><el-input v-model="form.solution" type="textarea" :rows="2" /></el-form-item>
      </el-form>
      <template #footer>
        <el-button @click="showAdd = false">取消</el-button>
        <el-button type="primary" @click="addFinding">保存</el-button>
      </template>
    </el-dialog>

    <!-- 复测队列：待复测 + 复测未通过。渗透测试的核心闭环，原来只能一条条查 -->
    <el-dialog v-model="retestQueueVisible" title="复测队列" width="880px">
      <div class="rs-note rs-mb-12">
        待复测 {{ retestQueue.length }} 条。客户说修完了的，逐条验证后在这里写结论。
      </div>
      <el-table :data="retestQueue" size="small" class="rs-w-full" max-height="480">
        <el-table-column prop="title" label="漏洞" min-width="240" />
        <el-table-column prop="severity" label="等级" width="80">
          <template #default="{ row }"><span class="severity-badge" :class="row.severity">{{ row.severity }}</span></template>
        </el-table-column>
        <el-table-column prop="host" label="目标" width="170" />
        <el-table-column prop="fix_status" label="状态" width="110">
          <template #default="{ row }">
            <el-tag :type="row.fix_status === 'retest_pending' ? 'warning' : 'danger'" size="small">
              {{ row.fix_status === 'retest_pending' ? '待复测' : '仍存在' }}
            </el-tag>
          </template>
        </el-table-column>
        <el-table-column label="操作" width="100">
          <template #default="{ row }">
            <el-button link type="primary" size="small" @click="openDetail(row)">去复测</el-button>
          </template>
        </el-table-column>
      </el-table>
      <template #footer>
        <el-button @click="retestQueueVisible = false">关闭</el-button>
      </template>
    </el-dialog>
  </div>
</template>

<script setup>
import { ref, computed, onMounted } from 'vue'
import { useRoute } from 'vue-router'
import { ElMessage, ElMessageBox } from 'element-plus'
import api from '../stores/api'
import { logSessionActivity } from '../stores/api'
import { RsState, RsFacets } from '../components/ui'
import { useCompact } from '../composables/useCompact'

const route = useRoute()
const pid = route.params.id

// 手机上只留「漏洞 / 风险 / 修复状态」，其余进详情抽屉看
const { isCompact, isNarrow } = useCompact()
const findings = ref([])
const totalFindings = ref(0)
const stats = ref({})
const showAdd = ref(false)
const showDetail = ref(false)
const detailFinding = ref(null)
const selectedIds = ref([])
const filterSev = ref('')

// 列显隐：默认全显示，按需关掉
const optionalColumns = [
  { key: 'confidence', label: '置信度' },
  { key: 'foundBy', label: '来源' },
  { key: 'verified', label: '已验证' },
]

// 等级用两三个字母，省掉一列宽度；完整级别靠 title 和颜色
const sevShort = { critical: 'CRIT', high: 'HIGH', medium: 'MED', low: 'LOW', info: 'INFO' }
const hidden = ref({})
const toggleColumn = (key) => { hidden.value = { ...hidden.value, [key]: !hidden.value[key] } }
// 统计条的选中项与筛选器双向绑定：点统计条等于改下拉，改下拉也会点亮统计条
/** 综合风险分档：颜色只表达分档，数值本身仍然写出来 */
const riskClass = (score) => (score >= 8 ? 'is-danger' : score >= 5 ? 'is-warning' : 'is-success')

const severityFacet = computed({
  get: () => filterSev.value || '',
  set: (v) => { filterSev.value = v; currentPage.value = 1; load() },
})
const facetItems = computed(() => [
  { label: '总计', value: totalFindings.value },
  { key: 'critical', label: '严重', value: stats.value.critical || 0, tone: 'danger' },
  { key: 'high', label: '高危', value: stats.value.high || 0, tone: 'warning' },
  { key: 'medium', label: '中危', value: stats.value.medium || 0, tone: 'accent' },
  { label: '修复率', value: stats.value.fix_rate || 0, unit: '%', tone: 'success', hint: '已修复 / 全部' },
])
const filterStatus = ref('')
const form = ref({ title: '', vuln_type: 'sqli', severity: 'high', description: '', detail: '', solution: '' })
const showRiskAccept = ref(false)
const riskForm = ref({ client_name: '', accepted_by: '', reason: '' })
const findingScreenshots = ref([])
const uploadHeaders = computed(() => ({ Authorization: `Bearer ${localStorage.getItem('token')}` }))
const aiGenerating = ref(false)
const rescanning = ref(false)

// ── 整改复测 ──
const retesting = ref(false)
const retestForm = ref({ curl: '', response: '', note: '' })

async function doRetest(result) {
  retesting.value = true
  try {
    const res = await api.post(`/projects/${pid}/findings/${detailFinding.value.id}/retest`, {
      result,
      curl: retestForm.value.curl,
      response: retestForm.value.response,
      note: retestForm.value.note,
    })
    ElMessage.success(result === 'fixed' ? '已标记为复测通过' : '已标记为仍然存在')
    retestForm.value = { curl: '', response: '', note: '' }
    detailFinding.value = await api.get(`/projects/${pid}/findings/${detailFinding.value.id}`)
    if (res.fix_status) detailFinding.value.fix_status = res.fix_status
    load()
  } catch (e) {
    ElMessage.error(e.response?.data?.detail || '复测记录失败')
  } finally { retesting.value = false }
}

// ── 取证记录 ──
const showEvidenceForm = ref(false)
const savingEvidence = ref(false)
const evidenceForm = ref({ curl: '', response: '', note: '' })

const evidenceItems = computed(() => {
  const ev = detailFinding.value?.evidence
  if (!ev || typeof ev !== 'object') return []
  return Array.isArray(ev.items) ? ev.items : []
})

const legacyEvidence = computed(() => {
  const ev = detailFinding.value?.evidence
  if (!ev || typeof ev !== 'object') return null
  if (Array.isArray(ev.items)) return null
  return Object.keys(ev).length ? ev : null
})

async function saveEvidence() {
  const { curl, response, note } = evidenceForm.value
  if (!curl.trim() && !response.trim() && !note.trim()) {
    ElMessage.warning('至少填一项')
    return
  }
  savingEvidence.value = true
  try {
    await api.post(`/projects/${pid}/findings/${detailFinding.value.id}/evidence`, {
      type: 'manual', curl, response, note,
    })
    ElMessage.success('已保存')
    evidenceForm.value = { curl: '', response: '', note: '' }
    showEvidenceForm.value = false
    // 重新拉详情，拿最新的 evidence
    detailFinding.value = await api.get(`/projects/${pid}/findings/${detailFinding.value.id}`)
  } catch (e) {
    ElMessage.error(e.response?.data?.detail || '保存失败')
  } finally { savingEvidence.value = false }
}

async function removeEvidence(index) {
  try {
    await api.delete(`/projects/${pid}/findings/${detailFinding.value.id}/evidence/${index}`)
    detailFinding.value = await api.get(`/projects/${pid}/findings/${detailFinding.value.id}`)
    ElMessage.success('已删除')
  } catch (e) {
    ElMessage.error(e.response?.data?.detail || '删除失败')
  }
}

function copyText(t) {
  navigator.clipboard.writeText(t).then(() => ElMessage.success('已复制'))
}

// 按主机回填漏洞与资产的关联：报告里「影响资产」一栏靠它
const linking = ref(false)
const linkAssets = async () => {
  linking.value = true
  try {
    const res = await api.post(`/projects/${pid}/findings/link-assets`)
    ElMessage.success(`已回填 ${res.linked ?? res.updated ?? 0} 条关联`)
    await load()
  } catch (e) {
    ElMessage.error(e.response?.data?.detail || '关联失败')
  } finally { linking.value = false }
}

const rescanFinding = async (findingId) => {
  rescanning.value = true
  try {
    const res = await api.post(`/projects/${pid}/findings/${findingId}/rescan`)
    ElMessage.success(`复测任务已创建，目标: ${res.target}`)
  } catch (e) { ElMessage.error(e.response?.data?.detail || '复测失败') }
  finally { rescanning.value = false }
}

const previewImage = (url) => {
  const token = localStorage.getItem('token')
  fetch(url, { headers: { Authorization: `Bearer ${token}` } })
    .then(r => { if (!r.ok) throw new Error(`HTTP ${r.status}`); return r.blob() })
    .then(blob => {
      const blobUrl = URL.createObjectURL(blob)
      window.open(blobUrl, '_blank')
      setTimeout(() => URL.revokeObjectURL(blobUrl), 60000)
    })
    .catch(() => ElMessage.error('预览加载失败'))
}

const pageSize = ref(20)
const currentPage = ref(1)

// 请求失败不能伪装成「没有漏洞」
const loading = ref(true)
const loadError = ref('')

const load = async () => {
  loading.value = true
  loadError.value = ''
  try {
    const params = { page: currentPage.value, page_size: pageSize.value }
    if (filterSev.value) params.severity = filterSev.value
    if (filterStatus.value) params.fix_status = filterStatus.value
    const [res, st] = await Promise.all([api.get(`/projects/${pid}/findings`, { params }), api.get(`/projects/${pid}/findings/stats`)])
    findings.value = res.items || []
    totalFindings.value = res.total || 0
    stats.value = { ...st.severities, fix_rate: st.fix_rate }
  } catch (e) {
    loadError.value = e.response?.data?.detail || e.friendlyMessage || e.message || '加载漏洞列表失败'
  } finally {
    loading.value = false
  }
}

const addFinding = async () => {
  if (!form.value.title) { ElMessage.warning('请输入漏洞名称'); return }
  try {
    await api.post(`/projects/${pid}/findings`, form.value)
    showAdd.value = false
    logSessionActivity(pid, '手动录入漏洞', form.value.title)
    form.value = { title: '', vuln_type: 'sqli', severity: 'high', description: '', detail: '', solution: '' }
    ElMessage.success('漏洞已录入')
    await load()
  } catch (e) { ElMessage.error(e.response?.data?.detail || '录入失败') }
}

const openDetail = async (row) => {
  showDetail.value = true
  try {
    detailFinding.value = await api.get(`/projects/${pid}/findings/${row.id}`)
  } catch {
    detailFinding.value = row
  }
  loadFindingScreenshots(row.id)
}

const loadFindingScreenshots = async (findingId) => {
  try { const res = await api.get(`/projects/${pid}/screenshots`, { params: { finding_id: findingId } }); findingScreenshots.value = res.items || [] }
  catch { findingScreenshots.value = [] }
}

const onFindingScreenshot = () => {
  ElMessage.success('截图已上传')
  if (detailFinding.value) loadFindingScreenshots(detailFinding.value.id)
}

const aiGenerateDesc = async () => {
  if (!detailFinding.value) return
  aiGenerating.value = true
  try {
    const res = await api.post(`/projects/${pid}/ai-vuln-description`, {
      title: detailFinding.value.title,
      vuln_type: detailFinding.value.vuln_type,
      severity: detailFinding.value.severity,
      raw_detail: detailFinding.value.detail || '',
    })
    if (res.description) {
      await api.put(`/projects/${pid}/findings/${detailFinding.value.id}`, { description: res.description, solution: res.solution })
      detailFinding.value.description = res.description
      detailFinding.value.solution = res.solution
      ElMessage.success('AI 描述已生成并保存')
    } else {
      ElMessage.warning(res.error || 'AI 生成失败')
    }
  } catch (e) { ElMessage.error('AI 生成失败，请确认已配置 LLM API Key') }
  finally { aiGenerating.value = false }
}

const acceptRisk = async () => {
  if (!detailFinding.value) return
  try {
    await api.post(`/projects/${pid}/findings/${detailFinding.value.id}/accept-risk`, riskForm.value)
    ElMessage.success('风险已接受')
    showRiskAccept.value = false
    detailFinding.value.fix_status = 'accepted'
    riskForm.value = { client_name: '', accepted_by: '', reason: '' }
    await load()
  } catch (e) { ElMessage.error('操作失败') }
}

const onSelect = (rows) => { selectedIds.value = rows.map(r => r.id) }

const updateStatus = async (id, status) => {
  try {
    await api.put(`/projects/${pid}/findings/${id}`, { fix_status: status })
    detailFinding.value.fix_status = status
    await load()
  } catch (e) { ElMessage.error('状态更新失败') }
}

const deleteFinding = async (row) => {
  try {
    await ElMessageBox.confirm(`确认删除漏洞「${row.title}」？此操作不可恢复。`, '删除确认', { type: 'warning' })
    await api.delete(`/projects/${pid}/findings/${row.id}`)
    ElMessage.success('已删除')
    showDetail.value = false
    detailFinding.value = null
    await load()
  } catch (e) {
    if (e !== 'cancel' && e !== 'close') ElMessage.error('删除失败')
  }
}

// 复测队列
const retestQueue = ref([])
const retestQueueVisible = ref(false)
const retestCount = ref(0)

const openRetestQueue = async () => {
  retestQueueVisible.value = true
  try {
    const r = await api.get(`/projects/${pid}/findings/retest/queue`)
    retestQueue.value = r.items || []
    retestCount.value = r.total || 0
  } catch (e) {
    ElMessage.error(e?.friendlyMessage || '加载复测队列失败')
  }
}

// 批量标记待复测：客户说「都修完了」时一次推进队列
const batchMarkRetest = async () => {
  try {
    await ElMessageBox.confirm(
      `把选中的 ${selectedIds.value.length} 条标记为「待复测」？\n标记后进复测队列，逐条验证再写结论。`,
      '批量标记待复测', { type: 'info' })
    const r = await api.post(`/projects/${pid}/findings/retest/batch-mark`,
      { finding_ids: selectedIds.value, status: 'pending' })
    ElMessage.success(`已标记 ${r.marked ?? selectedIds.value.length} 条为待复测`)
    await load()
    retestCount.value += (r.marked || 0)
  } catch (e) {
    if (e !== 'cancel') ElMessage.error(e?.friendlyMessage || '标记失败')
  }
}

const batchMarkFixed = async () => {
  try {
    await ElMessageBox.confirm(`确认将 ${selectedIds.value.length} 个漏洞标记为已修复？`, '批量操作', { type: 'info' })
    for (const id of selectedIds.value) {
      await api.put(`/projects/${pid}/findings/${id}`, { fix_status: 'fixed' })
    }
    ElMessage.success('已批量标记')
    await load()
  } catch (e) {
    if (e !== 'cancel' && e !== 'close') ElMessage.error('批量标记失败')
  }
}

const batchMarkFP = async () => {
  try {
    await ElMessageBox.confirm(`确认将 ${selectedIds.value.length} 个漏洞标记为误报？`, '批量操作', { type: 'warning' })
    for (const id of selectedIds.value) {
      await api.put(`/projects/${pid}/findings/${id}`, { is_false_positive: true })
    }
    ElMessage.success('已批量标记')
    await load()
  } catch (e) {
    if (e !== 'cancel' && e !== 'close') ElMessage.error('批量标记失败')
  }
}

onMounted(async () => {
  await load()
  // 首页「去复测队列」直接落到这里：队列是复测流程的主入口，
  // 不该让用户进页面再找一次按钮。
  if (route.query.queue === 'retest') openRetestQueue()
})
</script>

<style scoped>
.ev-item { border: 1px solid var(--rs-border-subtle); border-radius: var(--rs-r-2); padding: 8px 12px; margin-bottom: 8px; }
.ev-head { display: flex; align-items: center; gap: 10px; margin-bottom: 6px; }
.ev-ts { font-size: 11px; color: var(--rs-text-secondary); font-family: ui-monospace, monospace; }
.ev-note { font-size: 12px; color: var(--rs-text-primary); flex: 1; }
.ev-label { font-size: 11px; color: var(--rs-text-secondary); margin: 6px 0 4px; }
.ev-pre {
  font-size: 11px; background: var(--rs-bg-secondary, var(--rs-bg-inset)); padding: 8px 10px;
  border-radius: 4px; overflow: auto; max-height: 180px; white-space: pre-wrap;
  word-break: break-all; margin: 0; font-family: ui-monospace, monospace;
}
.ev-pre.cmd { border: 1px solid var(--rs-success-glow); cursor: pointer; }
</style>
