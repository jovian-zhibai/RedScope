<template>
  <div class="pd-root">
  <div v-if="project">
    <!-- 项目头：名称 + 合规元信息 + 全局动作 -->
    <div class="rs-proj-head">
      <div class="rs-proj-head__left">
        <el-button text size="small" @click="$router.push(p('/projects'))">← 项目列表</el-button>
        <h2 class="rs-proj-head__title">{{ project.name }}</h2>
        <div class="rs-proj-head__meta">
          <span>{{ project.client_name || '未填客户名' }}</span>
          <span class="rs-sev" :class="project.mode === 'combat' ? 'critical' : project.mode === 'range' ? 'medium' : 'low'">
            {{ modeLabel[project.mode] }}
          </span>
          <template v-if="project.auth_end_date">
            <span class="rs-mono">授权至 {{ project.auth_end_date }}</span>
          </template>
        </div>
      </div>
      <div class="rs-btn-row">
        <el-upload
          :action="`/api/v1/projects/${project.id}/import/archive`"
          :headers="uploadHeaders"
          :on-success="onImportSuccess"
          :show-file-list="false"
          accept=".json"
        >
          <el-button>导入归档</el-button>
        </el-upload>
        <el-button @click="saveAsTemplate">存为模板</el-button>
        <el-button @click="cloneProject" :loading="cloning">克隆</el-button>
        <el-button type="danger" plain @click="emergencyStop">紧急停止</el-button>
      </div>
    </div>

    <!-- 授权状态：合规底线，必须在第一屏 -->
    <div v-if="authExpired" class="rs-banner rs-banner--danger">
      <span class="rs-banner__label">授权已过期</span>
      <span class="rs-banner__text">授权截止 {{ project.auth_end_date }}。请确认续期后再继续操作 —— 过期期间的测试结果不能作为交付依据。</span>
    </div>
    <div v-else-if="authExpiringSoon" class="rs-banner rs-banner--warning">
      <span class="rs-banner__label">授权即将到期</span>
      <span class="rs-banner__text">将于 {{ project.auth_end_date }} 到期，请及时联系客户确认续期。</span>
    </div>

    <!-- 空项目的引导：只在真的没资产时出现 -->
    <div v-if="project.asset_count === 0" class="rs-onboard">
      <div class="rs-onboard__head">
        <h3 class="rs-section__title">先把目标加进来</h3>
        <span class="rs-section__hint">没有资产就没有扫描，没有扫描就没有漏洞和报告</span>
      </div>
      <el-input
        v-model="quickTargets"
        type="textarea"
        :rows="3"
        class="rs-textarea--code"
        placeholder="每行一个目标（IP / 域名 / URL / CIDR）&#10;192.168.1.0/24&#10;http://testphp.vulnweb.com"
      />
      <div class="rs-btn-row rs-mt-12">
        <el-button type="primary" @click="quickStartScan" :loading="quickScanning" :disabled="!quickTargets.trim()">
          添加资产并开始扫描
        </el-button>
        <el-upload :action="`/api/v1/projects/${project.id}/import/csv-assets`" :headers="uploadHeaders" :on-success="onImportSuccess" :show-file-list="false" accept=".csv">
          <el-button>导入 CSV</el-button>
        </el-upload>
        <el-upload :action="`/api/v1/projects/${project.id}/import/nessus`" :headers="uploadHeaders" :on-success="onImportSuccess" :show-file-list="false" accept=".nessus,.xml">
          <el-button>导入 Nessus</el-button>
        </el-upload>
      </div>
    </div>

    <!-- 左分组导航 + 右内容。10 个横排 tab 一定挤，这里按「什么时候用」分组 -->
    <div class="rs-proj-body">
      <nav class="rs-subnav" aria-label="项目分区">
        <div v-for="group in tabGroups" :key="group.title" class="rs-subnav__group">
          <div class="rs-subnav__title">{{ group.title }}</div>
          <button
            v-for="item in group.items"
            :key="item.name"
            type="button"
            class="rs-subnav__item"
            :class="{ 'is-active': activeTab === item.name }"
            :aria-current="activeTab === item.name ? 'page' : undefined"
            @click="switchTab(item.name)"
          >
            <span class="rs-subnav__label">{{ item.label }}</span>
            <span v-if="item.count !== null && item.count !== undefined" class="rs-count">{{ item.count }}</span>
          </button>
        </div>
      </nav>

      <section class="rs-proj-pane">
        <!-- ── 资产 ── -->
        <div v-if="activeTab === 'assets'" class="rs-pane">
          <div class="rs-section">
            <div>
              <h3 class="rs-section__title">资产清单</h3>
              <p class="rs-section__hint">资产由扫描自动入库（httpx / whatweb / nmap），也可以手动添加或从文件导入。</p>
            </div>
            <div class="rs-btn-row">
              <el-upload :action="`/api/v1/projects/${project.id}/import/csv-assets`" :headers="uploadHeaders" :on-success="onImportSuccess" :show-file-list="false" accept=".csv">
                <el-button size="small">导入 CSV</el-button>
              </el-upload>
              <el-upload :action="`/api/v1/projects/${project.id}/import/nessus`" :headers="uploadHeaders" :on-success="onImportSuccess" :show-file-list="false" accept=".nessus,.xml">
                <el-button size="small">导入 Nessus</el-button>
              </el-upload>
              <el-button type="primary" size="small" @click="$router.push(p(`/projects/${project.id}/assets`))">管理资产 →</el-button>
            </div>
          </div>
          <!-- 概览卡：进 tab 第一眼先看「有多少、什么状态」，而不是一整张表 -->
          <div class="rs-ov-grid">
            <div class="rs-ov">
              <span class="rs-ov__label">资产总数</span>
              <span class="rs-ov__value">{{ assetStats.total ?? project.asset_count ?? 0 }}</span>
            </div>
            <div class="rs-ov is-success">
              <span class="rs-ov__label">存活</span>
              <span class="rs-ov__value">{{ assetStats.alive ?? 0 }}</span>
            </div>
            <div class="rs-ov is-danger">
              <span class="rs-ov__label">不可达</span>
              <span class="rs-ov__value">{{ (assetStats.total ?? 0) - (assetStats.alive ?? 0) }}</span>
            </div>
            <div class="rs-ov is-accent">
              <span class="rs-ov__label">端口分布</span>
              <span class="rs-ov__value">{{ assetStats.by_port?.length || '—' }}<span class="rs-ov__unit"> 类</span></span>
            </div>
          </div>

          <div class="rs-section">
            <h3 class="rs-section__title">最近入库</h3>
            <span class="rs-section__hint">只显示最近 8 条，完整列表在「管理资产」</span>
          </div>
          <el-table v-if="recentAssets.length" :data="recentAssets" size="small" class="rs-w-full">
            <el-table-column label="主机" min-width="180">
              <template #default="{ row }"><span class="rs-mono">{{ row.host }}</span></template>
            </el-table-column>
            <el-table-column label="端口" width="80" align="right">
              <template #default="{ row }"><span class="rs-num">{{ row.port || '—' }}</span></template>
            </el-table-column>
            <el-table-column label="应用" min-width="140">
              <template #default="{ row }">{{ row.application || '—' }}</template>
            </el-table-column>
            <el-table-column label="存活" width="90">
              <template #default="{ row }">
                <span class="rs-status" :class="row.is_alive ? 'done' : 'failed'">{{ row.is_alive ? '在线' : '不可达' }}</span>
              </template>
            </el-table-column>
          </el-table>
          <RsState
            v-else
            state="empty"
            title="还没有资产"
            description="贴目标起一轮扫描就会自动入库，也可以批量导入 CSV / Nessus。"
            action-text="打开资产列表"
            inline
            bare
            @action="$router.push(p(`/projects/${project.id}/assets`))"
          />
        </div>

        <!-- ── 边界 ── -->
        <div v-else-if="activeTab === 'scope'" class="rs-pane">
          <ScopeManager :project-id="project.id" :mode="project.mode" />
        </div>

        <!-- ── 网络拓扑 ── -->
        <div v-else-if="activeTab === 'topology'" class="rs-pane">
          <NetworkTopology :project-id="project.id" />
        </div>

        <!-- ── 扫描 ── -->
        <div v-else-if="activeTab === 'scanning'" class="rs-pane">
          <div class="rs-section">
            <div>
              <h3 class="rs-section__title">扫描与流水线</h3>
              <p class="rs-section__hint">扫描任务本身在「扫描任务」页发起，这里放与项目相关的批量动作。</p>
            </div>
            <div class="rs-btn-row">
              <el-button size="small" @click="showPipeline = true">运行流水线</el-button>
              <el-button size="small" @click="runVulnMatch" :loading="matching">被动漏洞匹配</el-button>
              <el-button size="small" @click="runOpsecCheck" :loading="opsecChecking">OPSEC 预检</el-button>
              <el-button type="primary" size="small" @click="$router.push(p(`/projects/${project.id}/scanning`))">扫描任务 →</el-button>
            </div>
          </div>

          <!-- 概览卡：扫描相关先给「在跑几个、跑完几个、出了多少洞」 -->
          <div class="rs-ov-grid">
            <div class="rs-ov is-warning">
              <span class="rs-ov__label">运行中</span>
              <span class="rs-ov__value">{{ scanSummary.running || 0 }}</span>
            </div>
            <div class="rs-ov is-success">
              <span class="rs-ov__label">已完成</span>
              <span class="rs-ov__value">{{ scanSummary.completed || 0 }}</span>
            </div>
            <div class="rs-ov is-danger">
              <span class="rs-ov__label">失败 / 停止</span>
              <span class="rs-ov__value">{{ scanSummary.failed || 0 }}</span>
            </div>
            <div class="rs-ov">
              <span class="rs-ov__label">累计漏洞</span>
              <span class="rs-ov__value">{{ scanSummary.vulns || 0 }}</span>
            </div>
          </div>

          <div v-if="opsecWarnings.length" class="rs-warn-list">
            <div v-for="(w, i) in opsecWarnings" :key="i" class="rs-warn" :class="w.level === 'danger' ? 'rs-warn--danger' : 'rs-warn--warning'">
              <span class="rs-warn__cat">{{ w.category }}</span>
              <span class="rs-warn__msg">{{ w.message }}</span>
              <span class="rs-warn__fix">{{ w.suggestion }}</span>
            </div>
          </div>
          <RsState
            v-else
            state="empty"
            title="还没有跑过 OPSEC 预检"
            description="预检会按当前策略给出被检测设备发现的概率和规避建议，起扫描前跑一次更稳。"
            action-text="跑一次预检"
            inline
            @action="runOpsecCheck"
          />
        </div>

        <!-- ── 攻击链 ── -->
        <div v-else-if="activeTab === 'attack-chain'" class="rs-pane">
          <AttackChain />
        </div>

        <!-- ── 漏洞 ── -->
        <div v-else-if="activeTab === 'findings'" class="rs-pane">
          <div class="rs-section">
            <div>
              <h3 class="rs-section__title">漏洞处理</h3>
              <p class="rs-section__hint">列表、复测、误报标记在「漏洞列表」里；这里是批量维护动作。</p>
            </div>
            <div class="rs-btn-row">
              <el-button size="small" @click="runDedup">去重合并</el-button>
              <el-button size="small" @click="runScoreRisks">重算风险评分</el-button>
              <el-button size="small" @click="exportFindings">导出 CSV</el-button>
              <el-button size="small" @click="exportArchive">导出归档</el-button>
              <el-button type="primary" size="small" @click="$router.push(p(`/projects/${project.id}/findings`))">漏洞列表 →</el-button>
            </div>
          </div>

          <!-- 概览卡 + 分布条：进 tab 先看构成，再看清单 -->
          <div class="rs-ov-grid">
            <div class="rs-ov is-danger">
              <span class="rs-ov__label">严重</span>
              <span class="rs-ov__value">{{ findingStats.critical || 0 }}</span>
            </div>
            <div class="rs-ov is-warning">
              <span class="rs-ov__label">高危</span>
              <span class="rs-ov__value">{{ findingStats.high || 0 }}</span>
            </div>
            <div class="rs-ov is-accent">
              <span class="rs-ov__label">中危</span>
              <span class="rs-ov__value">{{ findingStats.medium || 0 }}</span>
            </div>
            <div class="rs-ov is-success">
              <span class="rs-ov__label">修复率</span>
              <span class="rs-ov__value">{{ findingStats.fix_rate || 0 }}<span class="rs-ov__unit">%</span></span>
            </div>
          </div>
          <RsDistBar
            v-if="findingStats.total"
            :items="[
              { label: '严重', value: findingStats.critical || 0, tone: 'danger' },
              { label: '高危', value: findingStats.high || 0, tone: 'warning' },
              { label: '中危', value: findingStats.medium || 0, tone: 'accent' },
              { label: '低危', value: findingStats.low || 0, tone: 'success' },
            ]"
            class="rs-mb-4"
          />

          <div class="rs-section rs-mt-8">
            <h3 class="rs-section__title">客户风险接受记录</h3>
            <span class="rs-section__hint">{{ riskAcceptances.length }} 条</span>
          </div>
          <el-table v-if="riskAcceptances.length" row-key="id" :data="riskAcceptances" size="small" class="rs-w-full">
            <el-table-column prop="finding_id" label="漏洞 ID" width="90"><template #default="{ row }"><span class="rs-mono">#{{ row.finding_id }}</span></template></el-table-column>
            <el-table-column prop="client_name" label="客户" width="140" />
            <el-table-column prop="accepted_by" label="接受人" width="120" />
            <el-table-column prop="reason" label="原因" min-width="220" show-overflow-tooltip />
            <el-table-column prop="accepted_at" label="时间" width="170">
              <template #default="{ row }"><span class="rs-mono">{{ row.accepted_at?.replace('T', ' ').slice(0, 19) }}</span></template>
            </el-table-column>
          </el-table>
          <RsState
            v-else
            state="empty"
            title="没有风险接受记录"
            description="客户明确接受但暂不修复的漏洞，在这里登记后就不会继续压低修复率——这是对交付方的保护。"
            inline
          />
        </div>

        <!-- ── 作战 & 测试 ── -->
        <div v-else-if="activeTab === 'operations'" class="rs-pane">
          <div class="rs-section">
            <h3 class="rs-section__title">作战与测试</h3>
            <span class="rs-section__hint">四块独立工作台，点进去各自维护</span>
          </div>
          <div class="rs-entry-grid">
            <button type="button" class="rs-entry" @click="$router.push(p(`/projects/${project.id}/operations`))">
              <span class="rs-entry__title">作战管理</span>
              <span class="rs-entry__desc">代理隧道、凭据复用检测、已控主机、攻击时间线、战果清理</span>
            </button>
            <button type="button" class="rs-entry" @click="$router.push(p(`/projects/${project.id}/testing`))">
              <span class="rs-entry__title">手工测试</span>
              <span class="rs-entry__desc">测试清单、Payload 库、任务分工与笔记</span>
            </button>
            <button type="button" class="rs-entry" @click="$router.push(p(`/projects/${project.id}/redblue`))">
              <span class="rs-entry__title">红蓝对抗</span>
              <span class="rs-entry__desc">护网计分板与对抗态势</span>
            </button>
            <button type="button" class="rs-entry" @click="$router.push(p(`/projects/${project.id}/llm-test`))">
              <span class="rs-entry__title">LLM 安全测试</span>
              <span class="rs-entry__desc">提示注入、越狱、敏感信息泄露</span>
            </button>
          </div>
        </div>

        <!-- ── 工作 Session ── -->
        <div v-else-if="activeTab === 'sessions'" class="rs-pane">
          <div class="rs-section">
            <div>
              <h3 class="rs-section__title">工作 Session</h3>
              <p class="rs-section__hint">一次 Session = 一段连续作业。开启后扫描、漏洞、截图都会记到这段里，方便回溯「当时做了什么」。</p>
            </div>
            <div class="rs-btn-row">
              <el-button size="small" type="primary" @click="startSession" :loading="startingSession">开始新 Session</el-button>
              <el-button v-if="activeSessionId" size="small" type="warning" @click="endSession" :loading="endingSession">结束当前 Session</el-button>
              <span v-if="activeSessionId" class="rs-status running self-center">工作中</span>
            </div>
          </div>

          <el-table v-if="sessions.length" row-key="id" :data="sessions" class="rs-w-full">
            <el-table-column prop="title" label="标题" min-width="180" />
            <el-table-column label="状态" width="100">
              <template #default="{ row }">
                <span class="rs-status" :class="row.status === 'active' ? 'running' : 'done'">
                  {{ row.status === 'active' ? '进行中' : '已结束' }}
                </span>
              </template>
            </el-table-column>
            <el-table-column label="扫描" width="70" align="right"><template #default="{ row }"><span class="rs-num">{{ row.scans_run }}</span></template></el-table-column>
            <el-table-column label="漏洞" width="70" align="right"><template #default="{ row }"><span class="rs-num">{{ row.findings_added }}</span></template></el-table-column>
            <el-table-column label="截图" width="70" align="right"><template #default="{ row }"><span class="rs-num">{{ row.screenshots_count }}</span></template></el-table-column>
            <el-table-column label="开始" width="150"><template #default="{ row }"><span class="rs-mono">{{ row.started_at?.replace('T', ' ').slice(0, 16) }}</span></template></el-table-column>
            <el-table-column prop="summary" label="摘要" min-width="220" show-overflow-tooltip />
          </el-table>
          <RsState
            v-else
            state="empty"
            title="还没有工作记录"
            description="点「开始新 Session」后，这一轮扫描和发现的漏洞会自动归到这段里。"
            action-text="开始第一个 Session"
            inline
            @action="startSession"
          />

          <div v-if="activeSessionId" class="rs-block">
            <div class="rs-section">
              <h3 class="rs-section__title">上传截图</h3>
              <span class="rs-section__hint">截图会挂到当前 Session，作为漏洞证据</span>
            </div>
            <el-upload
              :action="`/api/v1/projects/${project.id}/screenshots?session_id=${activeSessionId}`"
              :headers="uploadHeaders"
              :on-success="onScreenshotUploaded"
              :show-file-list="false"
              accept=".png,.jpg,.jpeg,.gif,.bmp,.webp"
              drag
              class="rs-w-full"
            >
              <div class="rs-drop">
                拖拽截图到此处，或<em>点击选择文件</em>
              </div>
            </el-upload>
          </div>

          <div v-if="screenshots.length" class="rs-block">
            <div class="rs-section">
              <h3 class="rs-section__title">截图</h3>
              <span class="rs-section__hint">{{ screenshots.length }} 张 · 点击查看大图</span>
            </div>
            <div class="rs-shots">
              <button v-for="s in screenshots" :key="s.id" type="button" class="rs-shot" @click="previewScreenshot(s)">
                <img :src="s.view_url" :alt="s.caption || s.filename || '漏洞截图'" />
                <span class="rs-shot__cap">{{ s.caption || s.filename }}</span>
              </button>
            </div>
          </div>

          <div class="rs-block">
            <div class="rs-section">
              <h3 class="rs-section__title">终端录制 / Playbook</h3>
              <el-button size="small" @click="showRecordForm = true">保存录制</el-button>
            </div>
            <el-table v-if="recordings.length" row-key="id" :data="recordings" class="rs-w-full" size="small">
              <el-table-column prop="title" label="标题" min-width="180" />
              <el-table-column label="命令数" width="90" align="right"><template #default="{ row }"><span class="rs-num">{{ row.commands_count }}</span></template></el-table-column>
              <el-table-column label="时长" width="90" align="right"><template #default="{ row }"><span class="rs-num">{{ row.duration_seconds }}s</span></template></el-table-column>
              <el-table-column label="Playbook" width="100">
                <template #default="{ row }"><span v-if="row.is_playbook" class="rs-status done">已存</span><span v-else class="rs-cell-sub">—</span></template>
              </el-table-column>
              <el-table-column label="时间" width="150"><template #default="{ row }"><span class="rs-mono">{{ row.recorded_at?.replace('T', ' ').slice(0, 16) }}</span></template></el-table-column>
            </el-table>
            <RsState v-else state="empty" title="还没有录制" description="把一段终端操作存下来，下次能用同一串命令复现。" inline bare />
          </div>
        </div>

        <!-- ── 报告 ── -->
        <div v-else-if="activeTab === 'reports'" class="rs-pane">
          <div class="rs-section">
            <div>
              <h3 class="rs-section__title">交付报告</h3>
              <p class="rs-section__hint">报告是最终交付物。生成 30–60 秒，期间可以离开本页，回来后状态会接上。</p>
            </div>
            <div class="rs-btn-row">
              <el-select v-model="selectedTemplateId" size="small" placeholder="报告模板" clearable class="rs-w-180">
                <el-option v-for="t in reportTemplates" :key="t.id" :label="t.name" :value="t.id" />
              </el-select>
              <el-button type="primary" size="small" @click="generateReport" :loading="generating">生成报告</el-button>
            </div>
          </div>

          <!-- 长操作进度：阶段 + 已用 + 预估 -->
          <RsProgress
            v-if="generating"
            :phase="reportPhase"
            :percent="reportPercent"
            :eta-seconds="60"
            :started-at="reportStartedAt"
            note="正在按模板章节渲染 Word。完成后列表里会出现「下载」。"
            class="rs-mb-12"
          />

          <div class="rs-ai-row">
            <el-button size="small" @click="aiReportSummary" :loading="aiSummarizing">AI 生成总结</el-button>
            <el-button size="small" @click="aiRepairRoadmap" :loading="roadmapping">AI 修复路线图</el-button>
            <el-button size="small" @click="aiBuildAttackChain" :loading="buildingChain">AI 攻击链推导</el-button>
          </div>

          <div v-if="aiSummary" class="rs-ai-block">
            <span class="rs-ai-block__label">AI 报告总结</span>
            <p class="rs-ai-block__body">{{ aiSummary }}</p>
          </div>
          <div v-if="repairRoadmap" class="rs-ai-block rs-ai-block--warning">
            <span class="rs-ai-block__label">修复路线图</span>
            <p class="rs-ai-block__body">{{ repairRoadmap }}</p>
          </div>
          <div v-if="attackChainText" class="rs-ai-block rs-ai-block--danger">
            <span class="rs-ai-block__label">攻击链推导</span>
            <p class="rs-ai-block__body">{{ attackChainText }}</p>
          </div>

          <el-table v-if="reports.length" :data="reports" :key="reportsKey" row-key="id" class="rs-w-full">
            <el-table-column prop="title" label="报告名称" min-width="220" />
            <el-table-column prop="report_type" label="类型" width="110" />
            <el-table-column prop="format" label="格式" width="90"><template #default="{ row }"><span class="rs-mono">{{ row.format }}</span></template></el-table-column>
            <el-table-column label="生成时间" width="180">
              <template #default="{ row }">
                <span class="rs-mono">{{ row.generated_at?.replace('T', ' ').slice(0, 19) || '生成中…' }}</span>
              </template>
            </el-table-column>
            <el-table-column label="操作" width="180" fixed="right">
              <template #default="{ row }">
                <!-- 用独立 v-if 而不是 if/else-if/else 链：el-table 在数据更新时
                     会复用行 vnode，条件链的旧分支有时不被销毁，结果是
                     「生成中」和「预览 下载」同时出现。独立判断互不影响。 -->
                <div class="rs-btn-row">
                  <el-button v-if="row.has_file" size="small" text @click.stop="previewReport(row.id)">预览</el-button>
                  <el-button v-if="row.has_file" size="small" type="primary" @click.stop="downloadReport(row.id)">下载</el-button>
                  <span v-if="!row.has_file && !row.generated_at" class="rs-status pending">生成中</span>
                  <span v-if="!row.has_file && row.generated_at" class="rs-status failed">文件不可用</span>
                </div>
              </template>
            </el-table-column>
          </el-table>
          <RsState
            v-else
            state="empty"
            title="还没有生成过报告"
            description="选一个模板点「生成报告」，会按模板章节顺序把本项目的漏洞、复现步骤和修复建议排成 Word。"
            action-text="生成第一份报告"
            inline
            @action="generateReport"
          />

          <el-dialog v-model="showReportPreview" title="报告预览" width="800px" top="5vh" class="rs-dialog--lg">
            <div v-if="reportPreview" class="rs-preview">
              <div class="rs-preview__cover">
                <h2 class="rs-preview__title">渗透测试报告</h2>
                <div class="rs-preview__meta">{{ reportPreview.project_name }}</div>
                <div v-if="reportPreview.client_name" class="rs-preview__meta">客户：{{ reportPreview.client_name }}</div>
                <div class="rs-preview__meta rs-mono">{{ reportPreview.generated_at?.replace('T', ' ').slice(0, 19) }}</div>
              </div>

              <h3 class="rs-preview__h3">一、测试概述</h3>
              <p class="rs-preview__p">
                本次渗透测试共发现 <strong>{{ reportPreview.summary.total }}</strong> 个安全漏洞，其中严重
                <span class="rs-text-danger">{{ reportPreview.summary.critical }}</span> 个，高危
                <span class="rs-text-warning">{{ reportPreview.summary.high }}</span> 个，中危
                {{ reportPreview.summary.medium }} 个，低危 {{ reportPreview.summary.low }} 个。测试资产总数
                {{ reportPreview.summary.asset_count }} 个。
              </p>

              <h3 class="rs-preview__h3">二、漏洞详情</h3>
              <div
                v-for="(f, i) in reportPreview.findings"
                :key="i"
                class="rs-preview__finding"
               
              >
                <div class="rs-preview__finding-head">
                  <strong>{{ i + 1 }}. {{ f.title }}</strong>
                  <span class="rs-sev" :class="f.severity">{{ f.severity }}</span>
                </div>
                <p v-if="f.description" class="rs-preview__p">{{ f.description }}</p>
                <p v-if="f.detail" class="rs-preview__p"><strong>复现步骤：</strong>{{ f.detail.slice(0, 300) }}</p>
                <p v-if="f.solution" class="rs-preview__p"><strong>修复建议：</strong>{{ f.solution.slice(0, 300) }}</p>
              </div>
              <RsState v-if="!reportPreview.findings.length" state="empty" title="这份报告没有漏洞条目" inline />
            </div>
            <template #footer>
              <el-button @click="showReportPreview = false">关闭</el-button>
              <el-button type="primary" @click="downloadReport(previewReportId); showReportPreview = false">下载 Word</el-button>
            </template>
          </el-dialog>
        </div>

        <!-- ── ATT&CK ── -->
        <div v-else-if="activeTab === 'attck'" class="rs-pane">
          <div class="rs-section">
            <div>
              <h3 class="rs-section__title">ATT&CK 覆盖热力图</h3>
              <p class="rs-section__hint">把已发现的漏洞映射到战术，看攻击面覆盖是否成链。</p>
            </div>
            <div class="rs-btn-row">
              <el-button size="small" @click="loadHeatmap">刷新</el-button>
              <el-button size="small" @click="autoMapAttck">自动补全映射</el-button>
            </div>
          </div>

          <template v-if="heatmapData">
            <div class="rs-heat-summary">
              已覆盖 <strong>{{ heatmapData.total_techniques }}</strong> 个技术点
            </div>
            <div class="rs-heat">
              <div v-for="(data, tactic) in heatmapData.heatmap" :key="tactic" class="rs-heat__cell" :class="{ 'is-hot': data.count > 0 }">
                <span class="rs-heat__tactic">{{ tactic }}</span>
                <span class="rs-heat__count">{{ data.count }}</span>
                <span class="rs-heat__tech">{{ data.techniques.join(' · ') || '未覆盖' }}</span>
              </div>
            </div>
          </template>
          <RsState
            v-else
            state="empty"
            title="还没有加载热力图"
            description="热力图会把本项目的漏洞按 ATT&CK 战术归类。先点「刷新」，缺映射的可以用「自动补全」。"
            action-text="加载热力图"
            inline
            @action="loadHeatmap"
          />
        </div>
      </section>
    </div>

    <el-dialog v-model="showPipeline" title="运行扫描流水线" width="520px" class="rs-dialog--sm">
      <RsState v-if="!pipelines.length" state="empty" title="没有可用的流水线" description="流水线定义在服务端 pipelines 目录里。" inline />
      <div v-else class="rs-tpl-list">
        <div v-for="pl in pipelines" :key="pl.file" class="rs-tpl" :class="{ 'is-selected': selectedPipeline === pl.file }" @click="selectedPipeline = pl.file">
          <div class="rs-tpl__main">
            <span class="rs-cell-title">{{ pl.name }}</span>
            <span class="rs-cell-sub">{{ pl.description }}</span>
          </div>
          <span class="rs-count">{{ pl.node_count }} 步</span>
        </div>
      </div>
      <el-input v-model="pipelineTargets" type="textarea" :rows="4" class="rs-textarea--code rs-mt-12" placeholder="每行一个目标" />
      <template #footer>
        <el-button @click="showPipeline = false">取消</el-button>
        <el-button type="primary" @click="runPipeline" :loading="runningPipeline">{{ runningPipeline ? '执行中…' : '执行' }}</el-button>
      </template>
    </el-dialog>

    <el-dialog v-model="showRecordForm" title="保存终端录制" width="480px" class="rs-dialog--sm">
      <el-form :model="recordForm" label-width="110px">
        <el-form-item label="标题"><el-input v-model="recordForm.title" placeholder="如：横向移动到 DB 服务器" /></el-form-item>
        <el-form-item label="命令列表"><el-input v-model="recordForm.commands_text" type="textarea" :rows="5" class="rs-textarea--code" placeholder="每行一条命令" /></el-form-item>
        <el-form-item label="时长(秒)"><el-input-number v-model="recordForm.duration_seconds" :min="0" /></el-form-item>
        <el-form-item label="保存为 Playbook"><el-switch v-model="recordForm.is_playbook" /></el-form-item>
        <el-form-item v-if="recordForm.is_playbook" label="Playbook 名称"><el-input v-model="recordForm.playbook_name" /></el-form-item>
      </el-form>
      <template #footer>
        <el-button @click="showRecordForm = false">取消</el-button>
        <el-button type="primary" @click="saveRecording">保存</el-button>
      </template>
    </el-dialog>
  </div>

  <!-- 项目本身加载失败：不能白屏 -->
  <div v-else-if="loading" class="rs-state rs-state--loading pd-loading">
    <p class="rs-state__title">正在加载项目…</p>
  </div>
  <RsState v-else :state="'error'" :error="loadError" title="项目打不开" description="项目可能已被删除，或当前账号没有权限。" @retry="loadProject" />
  </div>
</template>

<script setup>
import AttackChain from './AttackChain.vue'
import { ref, computed, onMounted, defineAsyncComponent } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { ElMessageBox, ElMessage } from 'element-plus'
import api from '../stores/api'
import ScopeManager from '../components/ScopeManager.vue'
// 拓扑图要带 ECharts（~200KB gzip），只有切到「网络拓扑」这一栏才该下载。
// 静态 import 会把它塞进项目详情首屏，10 个 tab 里 9 个用不上。
const NetworkTopology = defineAsyncComponent(() => import('../components/NetworkTopology.vue'))
import { useVersionPrefix } from '../composables/useVersionPrefix'
import { RsState, RsProgress, RsDistBar } from '../components/ui'

const route = useRoute()
const router = useRouter()
const { p } = useVersionPrefix()
const pid = route.params.id
const project = ref(null)
const loading = ref(true)
const loadError = ref('')

// 各 tab 的概览数据：进 tab 先看汇总，不要求用户自己去数表格
const assetStats = ref({})
const recentAssets = ref([])
const scanSummary = ref({})
const findingStats = ref({})

const modeLabel = { combat: '实战', range: '靶场', research: '研究' }
const sevColor = { critical: 'var(--rs-danger)', high: 'var(--rs-warning)', medium: 'var(--rs-accent)', low: 'var(--rs-success)' }

const authExpired = computed(() => {
  if (!project.value?.auth_end_date) return false
  return new Date(project.value.auth_end_date) < new Date()
})
const authExpiringSoon = computed(() => {
  if (!project.value?.auth_end_date || authExpired.value) return false
  const diff = new Date(project.value.auth_end_date) - new Date()
  return diff < 7 * 24 * 60 * 60 * 1000
})

// ── 10 个 tab → 3 组左侧导航 ──
// 分组依据是「什么阶段用」，不是「什么类型」：
//   侦察域：进来先看有什么（资产 / 授权边界 / 网络拓扑）
//   作战域：干活的地方，最常用，放中间
//   交付域：收尾看结果（报告 / ATT&CK 覆盖）
const tabGroups = computed(() => [
  {
    title: '侦察域',
    items: [
      { name: 'assets', label: '资产', count: project.value?.asset_count ?? null },
      { name: 'scope', label: '授权边界', count: null },
      { name: 'topology', label: '网络拓扑', count: null },
    ],
  },
  {
    title: '作战域',
    items: [
      { name: 'scanning', label: '扫描', count: null },
      { name: 'attack-chain', label: '攻击链', count: null },
      { name: 'findings', label: '漏洞', count: project.value?.finding_count ?? null },
      { name: 'operations', label: '作战 & 测试', count: null },
      { name: 'sessions', label: '工作 Session', count: sessions.value.length || null },
    ],
  },
  {
    title: '交付域',
    items: [
      { name: 'reports', label: '报告', count: reports.value.length || null },
      { name: 'attck', label: 'ATT&CK', count: null },
    ],
  },
])

const VALID_TABS = ['assets', 'scope', 'topology', 'scanning', 'attack-chain', 'findings', 'operations', 'sessions', 'reports', 'attck']
// 用 query 记 tab：可分享、刷新不丢
const activeTab = ref(VALID_TABS.includes(route.query.tab) ? route.query.tab : 'assets')

const switchTab = (name) => {
  activeTab.value = name
  router.replace({ query: { ...route.query, tab: name } })
  onTabChange()
}

async function loadReportTemplates() {
  try {
    const r = await api.get('/report-templates')
    reportTemplates.value = r.items || []
    // 默认选中第一个内置模板，避免用户忘记选导致报告章节不全
    const preferred = reportTemplates.value.find((x) => x.is_builtin) || reportTemplates.value[0]
    if (preferred && !selectedTemplateId.value) selectedTemplateId.value = preferred.id
  } catch (e) {
    reportTemplates.value = []
  }
}

const reports = ref([])
// 报告模板：选中的模板决定章节顺序与封面
const reportTemplates = ref([])
const selectedTemplateId = ref(null)
const reportsKey = ref(0)
const generating = ref(false)
// 报告生成 30-60 秒：给阶段名和预估，别只转圈
const reportPhase = ref('排队中')
const reportPercent = ref(0)
const reportStartedAt = ref(null)
const matching = ref(false)
const heatmapData = ref(null)
const aiSummarizing = ref(false)
const aiSummary = ref('')
const cloning = ref(false)
const roadmapping = ref(false)
const repairRoadmap = ref('')
const buildingChain = ref(false)
const attackChainText = ref('')
const sessions = ref([])
const activeSessionId = ref(null)
const startingSession = ref(false)
const endingSession = ref(false)
const screenshots = ref([])
const recordings = ref([])

const showPipeline = ref(false)
const pipelines = ref([])
const selectedPipeline = ref('')
const pipelineTargets = ref('')
const runningPipeline = ref(false)
const riskAcceptances = ref([])
const opsecChecking = ref(false)
const opsecWarnings = ref([])
const showRecordForm = ref(false)
const recordForm = ref({ title: '', commands_text: '', duration_seconds: 0, is_playbook: false, playbook_name: '' })

const uploadHeaders = computed(() => ({ Authorization: `Bearer ${localStorage.getItem('token')}` }))
const quickTargets = ref('')
const quickScanning = ref(false)

const quickStartScan = async () => {
  const targets = quickTargets.value.split('\n').map(s => s.trim()).filter(Boolean)
  if (!targets.length) return
  quickScanning.value = true
  try {
    await api.post(`/projects/${pid}/scans`, {
      task_name: `初始扫描 - ${new Date().toLocaleString('zh-CN', { month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit' })}`,
      scan_strategy: 'standard',
      targets,
    })
    ElMessage.success('扫描任务已创建')
    router.push(p(`/projects/${pid}/scanning`))
  } catch (e) {
    const detail = e.response?.data?.detail
    ElMessage.error(detail?.message || '创建扫描失败')
  } finally { quickScanning.value = false }
}

const loadProject = async () => {
  loading.value = true
  loadError.value = ''
  try {
    project.value = await api.get(`/projects/${pid}`)
  } catch (e) {
    loadError.value = e.response?.data?.detail || e.friendlyMessage || e.message || '加载失败'
    loading.value = false
    return
  }
  loading.value = false
  const loads = [
    // 概览卡的数据源：三个 stats 端点 + 最近资产
    api.get(`/projects/${pid}/assets/stats`).then(r => { assetStats.value = r || {} }).catch(() => {}),
    api.get(`/projects/${pid}/assets`, { params: { page: 1, page_size: 8 } }).then(r => { recentAssets.value = r.items || [] }).catch(() => {}),
    api.get(`/projects/${pid}/scans`).then(r => {
      const items = r.items || []
      scanSummary.value = {
        running: items.filter(x => x.status === 'running' || x.status === 'pending').length,
        completed: items.filter(x => x.status === 'completed').length,
        failed: items.filter(x => x.status === 'failed' || x.status === 'stopped').length,
        vulns: items.reduce((a, x) => a + (x.vulns_found || 0), 0),
      }
    }).catch(() => {}),
    api.get(`/projects/${pid}/findings/stats`).then(r => {
      findingStats.value = { ...(r.severities || {}), total: r.total, fix_rate: r.fix_rate }
    }).catch(() => {}),
    api.get(`/projects/${pid}/reports`).then(r => { reports.value = r.items || [] }).catch(() => {}),
    api.get(`/projects/${pid}/sessions`).then(r => {
      sessions.value = r.items || []
      const active = sessions.value.find(s => s.status === 'active')
      if (active) { activeSessionId.value = active.id; sessionStorage.setItem(`rs_active_session_${pid}`, active.id) }
    }).catch(() => {}),
    api.get(`/projects/${pid}/screenshots`).then(r => { screenshots.value = r.items || [] }).catch(() => {}),
    api.get(`/projects/${pid}/recordings`).then(r => { recordings.value = r.items || [] }).catch(() => {}),
    api.get(`/projects/${pid}/risk-acceptances`).then(r => { riskAcceptances.value = r.items || [] }).catch(() => {}),
  ]
  await Promise.all(loads)
}

onMounted(async () => {
  loadReportTemplates()
  await loadProject()
})

const emergencyStop = async () => {
  try {
    await ElMessageBox.confirm(
      `将立即停止「${project.value?.name}」下所有正在运行的扫描任务。已产生的部分结果会保留，但不会继续出报告。`,
      '紧急停止',
      { type: 'warning', confirmButtonText: '停止全部任务', cancelButtonText: '取消' }
    )
    await api.post(`/projects/${pid}/emergency-stop`)
    ElMessage.success('所有任务已停止')
  } catch (e) {
    if (e !== 'cancel' && e !== 'close') ElMessage.error('停止失败')
  }
}

const onImportSuccess = (res) => {
  ElMessage.success(res.message || `导入成功：${res.imported} 条`)
  api.get(`/projects/${pid}`).then(r => project.value = r)
}

const runVulnMatch = async () => {
  matching.value = true
  try {
    const res = await api.post(`/projects/${pid}/match-vulns`)
    ElMessage.success(`被动匹配完成，发现 ${res.matched} 个潜在漏洞`)
  } finally { matching.value = false }
}

const runDedup = async () => {
  const res = await api.post(`/projects/${pid}/dedup`)
  ElMessage.success(`去重完成，合并 ${res.duplicates_merged} 个重复项`)
}

const runScoreRisks = async () => {
  const res = await api.post(`/projects/${pid}/score-risks`)
  ElMessage.success(res.message)
}

const downloadViaFetch = async (url, fallbackName) => {
  try {
    const resp = await fetch(url, { headers: { Authorization: `Bearer ${localStorage.getItem('token')}` } })
    if (!resp.ok) throw new Error(`HTTP ${resp.status}`)

    // 文件名优先取后端给的 content-disposition，而不是调用方猜一个扩展名。
    // 报告实际格式由后端决定（docx/pdf/xlsx/html），前端写死 .pdf 会让
    // 用户拿到一个名叫 .pdf 的 docx，双击打不开。
    let filename = fallbackName
    const cd = resp.headers.get('content-disposition') || ''
    const star = cd.match(/filename\*=utf-8''([^;]+)/i)
    const plain = cd.match(/filename="?([^";]+)"?/i)
    if (star) filename = decodeURIComponent(star[1].trim())
    else if (plain) filename = plain[1].trim()

    const blob = await resp.blob()
    const blobUrl = URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = blobUrl
    a.download = filename
    document.body.appendChild(a)
    a.click()
    document.body.removeChild(a)
    URL.revokeObjectURL(blobUrl)
  } catch (e) {
    console.error('Download failed:', e)
  }
}
const exportFindings = () => { downloadViaFetch(`/api/v1/projects/${pid}/export/findings-csv`, 'findings.csv') }
const downloadReport = (reportId) => { downloadViaFetch(`/api/v1/projects/${pid}/reports/${reportId}/download`, `report-${reportId}.docx`) }

const showReportPreview = ref(false)
const reportPreview = ref(null)
const previewReportId = ref(null)
const previewReport = async (reportId) => {
  previewReportId.value = reportId
  try {
    reportPreview.value = await api.get(`/projects/${pid}/reports/${reportId}/preview`)
    showReportPreview.value = true
  } catch (e) { ElMessage.error('预览加载失败') }
}
const exportArchive = async () => {
  const res = await api.get(`/projects/${pid}/export/archive`)
  const blob = new Blob([JSON.stringify(res, null, 2)], { type: 'application/json' })
  const url = URL.createObjectURL(blob)
  const a = document.createElement('a'); a.href = url; a.download = `project_${pid}_archive.json`; a.click()
}

const generateReport = async () => {
  if (generating.value) return
  generating.value = true
  reportStartedAt.value = Date.now()
  reportPhase.value = '提交生成任务'
  reportPercent.value = 5
  try {
    const res = await api.post(`/projects/${pid}/reports/generate`, {
      title: `${project.value.name} - 渗透测试报告`,
      template_id: selectedTemplateId.value || null,
    })
    ElMessage.success('报告生成任务已提交')
    reportPhase.value = '渲染章节'
    reportPercent.value = 30

    // 生成是异步任务：接口立刻返回 report id，落盘要等 worker。
    // 必须盯住「这一条」报告，而不是列表整体 —— 列表里本来就有历史报告
    // （都已完成），用「是否全部完成」判断会立刻为真，轮询等于没做；
    // 用「是否已有完成的」判断又会被旧数据命中。
    const newId = res?.id
    const isDone = () => {
      const target = reports.value.find((x) => x.id === newId)
      return !!(target && target.generated_at)
    }
    const refresh = async () => {
      const r = await api.get(`/projects/${pid}/reports`)
      reports.value = r.items || []
      reportsKey.value++
      return isDone()
    }
    if (newId && !(await refresh())) {
      ElMessage.info('报告生成中，完成后会自动刷新…')
      for (let i = 0; i < 30; i++) {
        await new Promise((r) => setTimeout(r, 2000))
        // 进度条最多走到 95%，剩下的 5% 留给「落盘校验」
        reportPercent.value = Math.min(95, 30 + i * 3)
        reportPhase.value = i < 8 ? '渲染章节' : '打包文件'
        if (await refresh()) break
      }
    }
    await refresh()
    reportPhase.value = '完成'
    reportPercent.value = 100
  } finally {
    generating.value = false
  }
}

const loadHeatmap = async () => {
  heatmapData.value = await api.get(`/projects/${pid}/attck-heatmap`)
}

const autoMapAttck = async () => {
  const res = await api.post(`/projects/${pid}/auto-attck`)
  ElMessage.success(`自动映射完成：${res.auto_mapped}/${res.total_unmapped} 条`)
  await loadHeatmap()
}

const loadPipelines = async () => {
  try { const res = await api.get('/pipelines'); pipelines.value = res.items || [] } catch (e) {}
}

const runPipeline = async () => {
  runningPipeline.value = true
  try {
    const targets = pipelineTargets.value.split('\n').filter(Boolean)
    const res = await api.post(`/projects/${pid}/run-pipeline`, { pipeline_name: selectedPipeline.value, targets })
    ElMessage.success('流水线执行完成')
    showPipeline.value = false
  } catch (e) {
    ElMessage.error(e.response?.data?.detail?.message || '执行失败')
  } finally { runningPipeline.value = false }
}

// 切到扫描页时才拉流水线列表，避免进项目就多发一次请求
const onTabChange = () => { if (activeTab.value === 'scanning' && !pipelines.value.length) loadPipelines() }

const runOpsecCheck = async () => {
  opsecChecking.value = true
  try {
    const res = await api.post(`/projects/${pid}/opsec-check`, { engine_name: 'nuclei', concurrency: 50, target_count: 10 })
    opsecWarnings.value = res.warnings || []
    if (!opsecWarnings.value.length) ElMessage.success('OPSEC 检查通过，无告警')
  } catch (e) { ElMessage.error('OPSEC 检查失败') }
  finally { opsecChecking.value = false }
}

const aiReportSummary = async () => {
  aiSummarizing.value = true
  try {
    const res = await api.post(`/projects/${pid}/ai-report-summary`)
    aiSummary.value = res.summary
  } catch (e) { ElMessage.error('AI 总结生成失败，请确认已配置 LLM API Key') }
  finally { aiSummarizing.value = false }
}

const cloneProject = async () => {
  cloning.value = true
  try {
    const res = await api.post(`/auth/projects/${pid}/clone`)
    ElMessage.success(`项目已克隆：${res.name}`)
    router.push(p(`/projects/${res.id}`))
  } catch (e) { ElMessage.error('克隆失败') }
  finally { cloning.value = false }
}

const saveAsTemplate = async () => {
  try {
    const res = await api.post(`/templates/from-project/${pid}`, { name: `${project.value.name} 模板` })
    ElMessage.success(`已保存为模板：${res.name}`)
  } catch (e) { ElMessage.error('保存失败') }
}

const aiRepairRoadmap = async () => {
  roadmapping.value = true
  try {
    const res = await api.post(`/projects/${pid}/ai/repair-roadmap`)
    repairRoadmap.value = res.roadmap
  } catch (e) { ElMessage.error('生成失败') }
  finally { roadmapping.value = false }
}

const aiBuildAttackChain = async () => {
  buildingChain.value = true
  try {
    const res = await api.post(`/projects/${pid}/ai/build-attack-chain`)
    attackChainText.value = res.attack_path
    ElMessage.success('攻击链已生成并保存')
  } catch (e) { ElMessage.error('推导失败') }
  finally { buildingChain.value = false }
}

const startSession = async () => {
  startingSession.value = true
  try {
    const res = await api.post(`/projects/${pid}/sessions/start`, { title: '' })
    activeSessionId.value = res.id
    sessionStorage.setItem(`rs_active_session_${pid}`, res.id)
    ElMessage.success('工作 Session 已开始')
    const sr = await api.get(`/projects/${pid}/sessions`); sessions.value = sr.items || []
  } catch (e) { ElMessage.error(e.response?.data?.detail || '启动失败') }
  finally { startingSession.value = false }
}

const endSession = async () => {
  endingSession.value = true
  try {
    const res = await api.post(`/projects/${pid}/sessions/${activeSessionId.value}/end`)
    activeSessionId.value = null
    sessionStorage.removeItem(`rs_active_session_${pid}`)
    ElMessage.success('Session 已结束')
    const sr = await api.get(`/projects/${pid}/sessions`); sessions.value = sr.items || []
  } catch (e) { ElMessage.error('结束失败') }
  finally { endingSession.value = false }
}

const onScreenshotUploaded = async (res) => {
  ElMessage.success('截图已上传')
  try { const r = await api.get(`/projects/${pid}/screenshots`); screenshots.value = r.items || [] } catch {}
}

const previewScreenshot = (s) => {
  const token = localStorage.getItem('token')
  fetch(s.view_url, { headers: { Authorization: `Bearer ${token}` } })
    .then(r => { if (!r.ok) throw new Error(`HTTP ${r.status}`); return r.blob() })
    .then(blob => {
      const url = URL.createObjectURL(blob)
      window.open(url, '_blank')
      setTimeout(() => URL.revokeObjectURL(url), 60000)
    })
    .catch(() => ElMessage.error('预览加载失败'))
}

const saveRecording = async () => {
  if (!recordForm.value.title) { ElMessage.warning('请输入标题'); return }
  try {
    const commands = recordForm.value.commands_text.split('\n').filter(Boolean).map(c => ({ command: c, timestamp: new Date().toISOString() }))
    await api.post(`/projects/${pid}/recordings`, {
      session_id: activeSessionId.value,
      title: recordForm.value.title,
      commands,
      duration_seconds: recordForm.value.duration_seconds,
      is_playbook: recordForm.value.is_playbook,
      playbook_name: recordForm.value.playbook_name,
    })
    showRecordForm.value = false
    recordForm.value = { title: '', commands_text: '', duration_seconds: 0, is_playbook: false, playbook_name: '' }
    ElMessage.success('录制已保存')
    const r = await api.get(`/projects/${pid}/recordings`); recordings.value = r.items || []
  } catch (e) { ElMessage.error('保存失败') }
}
</script>

<style scoped>
/* ── 项目头 ── */
.rs-proj-head {
  display: flex;
  align-items: flex-start;
  justify-content: space-between;
  gap: var(--rs-space-16);
  margin-bottom: var(--rs-space-16);
  flex-wrap: wrap;
}

.rs-proj-head__left { min-width: 0; }

.rs-proj-head__title {
  margin-top: var(--rs-space-4);
  font-size: var(--rs-fs-h2);
  font-weight: 600;
  line-height: var(--rs-lh-tight);
}

.rs-proj-head__meta {
  display: flex;
  align-items: center;
  gap: var(--rs-space-8);
  margin-top: var(--rs-space-6);
  font-size: var(--rs-fs-meta);
  color: var(--rs-text-secondary);
  flex-wrap: wrap;
}

.rs-banner {
  display: flex;
  align-items: baseline;
  gap: var(--rs-space-12);
  padding: var(--rs-space-12) var(--rs-space-16);
  margin-bottom: var(--rs-space-16);
  border-radius: var(--rs-r-2);
  border: 1px solid;
}

.rs-banner--danger {
  background: var(--rs-danger-dim);
  border-color: var(--rs-danger-glow);
}

.rs-banner--warning {
  background: var(--rs-warning-dim);
  border-color: var(--rs-warning-glow);
}

.rs-banner__label {
  flex: none;
  font-size: var(--rs-fs-body);
  font-weight: 600;
}

.rs-banner--danger .rs-banner__label { color: var(--rs-danger); }
.rs-banner--warning .rs-banner__label { color: var(--rs-warning); }

.rs-banner__text {
  font-size: var(--rs-fs-meta);
  line-height: var(--rs-lh-body);
  color: var(--rs-text-secondary);
}

/* ── 空项目引导 ── */
.rs-onboard {
  padding: var(--rs-space-16);
  margin-bottom: var(--rs-space-16);
  background: var(--rs-bg-panel);
  border: 1px solid var(--rs-border-subtle);
  border-radius: var(--rs-r-2);
  box-shadow: var(--rs-card-shadow);
}

.rs-onboard__head {
  display: flex;
  align-items: baseline;
  gap: var(--rs-space-12);
  margin-bottom: var(--rs-space-12);
  flex-wrap: wrap;
}

/* ── 左侧二级导航 + 右内容 ── */
.rs-proj-body {
  display: grid;
  grid-template-columns: 188px minmax(0, 1fr);
  gap: var(--rs-space-16);
  align-items: start;
}

/* 超宽屏：表格该占满，但段落文字不该跟着拉到 200 字一行 */
@media (min-width: 1680px) {
  .rs-proj-body { grid-template-columns: 208px minmax(0, 1fr); }
}

.rs-subnav {
  position: sticky;
  top: 0;
  display: flex;
  flex-direction: column;
  gap: var(--rs-space-16);
  padding: var(--rs-space-12);
  background: var(--rs-bg-panel);
  border: 1px solid var(--rs-border-subtle);
  border-radius: var(--rs-r-2);
  box-shadow: var(--rs-card-shadow);
}

.rs-subnav__group {
  display: flex;
  flex-direction: column;
  gap: 1px;
}

.rs-subnav__title {
  padding: 0 var(--rs-space-8) var(--rs-space-4);
  font-size: var(--rs-fs-label);
  font-weight: 600;
  letter-spacing: 0.02em;
  color: var(--rs-text-tertiary);
}

.rs-subnav__item {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: var(--rs-space-8);
  width: 100%;
  padding: var(--rs-space-6) var(--rs-space-8);
  border: 0;
  border-radius: var(--rs-r-1);
  background: transparent;
  color: var(--rs-text-secondary);
  font-family: inherit;
  font-size: var(--rs-fs-body);
  text-align: left;
  cursor: pointer;
  transition: background-color var(--rs-dur-fast) var(--rs-ease-in),
    color var(--rs-dur-fast) var(--rs-ease-in);
}

.rs-subnav__item:hover {
  background: var(--rs-bg-hover);
  color: var(--rs-text-primary);
}

.rs-subnav__item.is-active {
  background: var(--rs-accent-dim);
  color: var(--rs-accent);
  font-weight: 600;
  box-shadow: inset 2px 0 0 var(--rs-accent);
}

.rs-subnav__label { min-width: 0; }

.rs-proj-pane { min-width: 0; }

/* ── 内容块 ── */
.rs-pane {
  display: flex;
  flex-direction: column;
  gap: var(--rs-space-16);
}

.rs-ov-grid {
  display: grid;
  grid-template-columns: repeat(4, minmax(0, 1fr));
  gap: var(--rs-space-8);
}

.rs-ov {
  display: flex;
  flex-direction: column;
  gap: 2px;
  padding: var(--rs-space-12) var(--rs-space-16);
  background: var(--rs-bg-card);
  border: 1px solid var(--rs-border-subtle);
  border-radius: var(--rs-r-2);
  box-shadow: var(--rs-card-shadow);
  min-width: 0;
}

.rs-ov.is-danger { background: linear-gradient(180deg, var(--rs-bg-card) 60%, var(--rs-danger-dim) 100%); }
.rs-ov.is-warning { background: linear-gradient(180deg, var(--rs-bg-card) 60%, var(--rs-warning-dim) 100%); }
.rs-ov.is-accent { background: linear-gradient(180deg, var(--rs-bg-card) 60%, var(--rs-accent-dim) 100%); }
.rs-ov.is-success { background: linear-gradient(180deg, var(--rs-bg-card) 60%, var(--rs-success-dim) 100%); }

.rs-ov__label {
  font-size: var(--rs-fs-meta);
  color: var(--rs-text-tertiary);
  white-space: nowrap;
}

.rs-ov__value {
  font-family: var(--rs-font-mono);
  font-variant-numeric: tabular-nums;
  font-size: var(--rs-fs-metric);
  font-weight: 700;
  line-height: 1.1;
  color: var(--rs-text-primary);
}

.rs-ov.is-danger .rs-ov__value { color: var(--rs-danger); }
.rs-ov.is-warning .rs-ov__value { color: var(--rs-warning); }
.rs-ov.is-accent .rs-ov__value { color: var(--rs-accent); }
.rs-ov.is-success .rs-ov__value { color: var(--rs-success); }

.rs-ov__unit { font-size: 0.5em; opacity: 0.7; margin-left: 1px; }

@media (max-width: 1180px) {
  .rs-ov-grid { grid-template-columns: repeat(2, minmax(0, 1fr)); }
}

.pd-loading { margin: 40px auto; }

.rs-block {
  padding: var(--rs-space-16);
  background: var(--rs-bg-panel);
  border: 1px solid var(--rs-border-subtle);
  border-radius: var(--rs-r-2);
  box-shadow: var(--rs-card-shadow);
}

.rs-cell-sub {
  font-size: var(--rs-fs-meta);
  color: var(--rs-text-tertiary);
}

.rs-text-danger { color: var(--rs-danger); font-weight: 600; }
.rs-text-warning { color: var(--rs-warning); font-weight: 600; }

/* ── 入口卡（作战 & 测试）── */
.rs-entry-grid {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: var(--rs-space-12);
}

.rs-entry {
  display: flex;
  flex-direction: column;
  gap: var(--rs-space-6);
  padding: var(--rs-space-16);
  text-align: left;
  background: var(--rs-bg-panel);
  border: 1px solid var(--rs-border-subtle);
  border-radius: var(--rs-r-2);
  box-shadow: var(--rs-card-shadow);
  cursor: pointer;
  font-family: inherit;
  transition: border-color var(--rs-dur-fast) var(--rs-ease-in),
    transform var(--rs-dur-fast) var(--rs-ease-in);
}

.rs-entry:hover {
  border-color: var(--rs-accent);
  transform: translateY(-1px);
}

.rs-entry__title {
  font-size: var(--rs-fs-h3);
  font-weight: 600;
  color: var(--rs-text-primary);
}

.rs-entry__desc {
  font-size: var(--rs-fs-meta);
  line-height: var(--rs-lh-body);
  color: var(--rs-text-tertiary);
}

/* ── OPSEC 告警 ── */
.rs-warn-list { display: flex; flex-direction: column; gap: var(--rs-space-8); }

.rs-warn {
  display: grid;
  grid-template-columns: 96px minmax(0, 1fr);
  gap: var(--rs-space-4) var(--rs-space-12);
  padding: var(--rs-space-12);
  border-radius: var(--rs-r-1);
  border: 1px solid;
}

.rs-warn--danger { background: var(--rs-danger-dim); border-color: var(--rs-danger-glow); }
.rs-warn--warning { background: var(--rs-warning-dim); border-color: var(--rs-warning-glow); }

.rs-warn__cat { font-weight: 600; font-size: var(--rs-fs-meta); }
.rs-warn--danger .rs-warn__cat { color: var(--rs-danger); }
.rs-warn--warning .rs-warn__cat { color: var(--rs-warning); }

.rs-warn__msg { font-size: var(--rs-fs-body); color: var(--rs-text-primary); }
.rs-warn__fix { grid-column: 2; font-size: var(--rs-fs-meta); color: var(--rs-text-secondary); }

/* ── 截图 ── */
.rs-shots {
  display: grid;
  grid-template-columns: repeat(auto-fill, minmax(148px, 1fr));
  gap: var(--rs-space-8);
}

.rs-shot {
  display: flex;
  flex-direction: column;
  gap: var(--rs-space-4);
  padding: var(--rs-space-6);
  background: var(--rs-bg-card);
  border: 1px solid var(--rs-border-subtle);
  border-radius: var(--rs-r-1);
  cursor: pointer;
  font-family: inherit;
  transition: border-color var(--rs-dur-fast) var(--rs-ease-in);
}

.rs-shot:hover { border-color: var(--rs-accent); }

.rs-shot img {
  width: 100%;
  height: 96px;
  object-fit: cover;
  border-radius: var(--rs-r-1);
  background: var(--rs-bg-inset);
}

.rs-shot__cap {
  font-size: var(--rs-fs-label);
  color: var(--rs-text-tertiary);
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.rs-drop {
  padding: var(--rs-space-20);
  text-align: center;
  font-size: var(--rs-fs-meta);
  color: var(--rs-text-tertiary);
}

.rs-drop em { color: var(--rs-accent); font-style: normal; }

/* ── AI 结果块 ── */
.rs-ai-row { display: flex; gap: var(--rs-space-8); flex-wrap: wrap; }

.rs-ai-block {
  padding: var(--rs-space-16);
  border-radius: var(--rs-r-2);
  border: 1px solid var(--rs-border-subtle);
  background: var(--rs-bg-panel);
}

.rs-ai-block--warning { background: linear-gradient(180deg, var(--rs-bg-panel) 70%, var(--rs-warning-dim) 100%); border-color: var(--rs-warning-glow); }
.rs-ai-block--danger { background: linear-gradient(180deg, var(--rs-bg-panel) 70%, var(--rs-danger-dim) 100%); border-color: var(--rs-danger-glow); }

.rs-ai-block__label {
  display: block;
  margin-bottom: var(--rs-space-8);
  font-size: var(--rs-fs-meta);
  font-weight: 600;
  color: var(--rs-text-secondary);
}

.rs-ai-block__body {
  white-space: pre-wrap;
  font-size: var(--rs-fs-body);
  line-height: var(--rs-lh-body);
  color: var(--rs-text-primary);
}

/* ── 报告预览 ── */
.rs-preview { max-height: 70vh; overflow-y: auto; }

.rs-preview__cover { text-align: center; margin-bottom: var(--rs-space-24); }

.rs-preview__title { font-size: 22px; font-weight: 600; }

.rs-preview__meta { margin-top: var(--rs-space-4); font-size: var(--rs-fs-meta); color: var(--rs-text-tertiary); }

.rs-preview__h3 {
  margin: var(--rs-space-20) 0 var(--rs-space-12);
  padding-bottom: var(--rs-space-8);
  font-size: var(--rs-fs-h3);
  border-bottom: 1px solid var(--rs-border-subtle);
}

.rs-preview__p { font-size: var(--rs-fs-body); line-height: var(--rs-lh-body); color: var(--rs-text-secondary); }

.rs-preview__finding {
  margin-bottom: var(--rs-space-12);
  padding: var(--rs-space-12);
  background: var(--rs-bg-card);
  border: 1px solid var(--rs-border-subtle);
  border-radius: var(--rs-r-2);
}

.rs-preview__finding-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: var(--rs-space-8);
  margin-bottom: var(--rs-space-8);
}

/* ── ATT&CK 热力图 ── */
.rs-heat-summary { font-size: var(--rs-fs-meta); color: var(--rs-text-secondary); }

.rs-heat {
  display: grid;
  grid-template-columns: repeat(4, minmax(0, 1fr));
  gap: var(--rs-space-8);
}

.rs-heat__cell {
  display: flex;
  flex-direction: column;
  gap: 2px;
  padding: var(--rs-space-12);
  background: var(--rs-bg-panel);
  border: 1px solid var(--rs-border-subtle);
  border-radius: var(--rs-r-1);
  box-shadow: var(--rs-card-shadow);
}

.rs-heat__cell.is-hot {
  border-color: var(--rs-danger-glow);
  background: linear-gradient(180deg, var(--rs-bg-panel) 0%, var(--rs-danger-dim) 160%);
}

.rs-heat__tactic { font-size: var(--rs-fs-meta); color: var(--rs-text-secondary); }

.rs-heat__count {
  font-family: var(--rs-font-mono);
  font-variant-numeric: tabular-nums;
  font-size: var(--rs-fs-metric);
  font-weight: 700;
  line-height: 1.1;
  color: var(--rs-text-placeholder);
}

.rs-heat__cell.is-hot .rs-heat__count { color: var(--rs-danger); }

.rs-heat__tech { font-size: var(--rs-fs-label); color: var(--rs-text-tertiary); line-height: var(--rs-lh-tight); }

/* ── 模板选择（流水线 / 弹窗里复用）── */
.rs-tpl-list { display: flex; flex-direction: column; gap: var(--rs-space-8); }

.rs-tpl {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: var(--rs-space-12);
  padding: var(--rs-space-12);
  border: 1px solid var(--rs-border-subtle);
  border-radius: var(--rs-r-1);
  cursor: pointer;
}

.rs-tpl.is-selected { border-color: var(--rs-accent); background: var(--rs-accent-dim); }

.rs-tpl__main { display: flex; flex-direction: column; gap: 2px; min-width: 0; }

.rs-cell-title { font-size: var(--rs-fs-body); font-weight: 500; color: var(--rs-text-primary); }

@media (max-width: 1280px) {
  .rs-proj-body { grid-template-columns: minmax(0, 1fr); }
  .rs-subnav {
    position: static;
    flex-direction: row;
    flex-wrap: wrap;
    gap: var(--rs-space-12);
  }
  .rs-subnav__group { flex-direction: row; align-items: center; flex-wrap: wrap; }
  .rs-subnav__title { padding: 0 var(--rs-space-4) 0 0; }
  .rs-entry-grid, .rs-heat { grid-template-columns: minmax(0, 1fr); }
}
</style>