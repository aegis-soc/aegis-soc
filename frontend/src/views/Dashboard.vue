<template>
  <div class="page">
    <div class="page-header">
      <div>
        <h2 class="page-title">{{ t('dashboard.title') }}</h2>
        <p class="page-desc">{{ t('dashboard.desc') }}</p>
      </div>
      <el-button :icon="Refresh" @click="refreshAll">{{ t('common.action.refresh') }}</el-button>
    </div>

    <el-alert v-if="data.kill_switch" type="danger" show-icon :closable="false" :title="t('dashboard.kill.title')"
      :description="t('dashboard.kill.desc')" style="margin-bottom: 16px" />

    <el-alert v-if="data.ineffective_block?.ips" type="warning" show-icon :closable="false"
      :title="t('dashboard.ineffective.title', { n: data.ineffective_block.ips })"
      style="margin-bottom: 16px">
      <div class="ineffective-desc">
        {{ t('dashboard.ineffective.desc') }}
        <span v-if="ineffectivePreview" class="ineffective-ips">{{ t('dashboard.ineffective.preview', { ips: ineffectivePreview }) }}</span>
        <router-link :to="{ path: '/patrol', query: { ineffective: 1 } }" class="ineffective-link">{{ t('dashboard.ineffective.link') }}</router-link>
      </div>
    </el-alert>

    <div class="stat-grid">
      <div class="stat-card">
        <div class="stat-label">{{ t('dashboard.stat.alertsToday') }}</div>
        <div class="stat-value">{{ data.alerts_today }}</div>
        <div class="stat-hint">{{ t('dashboard.stat.alertsTotal', { n: data.alerts_total }) }}</div>
      </div>
      <div class="stat-card">
        <div class="stat-label">{{ t('dashboard.stat.iocActive') }}</div>
        <div class="stat-value">{{ data.ioc_active }}</div>
        <div class="stat-hint">{{ t('dashboard.stat.iocDetail', { expired: data.ioc_expired, rejected: data.ioc_rejected }) }}</div>
      </div>
      <div class="stat-card">
        <div class="stat-label">{{ t('dashboard.stat.whitelist') }}</div>
        <div class="stat-value">{{ data.whitelist_count }}</div>
        <div class="stat-hint">{{ t('dashboard.stat.whitelistHint') }}</div>
      </div>
      <div class="stat-card">
        <div class="stat-label">{{ t('dashboard.stat.deviceOnline') }}</div>
        <div class="stat-value">{{ data.device_online }}</div>
        <div class="stat-hint">{{ t('dashboard.stat.deviceTotal', { n: data.device_total }) }}</div>
      </div>
      <div class="stat-card">
        <div class="stat-label">{{ t('dashboard.stat.taskPending') }}</div>
        <div class="stat-value">{{ data.task_pending }}</div>
        <div class="stat-hint">{{ t('dashboard.stat.taskPendingHint') }}</div>
      </div>
      <div class="stat-card">
        <div class="stat-label">{{ t('dashboard.stat.taskResult') }}</div>
        <div class="stat-value">{{ data.task_success }} / {{ data.task_failed }}</div>
        <div class="stat-hint">{{ t('dashboard.stat.taskTotal', { n: data.task_total }) }}</div>
      </div>
    </div>

    <div class="section-title">
      <h3>{{ t('dashboard.lba.title') }}</h3>
      <span class="section-hint">{{ t('dashboard.lba.pendingHint') }}</span>
    </div>
    <div v-if="data.lba_source === 'store_empty'" class="empty-hint">{{ t('dashboard.lba.empty') }}</div>
    <div v-else class="stat-grid lba-grid">
      <div class="stat-card">
        <div class="stat-label">{{ t('dashboard.lba.activeUsers') }}</div>
        <div class="stat-value">{{ data.lba_active_users }}</div>
      </div>
      <div class="stat-card">
        <div class="stat-label">{{ t('dashboard.lba.devices') }}</div>
        <div class="stat-value">{{ data.lba_devices }}</div>
      </div>
      <div class="stat-card">
        <div class="stat-label">{{ t('dashboard.lba.highRisk') }}</div>
        <div class="stat-value danger">{{ data.lba_high_risk_users }}</div>
      </div>
      <div class="stat-card">
        <div class="stat-label">{{ t('dashboard.lba.pending') }}</div>
        <div class="stat-value warning">{{ data.lba_pending_anomaly }}</div>
      </div>
    </div>

    <div class="section-title">
      <h3>{{ t('dashboard.edge.title') }}</h3>
    </div>
    <div v-if="!data.edge_protection || !data.edge_protection.length" class="empty-hint">
      {{ t('dashboard.edge.none') }}
    </div>
    <div v-else class="stat-grid edge-grid">
      <div v-for="src in data.edge_protection" :key="src.source_code" class="stat-card">
        <div class="stat-label">{{ src.label }}</div>
        <template v-if="src.source === 'store_empty'">
          <div class="stat-value muted-value">—</div>
          <div class="stat-hint">{{ t('dashboard.edge.empty') }}</div>
        </template>
        <template v-else>
          <div class="stat-value">{{ src.requests }}</div>
          <div class="stat-hint">{{ t('dashboard.edge.attackIps') }}：{{ src.src_ips }}</div>
        </template>
      </div>
    </div>

    <div class="section-title patrol-head">
      <div class="section-title-left">
        <h3>{{ t('dashboard.patrol.title') }}</h3>
        <span class="section-hint">{{ t('dashboard.patrol.hint') }}</span>
      </div>
      <router-link to="/patrol" class="section-link">{{ t('dashboard.patrol.detailLink') }}</router-link>
    </div>
    <div v-if="!patrol.runs.total" class="empty-hint patrol-empty">
      {{ t('dashboard.patrol.empty') }}
      <router-link to="/patrol" class="ineffective-link">{{ t('dashboard.patrol.goPatrol') }}</router-link>
    </div>
    <template v-else>
      <div class="stat-grid lba-grid patrol-grid">
        <div class="stat-card">
          <div class="stat-label">{{ t('dashboard.patrol.rounds') }}</div>
          <div class="stat-value">{{ patrol.runs.total }}</div>
          <div class="stat-hint">{{ t('dashboard.patrol.roundsHint', {
            ok: patrol.runs.ok + patrol.runs.degraded,
            failed: patrol.runs.failed,
            skipped: patrol.runs.skipped,
          }) }}</div>
          <div class="stat-hint">{{ t('dashboard.patrol.latestAt', { time: fmtShort(patrol.latest?.created_at) }) }}</div>
        </div>
        <div class="stat-card" :title="t('dashboard.patrol.suspiciousTip')">
          <div class="stat-label">{{ t('dashboard.patrol.suspicious') }}</div>
          <div class="stat-value">{{ patrol.candidate_hits }}</div>
          <div class="stat-hint">{{ t('dashboard.patrol.suspiciousHint', { n: patrol.unique_ips }) }}</div>
        </div>
        <div class="stat-card" :title="t('dashboard.patrol.wouldBlockTip')">
          <div class="stat-label">{{ t('dashboard.patrol.wouldBlock') }}</div>
          <div class="stat-value warning">{{ patrol.would_block_ips }}</div>
          <div class="stat-hint">{{ t('dashboard.patrol.wouldBlockHint', { n: patrol.would_block_hits }) }}</div>
        </div>
        <div class="stat-card">
          <div class="stat-label">{{ t('dashboard.patrol.account') }}</div>
          <div class="stat-value">{{ patrol.account_findings }}</div>
          <div class="stat-hint">{{ t('dashboard.patrol.accountHint') }}</div>
        </div>
      </div>

      <div class="patrol-panels">
        <div class="table-card">
          <h3 class="panel-title">{{ t('dashboard.patrol.trend') }}</h3>
          <div ref="trendEl" class="patrol-trend"></div>
        </div>
        <div class="table-card">
          <h3 class="panel-title">{{ t('dashboard.patrol.rulesTop') }}</h3>
          <div v-if="!(patrol.rules_top || []).length" class="text-muted patrol-none">
            {{ t('dashboard.patrol.noRules') }}
          </div>
          <div v-for="(r, idx) in patrol.rules_top || []" :key="r.key" class="rule-row"
               :title="r.desc || r.name">
            <span class="rule-rank">{{ idx + 1 }}</span>
            <span class="rule-name">{{ r.name }}</span>
            <div class="rule-bar"><div class="rule-bar-inner" :style="{ width: ruleBarWidth(r.count) }"></div></div>
            <span class="rule-count">{{ r.count }}</span>
          </div>
        </div>
      </div>

      <div v-if="patrol.latest" class="table-card patrol-latest">
        <span class="latest-label">{{ t('dashboard.patrol.latest') }}</span>
        <el-tag size="small" :type="latestStatusType">{{ latestStatusText }}</el-tag>
        <span class="text-muted">{{ fmt(patrol.latest.created_at) }}</span>
        <span class="text-muted">· {{ t('dashboard.patrol.latestFetched', { n: patrol.latest.fetched }) }}</span>
        <span class="text-muted">· {{ t('dashboard.patrol.latestCandidates', { n: patrol.latest.candidate_count }) }}</span>
        <span class="text-muted">· {{ t('dashboard.patrol.latestWouldBlock', { n: patrol.latest.would_block }) }}</span>
        <span class="text-muted">· {{ t('dashboard.patrol.latestDuration', { n: patrol.latest.duration_ms }) }}</span>
        <router-link :to="{ path: '/patrol', query: { run: patrol.latest.id } }" class="section-link patrol-run-link">
          {{ t('dashboard.patrol.viewRun') }}
        </router-link>
      </div>
    </template>

    <div class="table-card" style="margin-bottom: 16px; margin-top: 16px">
      <h3 style="margin: 0 0 12px; font-size: 14px">{{ t('dashboard.risk.title') }}</h3>
      <el-space wrap>
        <el-tag v-for="(count, level) in data.risk_distribution" :key="level" :type="riskType(level)" effect="light">
          {{ riskLabel(level) }}：{{ count }}
        </el-tag>
        <span v-if="!Object.keys(data.risk_distribution || {}).length" class="text-muted">{{ t('dashboard.risk.empty') }}</span>
      </el-space>
    </div>

    <div class="table-card ai-card">
      <div class="ai-head">
        <div class="ai-head-left">
          <h3 class="ai-title">{{ t('dashboard.ai.title') }}</h3>
          <el-tag v-if="aiSummary" size="small" :type="aiStatusTagType" effect="plain">
            {{ aiStatusText }}
          </el-tag>
          <span v-if="aiMeta" class="ai-meta">{{ aiMeta }}</span>
        </div>
        <el-button size="small" :loading="aiLoading" :disabled="aiLoading" @click="loadAiSummary(true)">
          {{ t('dashboard.ai.rerun') }}
        </el-button>
      </div>
      <div class="ai-hint">{{ t('dashboard.ai.hint') }}</div>

      <div v-if="aiLoading && !aiSummary" class="ai-loading">{{ t('dashboard.ai.loading') }}</div>
      <template v-else-if="aiSummary">
        <template v-if="aiSummary.status === 'ok' && aiSummary.parsed !== false">
          <div class="ai-summary">{{ aiSummary.summary || t('dashboard.ai.noSummary') }}</div>
          <div v-if="(aiSummary.highlights || []).length" class="ai-highlights">
            <div v-for="(h, i) in aiSummary.highlights" :key="i" class="ai-highlight">
              <span v-if="h.label" class="ai-label">{{ h.label }}</span>
              <span class="ai-detail">{{ h.detail }}</span>
            </div>
          </div>
          <ul v-if="(aiSummary.advice || []).length" class="ai-advice">
            <li v-for="(a, i) in aiSummary.advice" :key="i">{{ a }}</li>
          </ul>
        </template>
        <template v-else-if="aiSummary.status === 'ok'">
          <div class="ai-raw">{{ aiSummary.text }}</div>
          <div class="ai-hint">{{ t('dashboard.ai.parseFallback') }}</div>
        </template>
        <div v-else class="ai-fallback">
          <el-alert :type="aiSummary.status === 'skipped' ? 'info' : 'warning'" :closable="false" show-icon
            :title="aiStatusText" :description="aiSummary.error || ''" />
          <router-link v-if="aiSummary.status === 'skipped'" to="/ai" class="ai-link">
            {{ t('dashboard.ai.goAi') }}
          </router-link>
        </div>
      </template>
      <div v-else class="ai-loading">{{ t('dashboard.ai.loading') }}</div>
    </div>
  </div>
</template>

<script setup>
import { computed, nextTick, onBeforeUnmount, onMounted, reactive, ref, watch } from 'vue'
import { fmtDateTime as fmt, fmtShort, parseServerTime } from '../utils/time'
import { useI18n } from 'vue-i18n'
import { Refresh } from '@element-plus/icons-vue'
import * as echarts from 'echarts'
import { api } from '../api'

const { t, te } = useI18n()

function emptyPatrol() {
  return {
    window_hours: 24, source: 'store_empty',
    runs: { total: 0, ok: 0, degraded: 0, failed: 0, skipped: 0 },
    candidate_hits: 0, unique_ips: 0, would_block_ips: 0, would_block_hits: 0,
    account_findings: 0, rules_top: [], hourly: [], latest: null,
  }
}

const data = reactive({
  alerts_today: 0, alerts_total: 0, ioc_active: 0, ioc_expired: 0, ioc_rejected: 0,
  whitelist_count: 0, device_online: 0, device_total: 0,
  task_pending: 0, task_success: 0, task_failed: 0, task_total: 0,
  kill_switch: false, risk_distribution: {}, recent_alerts: [],
  lba_active_users: 0, lba_devices: 0, lba_high_risk_users: 0,
  lba_pending_anomaly: 0, lba_source: 'store_empty', edge_protection: [],
  ineffective_block: { ips: 0, records: 0, items: [] },
  patrol_overview: emptyPatrol(),
})

// 日志巡检态势：模板里统一用 patrol 访问；每次 load 整体替换为最新对象
// （对象引用变化驱动下面的 watch 重绘趋势图）。
const patrol = computed(() => data.patrol_overview || emptyPatrol())

// 规则 Top5 横条：以本轮最高次数为满格，最小 4% 让 1 次的规则也看得见。
function ruleBarWidth(count) {
  const top = (patrol.value.rules_top || [])[0]?.count || 1
  return `${Math.max(4, Math.round((Number(count || 0) / top) * 100))}%`
}

const latestStatusText = computed(() => {
  const status = patrol.value.latest?.status || ''
  const key = `dashboard.patrol.status.${status}`
  return te(key) ? t(key) : (status || '—')
})
const latestStatusType = computed(() => ({
  ok: 'success', degraded: 'warning', failed: 'danger', skipped: 'info',
})[patrol.value.latest?.status] || 'info')

// 24h 趋势：按小时柱状图（可疑命中 / 可封禁），与卡片同窗口同口径。
const trendEl = ref(null)
let trendChart = null
function renderTrend() {
  const el = trendEl.value
  const p = patrol.value
  if (!el || !p.runs?.total) {
    if (trendChart) { trendChart.dispose(); trendChart = null }
    return
  }
  if (!trendChart) trendChart = echarts.init(el)
  const hourly = p.hourly || []
  const labels = hourly.map((h) => {
    const d = parseServerTime(h.hour)
    if (!d) return String(h.hour || '').slice(11, 16)
    return `${String(d.getHours()).padStart(2, '0')}:00`
  })
  trendChart.setOption({
    tooltip: { trigger: 'axis' },
    legend: {
      top: 0, right: 0, itemWidth: 10, itemHeight: 8,
      textStyle: { fontSize: 11, color: '#606266' },
    },
    grid: { left: 34, right: 8, top: 26, bottom: 22 },
    xAxis: {
      type: 'category', data: labels,
      axisTick: { show: false },
      axisLabel: { fontSize: 10, color: '#909399', interval: 3 },
    },
    yAxis: {
      type: 'value', minInterval: 1,
      axisLabel: { fontSize: 10, color: '#909399' },
      splitLine: { lineStyle: { color: '#f0f2f5' } },
    },
    series: [
      {
        name: t('dashboard.patrol.legendCandidates'), type: 'bar', barMaxWidth: 10,
        data: hourly.map((h) => h.candidates),
        itemStyle: { color: '#e6a23c', borderRadius: [2, 2, 0, 0] },
      },
      {
        name: t('dashboard.patrol.legendWouldBlock'), type: 'bar', barMaxWidth: 10,
        data: hourly.map((h) => h.would_block),
        itemStyle: { color: '#f56c6c', borderRadius: [2, 2, 0, 0] },
      },
    ],
  }, true)
}
function onResize() { trendChart?.resize() }
watch(() => data.patrol_overview, async () => {
  await nextTick()
  renderTrend()
})

function riskType(level) {
  return ({ critical: 'danger', high: 'warning', medium: 'primary', low: 'info' })[level] || 'info'
}

// ---- 首页 AI 大盘总结：后端把本页聚合指标脱敏后交模型研判，按指标指纹缓存 10 分钟
const aiSummary = ref(null)
const aiLoading = ref(false)
const aiStatusText = computed(() => {
  const a = aiSummary.value
  if (!a) return ''
  if (a.status === 'ok') {
    if (a.parsed === false) return t('dashboard.ai.status.parseFailed')
    const key = `dashboard.ai.risk.${a.risk_level || 'unknown'}`
    return te(key) ? t(key) : t('dashboard.ai.risk.unknown')
  }
  const key = `dashboard.ai.status.${a.status || 'failed'}`
  return te(key) ? t(key) : String(a.status || '')
})
const aiStatusTagType = computed(() => {
  const a = aiSummary.value
  if (!a) return 'info'
  if (a.status !== 'ok') return ['failed', 'blocked'].includes(a.status) ? 'danger' : 'info'
  if (a.parsed === false) return 'warning'
  return ({ normal: 'success', suspicious: 'warning', high: 'danger' })[a.risk_level] || 'info'
})
const aiMeta = computed(() => {
  const a = aiSummary.value
  if (!a || !a.model) return ''
  return t('dashboard.ai.meta', { model: a.model, time: fmt(a.created_at) })
})
async function loadAiSummary(force = false) {
  if (aiLoading.value) return
  aiLoading.value = true
  try {
    const res = await api.dashboardAiSummary(force)
    if (res?.ai_summary) aiSummary.value = res.ai_summary
  } catch (e) { /* 拦截器已提示 */ } finally {
    aiLoading.value = false
  }
}
async function refreshAll() {
  await load()
  loadAiSummary(false)
}

// 封禁未生效提示里的 IP 预览：只列前三个，避免把首页撑长。
// 三个数字必须带标签：黑名单记录条数（黑名单列表能逐条对上）、窗口内日志命中
// 条数、判定轮数——只给一个裸数字，用户会拿"命中 3 条"去对"黑名单 1 条"。
const ineffectivePreview = computed(() =>
  (data.ineffective_block?.items || [])
    .slice(0, 3)
    .map((item) => t('dashboard.ineffective.item', {
      ip: item.ip,
      ban: item.ban_records ?? 0,
      hits: item.hits_total ?? item.hits ?? 0,
      rounds: item.rounds ?? 1,
    }))
    .join(' · '),
)

// 风险级别由后端给英文枚举，显示时再翻；遇到没见过的值就原样显示，不吞掉
function riskLabel(level) {
  if (!level) return '-'
  const key = `dashboard.risk.${level}`
  return te(key) ? t(key) : level
}

async function load() {
  try {
    Object.assign(data, await api.dashboard())
  } catch (e) { /* 拦截器已提示 */ }
}
onMounted(async () => {
  window.addEventListener('resize', onResize)
  await load()
  loadAiSummary(false)
})
onBeforeUnmount(() => {
  window.removeEventListener('resize', onResize)
  if (trendChart) { trendChart.dispose(); trendChart = null }
})
</script>

<style scoped>
.section-title { display: flex; align-items: baseline; gap: 12px; margin: 4px 0 12px; }
.section-title h3 { margin: 0; font-size: 14px; font-weight: 600; }
.section-hint { font-size: 11px; color: #909399; }
.empty-hint {
  background: #f4f4f5; border-radius: 6px; padding: 14px 16px;
  font-size: 12px; color: #909399; margin-bottom: 18px;
}
.lba-grid { grid-template-columns: repeat(4, minmax(150px, 1fr)); }
.stat-value.danger { color: #f56c6c; }
.stat-value.warning { color: #e6a23c; }
.stat-value.muted-value { color: #c0c4cc; }
.ineffective-desc { line-height: 1.7; }
.ineffective-ips { display: block; font-size: 12px; color: var(--el-text-color-secondary); }
.ineffective-link { margin-left: 8px; font-size: 12px; }
.patrol-head { justify-content: space-between; align-items: center; }
.section-title-left { display: flex; align-items: baseline; gap: 12px; }
.section-link { font-size: 12px; color: var(--el-color-primary); text-decoration: none; white-space: nowrap; }
.patrol-grid { grid-template-columns: repeat(4, minmax(150px, 1fr)); }
.patrol-panels { display: grid; grid-template-columns: minmax(0, 1.5fr) minmax(240px, 1fr); gap: 16px; margin-bottom: 12px; }
.panel-title { margin: 0 0 10px; font-size: 13px; font-weight: 600; }
.patrol-trend { width: 100%; height: 190px; }
.patrol-none { font-size: 12px; padding: 24px 0; text-align: center; }
.rule-row { display: flex; align-items: center; gap: 8px; margin-bottom: 10px; font-size: 12px; }
.rule-row:last-child { margin-bottom: 0; }
.rule-rank { width: 16px; flex: none; text-align: center; color: #909399; }
.rule-name { width: 104px; flex: none; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
.rule-bar { flex: 1; height: 6px; border-radius: 3px; background: #f0f2f5; overflow: hidden; }
.rule-bar-inner { height: 100%; border-radius: 3px; background: var(--el-color-primary); }
.rule-count { width: 32px; flex: none; text-align: right; color: #606266; font-variant-numeric: tabular-nums; }
.patrol-latest { display: flex; align-items: center; flex-wrap: wrap; gap: 8px; font-size: 12px; padding: 10px 16px; margin-bottom: 18px; }
.latest-label { font-weight: 600; }
.patrol-run-link { margin-left: auto; }
@media (max-width: 900px) {
  .patrol-grid { grid-template-columns: repeat(2, minmax(0, 1fr)); }
  .patrol-panels { grid-template-columns: 1fr; }
}
.ai-head { display: flex; align-items: center; justify-content: space-between; gap: 12px; flex-wrap: wrap; margin-bottom: 6px; }
.ai-head-left { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.ai-title { margin: 0; font-size: 14px; font-weight: 600; }
.ai-meta { font-size: 12px; color: var(--el-text-color-secondary); }
.ai-hint { font-size: 12px; color: var(--el-text-color-secondary); line-height: 1.6; margin-bottom: 10px; }
.ai-loading { font-size: 13px; color: var(--el-text-color-secondary); padding: 18px 0; }
.ai-summary { font-size: 14px; font-weight: 600; line-height: 1.7; margin: 2px 0 10px; color: var(--el-text-color-primary); }
.ai-highlights { display: grid; grid-template-columns: repeat(auto-fit, minmax(240px, 1fr)); gap: 8px; margin-bottom: 10px; }
.ai-highlight { display: flex; flex-direction: column; gap: 2px; padding: 8px 10px; background: var(--el-fill-color-light); border-radius: 6px; font-size: 12px; line-height: 1.6; }
.ai-label { font-weight: 600; color: var(--el-text-color-primary); }
.ai-detail { color: var(--el-text-color-regular); }
.ai-advice { margin: 0; padding-left: 18px; font-size: 13px; line-height: 1.8; color: var(--el-text-color-regular); }
.ai-raw { font-size: 12px; line-height: 1.6; white-space: pre-wrap; word-break: break-word; background: var(--el-fill-color-light); border-radius: 6px; padding: 8px 10px; margin-bottom: 6px; }
.ai-fallback { display: flex; flex-direction: column; gap: 8px; align-items: flex-start; }
.ai-link { font-size: 12px; color: var(--el-color-primary); text-decoration: none; }
</style>
