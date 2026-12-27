<template>
  <div class="page">
    <div class="page-header">
      <div>
        <h2 class="page-title">{{ t('patrol.reports.title') }}</h2>
        <p class="page-desc">{{ t('patrol.reports.desc') }}</p>
      </div>
      <div style="display: flex; gap: 8px">
        <el-button :icon="Refresh" :loading="loading" @click="loadReports()">
          {{ t('patrol.reports.refresh') }}
        </el-button>
        <el-button type="primary" :icon="MagicStick" :loading="generating" @click="doGenerate()">
          {{ t('patrol.reports.generate', { type: typeLabel }) }}
        </el-button>
      </div>
    </div>

    <div class="report-tabs">
      <el-radio-group v-model="reportType" @change="onTypeChange">
        <el-radio-button v-for="opt in TYPE_OPTIONS" :key="opt.value" :value="opt.value">
          {{ t(opt.label) }}
        </el-radio-button>
      </el-radio-group>
      <span class="text-muted report-tip">{{ t('patrol.reports.retentionHint') }}</span>
    </div>

    <div class="report-layout" v-loading="loading">
      <!-- 历史列表：日报近 30 天 / 周报 4 期 / 月报 2 期，点击切换右侧详情 -->
      <div class="table-card report-list">
        <div class="card-title">{{ t('patrol.reports.listTitle', { type: typeLabel }) }}</div>
        <div v-if="!items.length" class="text-muted report-list-empty">
          {{ t('patrol.reports.empty', { type: typeLabel }) }}
        </div>
        <div v-for="row in items" :key="row.id" class="report-item"
             :class="{ active: current && row.id === current.id }"
             @click="current = row">
          <div class="report-item-top">
            <span class="mono report-key">{{ row.period_key }}</span>
            <el-tag size="small" :type="riskType(row.ai_analysis)" effect="plain">
              {{ riskText(row.ai_analysis) }}
            </el-tag>
          </div>
          <div class="report-item-line text-muted">
            {{ t('patrol.reports.runsHint', {
              ok: row.stats?.runs?.ok ?? 0,
              degraded: row.stats?.runs?.degraded ?? 0,
              failed: row.stats?.runs?.failed ?? 0,
            }) }}
          </div>
          <div class="report-item-line text-muted">
            {{ t('patrol.reports.stat.candidates') }} {{ row.stats?.candidates ?? 0 }}
            · {{ t('patrol.reports.stat.wouldBlock') }} {{ row.stats?.would_block ?? 0 }}
          </div>
        </div>
      </div>

      <div v-if="current" class="report-detail">
        <!-- 报告头：周期、AI 风险、生成信息与重新生成 -->
        <div class="table-card" style="margin-bottom: 14px">
          <div class="report-head">
            <div>
              <div class="report-title">
                <span>{{ current.period_key }} · {{ t('patrol.reports.type.' + current.report_type) }}</span>
                <el-tag size="small" :type="riskType(current.ai_analysis)" effect="plain">
                  {{ riskText(current.ai_analysis) }}
                </el-tag>
                <el-tag v-if="current.status === 'empty'" size="small" type="info" effect="plain">
                  {{ t('patrol.reports.status.empty') }}
                </el-tag>
              </div>
              <div class="text-muted report-sub">
                {{ t('patrol.reports.range', { range: rangeText(current) }) }}
                · {{ t('patrol.reports.generatedAt', {
                  time: fmtTime(current.generated_at), by: current.generated_by || '—',
                }) }}
              </div>
            </div>
            <el-button size="small" :loading="generating" @click="doGenerate(current.period_key)">
              {{ t('patrol.reports.regenerate') }}
            </el-button>
          </div>
        </div>

        <!-- 聚合统计卡 -->
        <div class="stat-grid">
          <div class="stat-card">
            <div class="stat-label">{{ t('patrol.reports.stat.runs') }}</div>
            <div class="stat-value">{{ s.runs?.total ?? 0 }}</div>
            <div class="stat-hint">
              {{ t('patrol.reports.runsHint', {
                ok: s.runs?.ok ?? 0, degraded: s.runs?.degraded ?? 0, failed: s.runs?.failed ?? 0,
              }) }}
            </div>
          </div>
          <div class="stat-card">
            <div class="stat-label">{{ t('patrol.reports.stat.fetched') }}</div>
            <div class="stat-value">{{ s.fetched ?? 0 }}</div>
            <div class="stat-hint">{{ t('patrol.reports.stat.fetchedHint', { n: s.gap_runs ?? 0 }) }}</div>
          </div>
          <div class="stat-card">
            <div class="stat-label">{{ t('patrol.reports.stat.candidates') }}</div>
            <div class="stat-value">{{ s.candidates ?? 0 }}</div>
            <div class="stat-hint">{{ t('patrol.reports.stat.uniqueIps', { n: s.unique_ips ?? 0 }) }}</div>
          </div>
          <div class="stat-card">
            <div class="stat-label">{{ t('patrol.reports.stat.wouldBlock') }}</div>
            <div class="stat-value" :style="{ color: s.would_block ? 'var(--el-color-danger)' : undefined }">
              {{ s.would_block ?? 0 }}
            </div>
            <div class="stat-hint">{{ t('patrol.reports.stat.blocked') }} {{ s.blocked ?? 0 }}</div>
          </div>
          <div class="stat-card">
            <div class="stat-label">{{ t('patrol.reports.stat.account') }}</div>
            <div class="stat-value">{{ s.account_findings ?? 0 }}</div>
            <div class="stat-hint">{{ t('patrol.reports.stat.accountHint') }}</div>
          </div>
          <div class="stat-card">
            <div class="stat-label">{{ t('patrol.reports.stat.ineffective') }}</div>
            <div class="stat-value" :style="{ color: s.ineffective_ips ? 'var(--el-color-warning)' : undefined }">
              {{ s.ineffective_ips ?? 0 }}
            </div>
            <div class="stat-hint">{{ t('patrol.reports.stat.ineffectiveHint') }}</div>
          </div>
        </div>

        <!-- AI 总结：只有聚合数字，不含 IP / 账号 / 日志原文 -->
        <div class="table-card ai-card" style="margin-bottom: 14px">
          <div class="ai-head">
            <div class="ai-head-left">
              <h3 class="ai-title">{{ t('patrol.reports.ai.title') }}</h3>
              <el-tag v-if="ai" size="small" :type="riskType(ai)" effect="plain">
                {{ riskText(ai) }}
              </el-tag>
              <span v-if="ai?.status === 'ok' && ai.model" class="ai-meta">
                {{ t('patrol.ai.meta', { model: ai.model || '—', time: fmtTime(ai.created_at) }) }}
              </span>
            </div>
          </div>
          <template v-if="ai?.status === 'ok' && ai.parsed !== false">
            <div class="ai-summary">{{ ai.summary || t('patrol.reports.ai.noSummary') }}</div>
            <div v-if="(ai.highlights || []).length" class="ai-highlights">
              <div v-for="(h, i) in ai.highlights" :key="i" class="ai-highlight">
                <span v-if="h.label" class="ai-label">{{ h.label }}</span>
                <span>{{ h.detail }}</span>
              </div>
            </div>
            <ul v-if="(ai.advice || []).length" class="ai-advice">
              <li v-for="(a, i) in ai.advice" :key="i">{{ a }}</li>
            </ul>
          </template>
          <template v-else-if="ai?.status === 'ok'">
            <div class="ai-raw">{{ ai.text }}</div>
            <div class="text-muted ai-hint">{{ t('patrol.reports.ai.parseFallback') }}</div>
          </template>
          <el-alert v-else-if="ai" type="info" :closable="false" show-icon
                    :title="riskText(ai)" :description="ai.error || ''" />
          <div v-else class="text-muted">{{ t('patrol.reports.ai.noAi') }}</div>
        </div>

        <div class="report-grid">
          <!-- 判定分布 -->
          <div class="table-card">
            <div class="card-title">{{ t('patrol.reports.decisions') }}</div>
            <div v-if="decisionRows.length" class="decision-tags">
              <el-tag v-for="d in decisionRows" :key="d.key" size="small"
                      :type="decisionType(d.key)" effect="plain">
                {{ decisionText(d.key) }} · {{ d.count }}
              </el-tag>
            </div>
            <div v-else class="text-muted">{{ t('patrol.reports.none') }}</div>
          </div>

          <!-- 规则命中 Top -->
          <div class="table-card">
            <div class="card-title">{{ t('patrol.reports.rulesTitle') }}</div>
            <el-table :data="s.rules || []" size="small" :empty-text="t('patrol.reports.none')">
              <el-table-column type="index" width="46" />
              <el-table-column :label="t('patrol.reports.col.rule')" min-width="160">
                <template #default="{ row }">
                  <span>{{ row.name || row.key }}</span>
                  <span class="text-muted mono" style="margin-left: 6px">{{ row.key }}</span>
                </template>
              </el-table-column>
              <el-table-column prop="count" :label="t('patrol.reports.col.count')" width="88" align="right" />
            </el-table>
          </div>
        </div>

        <!-- 账号规则命中 Top -->
        <div v-if="(s.account_rules || []).length" class="table-card" style="margin-top: 14px">
          <div class="card-title">{{ t('patrol.reports.accountRulesTitle') }}</div>
          <el-table :data="s.account_rules || []" size="small">
            <el-table-column type="index" width="46" />
            <el-table-column :label="t('patrol.reports.col.rule')" min-width="160">
              <template #default="{ row }">
                <span>{{ row.name || row.key }}</span>
                <span class="text-muted mono" style="margin-left: 6px">{{ row.key }}</span>
              </template>
            </el-table-column>
            <el-table-column prop="count" :label="t('patrol.reports.col.count')" width="88" align="right" />
          </el-table>
        </div>

        <!-- 重点候选 IP：内部页面展示；AI 外发时不会带上 -->
        <div class="table-card" style="margin-top: 14px">
          <div class="card-title">{{ t('patrol.reports.topCandidatesTitle') }}</div>
          <el-table :data="s.top_candidates || []" size="small" :empty-text="t('patrol.reports.none')">
            <el-table-column :label="t('patrol.reports.col.ip')" min-width="170">
              <template #default="{ row }"><span class="mono">{{ row.ip }}</span></template>
            </el-table-column>
            <el-table-column prop="hits" :label="t('patrol.reports.col.hits')" width="110" align="right" />
            <el-table-column :label="t('patrol.reports.col.severity')" width="150">
              <template #default="{ row }">
                <el-rate :model-value="row.severity" disabled :max="5" size="small" />
              </template>
            </el-table-column>
            <el-table-column prop="rounds" :label="t('patrol.reports.col.rounds')" width="96" align="right" />
          </el-table>
        </div>
      </div>

      <div v-else class="table-card report-blank">
        <el-empty :description="t('patrol.reports.empty', { type: typeLabel })" />
      </div>
    </div>
  </div>
</template>

<script setup>
import { computed, onMounted, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import { ElMessage } from 'element-plus'
import { MagicStick, Refresh } from '@element-plus/icons-vue'
import { api } from '../api'
import { fmtDateTime as fmtTime } from '../utils/time'

const { t, te } = useI18n()

const TYPE_OPTIONS = [
  { value: 'daily', label: 'patrol.reports.tab.daily' },
  { value: 'weekly', label: 'patrol.reports.tab.weekly' },
  { value: 'monthly', label: 'patrol.reports.tab.monthly' },
]
const DECISION_TYPE = {
  would_block: 'danger', skipped_whitelist: 'info',
  skipped_existing: 'success', skipped_repeat: 'warning',
  ban_ineffective: 'danger',
}

const reportType = ref('daily')
const items = ref([])
const current = ref(null)
const loading = ref(false)
const generating = ref(false)

const typeLabel = computed(() => t(`patrol.reports.type.${reportType.value}`))
const s = computed(() => current.value?.stats || {})
const ai = computed(() => current.value?.ai_analysis || null)
const decisionRows = computed(() => Object.entries(s.value.decisions || {})
  .map(([key, count]) => ({ key, count }))
  .sort((a, b) => b.count - a.count))

function riskType(analysis) {
  if (!analysis) return 'info'
  if (analysis.status === 'ok') {
    if (analysis.risk_level === 'high') return 'danger'
    if (analysis.risk_level === 'suspicious') return 'warning'
    if (analysis.risk_level === 'normal') return 'success'
    return 'info'
  }
  return (analysis.status === 'failed' || analysis.status === 'blocked') ? 'danger' : 'info'
}
function riskText(analysis) {
  if (!analysis) return t('patrol.ai.status.skipped')
  if (analysis.status === 'ok') return t(`patrol.ai.risk.${analysis.risk_level || 'unknown'}`)
  return t(`patrol.ai.status.${analysis.status}`)
}
function decisionText(key) {
  const path = `patrol.decision.${key}`
  return te(path) ? t(path) : (key || '—')
}
function decisionType(key) { return DECISION_TYPE[key] || 'info' }

function rangeText(row) {
  const period = row.stats?.period || {}
  if (row.report_type === 'daily') return period.start_day || row.period_key
  return `${period.start_day || row.period_start || ''} ~ ${period.end_day || row.period_end || ''}`
}

async function loadReports(preferId = null) {
  const type = reportType.value
  loading.value = true
  try {
    const data = await api.patrolReports({ type })
    if (type !== reportType.value) return        // 切换期间丢弃旧响应
    items.value = data?.items || []
    const wanted = preferId ?? current.value?.id
    current.value = items.value.find((r) => r.id === wanted) || items.value[0] || null
  } catch (e) {
    /* 拦截器已提示 */
  } finally {
    loading.value = false
  }
}

function onTypeChange() {
  current.value = null
  loadReports()
}

async function doGenerate(periodKey = null) {
  if (generating.value) return
  generating.value = true
  try {
    const payload = { report_type: reportType.value, force: true }
    if (periodKey) payload.period_key = periodKey
    const data = await api.patrolReportGenerate(payload)
    const rep = data?.report
    const key = periodKey ? 'patrol.reports.regenerated' : 'patrol.reports.generated'
    ElMessage.success(t(key, { period: rep?.period_key || '', type: typeLabel.value }))
    await loadReports(rep?.id ?? null)
  } catch (e) {
    /* 拦截器已提示 */
  } finally {
    generating.value = false
  }
}

onMounted(() => loadReports())
</script>

<style scoped>
.report-tabs { display: flex; align-items: center; gap: 12px; flex-wrap: wrap; margin-bottom: 14px; }
.report-tip { font-size: 12px; }
.report-layout { display: grid; grid-template-columns: 260px minmax(0, 1fr); gap: 14px; align-items: start; }
@media (max-width: 960px) { .report-layout { grid-template-columns: 1fr; } }
.report-list { padding: 12px; max-height: 760px; overflow: auto; }
.report-list-empty { font-size: 12px; line-height: 1.7; padding: 6px 2px; }
.report-item { padding: 8px 10px; border-radius: 6px; cursor: pointer; border: 1px solid transparent; margin-bottom: 6px; }
.report-item:hover { background: var(--el-fill-color-light); }
.report-item.active { background: var(--el-fill-color-light); border-color: var(--el-color-primary-light-5); }
.report-item-top { display: flex; align-items: center; justify-content: space-between; gap: 6px; }
.report-key { font-size: 13px; font-weight: 600; }
.report-item-line { font-size: 11px; margin-top: 3px; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
.report-head { display: flex; align-items: flex-start; justify-content: space-between; gap: 12px; }
.report-title { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; font-size: 15px; font-weight: 600; }
.report-sub { font-size: 12px; margin-top: 4px; }
.report-grid { display: grid; grid-template-columns: minmax(0, 1fr) minmax(0, 1.4fr); gap: 14px; }
@media (max-width: 900px) { .report-grid { grid-template-columns: 1fr; } }
.report-blank { min-height: 240px; display: flex; align-items: center; justify-content: center; }
.decision-tags { display: flex; flex-wrap: wrap; gap: 6px; }
.ai-head { display: flex; align-items: center; justify-content: space-between; gap: 12px; flex-wrap: wrap; margin-bottom: 6px; }
.ai-head-left { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.ai-title { margin: 0; font-size: 14px; font-weight: 600; }
.ai-meta { font-size: 12px; color: var(--el-text-color-secondary); }
.ai-summary { font-size: 14px; font-weight: 600; line-height: 1.7; margin: 2px 0 10px; color: var(--el-text-color-primary); }
.ai-highlights { display: grid; grid-template-columns: repeat(auto-fit, minmax(240px, 1fr)); gap: 8px; margin-bottom: 10px; }
.ai-highlight { display: flex; flex-direction: column; gap: 2px; padding: 8px 10px; background: var(--el-fill-color-light); border-radius: 6px; font-size: 12px; line-height: 1.6; }
.ai-label { font-weight: 600; color: var(--el-text-color-primary); }
.ai-advice { margin: 0; padding-left: 18px; font-size: 13px; line-height: 1.8; color: var(--el-text-color-regular); }
.ai-raw { font-size: 12px; line-height: 1.6; white-space: pre-wrap; word-break: break-word; background: var(--el-fill-color-light); border-radius: 6px; padding: 8px 10px; margin-bottom: 6px; }
.ai-hint { font-size: 12px; color: var(--el-text-color-secondary); line-height: 1.6; margin-bottom: 10px; }
</style>
