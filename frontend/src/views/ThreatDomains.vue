<template>
  <div class="page">
    <div class="page-header">
      <div>
        <h2 class="page-title">{{ t('threatDomains.title') }}</h2>
        <p class="page-desc">{{ t('threatDomains.desc') }}</p>
      </div>
      <div class="head-actions">
        <el-button :icon="Download" @click="doExport">{{ t('threatDomains.export') }}</el-button>
        <el-button :icon="Setting" @click="openConfig">{{ t('threatDomains.config') }}</el-button>
        <el-button :icon="Refresh" :loading="collecting" @click="collect()">
          {{ collecting ? t('threatDomains.collecting') : t('threatDomains.collectNow') }}
        </el-button>
      </div>
    </div>

    <el-alert
      v-if="config && !config.stream_ready" type="warning" show-icon :closable="false"
      style="margin-bottom: 14px" :title="t('threatDomains.noStream')"
      :description="t('threatDomains.noStreamHint')"
    />

    <div class="stat-grid">
      <div class="stat-card">
        <div class="stat-label">{{ t('threatDomains.stat.total') }}</div>
        <div class="stat-value">{{ overview.total }}</div>
        <div class="stat-hint">{{ t('threatDomains.stat.totalHint') }}</div>
      </div>
      <div class="stat-card">
        <div class="stat-label">{{ t('threatDomains.stat.new24h') }}</div>
        <div class="stat-value">{{ overview.new_24h }}</div>
        <div class="stat-hint">{{ t('threatDomains.stat.new24hHint') }}</div>
      </div>
      <div class="stat-card">
        <div class="stat-label">{{ t('threatDomains.stat.last') }}</div>
        <div class="stat-value" style="font-size: 18px">{{ statusText }}</div>
        <div class="stat-hint">
          {{ t('threatDomains.stat.lastHint', { fetched: overview.last_fetched || 0, new: overview.last_new || 0 }) }}
        </div>
      </div>
      <div class="stat-card">
        <div class="stat-label">{{ t('threatDomains.stat.source') }}</div>
        <div class="stat-value" style="font-size: 16px">{{ config?.effective_source_label || '—' }}</div>
        <div class="stat-hint mono">{{ config?.effective_stream_id || t('threatDomains.stat.noStream') }}</div>
      </div>
    </div>

    <div class="filter-bar">
      <el-input
        v-model="query.keyword" :placeholder="t('threatDomains.filter.keyword')" clearable
        style="width: 260px" @keyup.enter="reload"
      />
      <el-select
        v-model="query.threat" :placeholder="t('threatDomains.filter.threat')" clearable
        filterable allow-create style="width: 200px"
      >
        <el-option
          v-for="item in overview.threats || []" :key="item.name"
          :label="`${item.name} (${item.count})`" :value="item.name"
        />
      </el-select>
      <el-button type="primary" @click="reload">{{ t('common.action.search') }}</el-button>
    </div>

    <div class="table-card">
      <el-table :data="rows" v-loading="loading" size="small" stripe :empty-text="t('threatDomains.empty')">
        <el-table-column type="expand">
          <template #default="{ row }">
            <div class="sample-box">
              <div class="sample-title">{{ t('threatDomains.col.sample') }}</div>
              <pre class="sample-json">{{ sampleText(row.sample) }}</pre>
            </div>
          </template>
        </el-table-column>
        <el-table-column :label="t('threatDomains.col.domain')" min-width="220" show-overflow-tooltip>
          <template #default="{ row }"><span class="mono">{{ row.domain }}</span></template>
        </el-table-column>
        <el-table-column :label="t('threatDomains.col.threat')" min-width="180">
          <template #default="{ row }">
            <el-tag
              v-for="name in row.threat_names" :key="name" size="small" type="danger"
              effect="plain" style="margin-right: 4px"
            >{{ name }}</el-tag>
            <span v-if="!(row.threat_names || []).length" class="text-muted">—</span>
          </template>
        </el-table-column>
        <el-table-column :label="t('threatDomains.col.app')" width="90">
          <template #default="{ row }">
            <el-tag v-if="row.app_name" size="small" type="info" effect="plain">{{ row.app_name }}</el-tag>
            <span v-else class="text-muted">—</span>
          </template>
        </el-table-column>
        <el-table-column prop="hit_count" :label="t('threatDomains.col.hits')" width="90" align="right" />
        <el-table-column :label="t('threatDomains.col.firstSeen')" width="160">
          <template #default="{ row }">{{ fmt(row.first_seen) }}</template>
        </el-table-column>
        <el-table-column :label="t('threatDomains.col.lastSeen')" width="160">
          <template #default="{ row }">{{ fmt(row.last_seen) }}</template>
        </el-table-column>
        <el-table-column :label="t('threatDomains.col.srcIp')" width="140">
          <template #default="{ row }"><span class="mono">{{ row.last_src_ip || '—' }}</span></template>
        </el-table-column>
        <el-table-column :label="t('threatDomains.col.source')" width="140" show-overflow-tooltip>
          <template #default="{ row }">{{ row.source_label || '—' }}</template>
        </el-table-column>
      </el-table>
      <div class="pager">
        <el-pagination
          background layout="total, prev, pager, next" :total="total"
          :page-size="query.page_size" :current-page="query.page"
          @current-change="(p) => { query.page = p; load() }"
        />
      </div>
    </div>

    <el-dialog v-model="configDialog" :title="t('threatDomains.configTitle')" width="640px">
      <el-alert type="info" :closable="false" style="margin-bottom: 12px" :title="t('threatDomains.configHint')" />
      <el-form :model="form" label-width="150px">
        <el-form-item :label="t('threatDomains.form.enabled')">
          <el-switch v-model="form.enabled" />
        </el-form-item>
        <el-form-item :label="t('threatDomains.form.source')">
          <el-select v-model="form.source_code" style="width: 100%">
            <el-option
              v-for="s in config?.streams || []" :key="s.source_code"
              :label="`${s.label || s.source_code}（${s.source_code}）`" :value="s.source_code"
            />
          </el-select>
        </el-form-item>
        <el-form-item :label="t('threatDomains.form.streamId')">
          <el-input v-model="form.stream_id" :placeholder="t('threatDomains.form.streamIdPlaceholder')" />
          <div class="form-tip">
            {{ t('threatDomains.form.streamIdHint', { id: config?.effective_stream_id || '—' }) }}
          </div>
        </el-form-item>
        <el-form-item :label="t('threatDomains.form.query')">
          <el-input v-model="form.query" class="mono" />
        </el-form-item>
        <el-form-item :label="t('threatDomains.form.domainField')">
          <el-input v-model="form.domain_field" class="mono" />
        </el-form-item>
        <el-form-item :label="t('threatDomains.form.threatField')">
          <el-input v-model="form.threat_field" class="mono" />
        </el-form-item>
        <el-form-item :label="t('threatDomains.form.appField')">
          <el-input v-model="form.app_field" class="mono" />
        </el-form-item>
        <el-form-item :label="t('threatDomains.form.srcIpField')">
          <el-input v-model="form.src_ip_field" class="mono" :placeholder="t('threatDomains.form.srcIpPlaceholder')" />
        </el-form-item>
        <el-form-item :label="t('threatDomains.form.sourceLabel')">
          <el-input v-model="form.source_label" :placeholder="t('threatDomains.form.sourceLabelPlaceholder')" />
        </el-form-item>
        <el-form-item :label="t('threatDomains.form.interval')">
          <el-input-number v-model="form.interval_seconds" :min="60" :max="86400" :step="60" />
          <span class="unit">{{ t('threatDomains.form.seconds') }}</span>
        </el-form-item>
        <el-form-item :label="t('threatDomains.form.backfill')">
          <el-input-number v-model="form.backfill_days" :min="0" :max="90" />
          <span class="unit">{{ t('threatDomains.form.days') }}</span>
          <div class="form-tip">{{ t('threatDomains.form.backfillHint') }}</div>
        </el-form-item>
        <el-form-item :label="t('threatDomains.form.recordSrcIp')">
          <el-switch v-model="form.record_src_ip" />
        </el-form-item>
      </el-form>
      <template #footer>
        <el-button :loading="backfilling" @click="backfill">
          {{ t('threatDomains.backfillNow', { days: form.backfill_days }) }}
        </el-button>
        <el-button @click="configDialog = false">{{ t('common.action.cancel') }}</el-button>
        <el-button type="primary" :loading="saving" @click="saveConfig">{{ t('common.action.save') }}</el-button>
      </template>
    </el-dialog>
  </div>
</template>

<script setup>
import { computed, onMounted, reactive, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import { ElMessage } from 'element-plus'
import { Download, Refresh, Setting } from '@element-plus/icons-vue'
import { api } from '../api'
import { fmtDateTime as fmtTime, todayLocal } from '../utils/time'

const { t } = useI18n()

const rows = ref([])
const total = ref(0)
const loading = ref(false)
const collecting = ref(false)
const saving = ref(false)
const backfilling = ref(false)
const configDialog = ref(false)
const config = ref(null)
const overview = ref({
  total: 0, new_24h: 0, threats: [], last_status: null, last_message: '',
  last_fetched: 0, last_new: 0, last_run_at: null,
})
const query = reactive({ page: 1, page_size: 20, keyword: '', threat: '' })
const form = reactive({
  enabled: true, source_code: 'ips', stream_id: '', query: 'onesig_app_name:dns',
  domain_field: 'onesig_object', threat_field: 'onesig_threat_name',
  app_field: 'onesig_app_name', src_ip_field: '', source_label: '',
  interval_seconds: 300, backfill_days: 7, record_src_ip: true,
})

const statusText = computed(() => {
  const status = overview.value.last_status
  if (!status) return t('threatDomains.status.none')
  return t(`threatDomains.status.${status}`)
})

function fmt(value) {
  return value ? fmtTime(value) : '—'
}
function sampleText(sample) {
  if (!sample) return '—'
  if (typeof sample === 'string') return sample
  try {
    return JSON.stringify(sample, null, 2)
  } catch (e) {
    return String(sample)
  }
}

async function load() {
  loading.value = true
  try {
    const params = { page: query.page, page_size: query.page_size }
    if (query.keyword.trim()) params.keyword = query.keyword.trim()
    if (query.threat) params.threat = query.threat
    const [listed, ov] = await Promise.all([
      api.threatDomains(params),
      api.threatDomainsOverview(),
    ])
    rows.value = listed.items || []
    total.value = listed.total || 0
    overview.value = ov || overview.value
  } finally {
    loading.value = false
  }
}
function reload() {
  query.page = 1
  load()
}

async function loadConfig() {
  const cfg = await api.threatDomainConfig()
  config.value = cfg
  Object.assign(form, {
    enabled: !!cfg.enabled,
    source_code: cfg.source_code || 'ips',
    stream_id: cfg.stream_id || '',
    query: cfg.query || 'onesig_app_name:dns',
    domain_field: cfg.domain_field || 'onesig_object',
    threat_field: cfg.threat_field || 'onesig_threat_name',
    app_field: cfg.app_field || 'onesig_app_name',
    src_ip_field: cfg.src_ip_field || '',
    source_label: cfg.source_label || '',
    interval_seconds: cfg.interval_seconds || 300,
    backfill_days: cfg.backfill_days ?? 7,
    record_src_ip: !!cfg.record_src_ip,
  })
}
async function openConfig() {
  try {
    await loadConfig()
    configDialog.value = true
  } catch (e) { /* 拦截器已提示 */ }
}

async function collect(days) {
  collecting.value = true
  try {
    const params = days === undefined ? undefined : { backfill_days: days }
    const res = await api.threatDomainCollect(params)
    if (res.status === 'ok') {
      ElMessage.success(t('threatDomains.collectDone', {
        fetched: res.fetched || 0, domains: res.domains || 0,
        new: res.new || 0, updated: res.updated || 0,
      }))
    } else if (res.status === 'skipped') {
      ElMessage.warning(t('threatDomains.collectSkipped', { message: res.message || '' }))
    } else {
      ElMessage.error(t('threatDomains.collectFailed', { message: res.message || '' }))
    }
    await Promise.all([load(), loadConfig()])
  } catch (e) { /* 拦截器已提示 */ } finally {
    collecting.value = false
  }
}
async function backfill() {
  backfilling.value = true
  try {
    await collect(form.backfill_days)
  } finally {
    backfilling.value = false
  }
}

async function saveConfig() {
  saving.value = true
  try {
    const cfg = await api.threatDomainConfigSave({ ...form })
    config.value = cfg
    ElMessage.success(t('threatDomains.saved'))
    configDialog.value = false
    await load()
  } catch (e) { /* 拦截器已提示 */ } finally {
    saving.value = false
  }
}

async function doExport() {
  try {
    const params = {}
    if (query.keyword.trim()) params.keyword = query.keyword.trim()
    if (query.threat) params.threat = query.threat
    const blob = await api.threatDomainsExport(params)
    const url = URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = url
    a.download = `threat-domains-${todayLocal()}.csv`
    a.click()
    URL.revokeObjectURL(url)
  } catch (e) {
    ElMessage.error(t('threatDomains.exportFailed'))
  }
}

onMounted(async () => {
  try {
    await loadConfig()
  } catch (e) { /* 拦截器已提示 */ }
  await load()
})
</script>

<style scoped>
.form-tip { font-size: 11px; color: #909399; line-height: 1.5; margin-top: 4px; }
.unit { margin-left: 6px; font-size: 12px; color: #909399; }
.sample-box { padding: 6px 10px 6px 48px; }
.sample-title { font-size: 12px; color: #909399; margin-bottom: 4px; }
.sample-json {
  margin: 0; font-family: Consolas, Monaco, monospace; font-size: 12px;
  line-height: 1.6; color: #606266; white-space: pre-wrap; word-break: break-all;
}
</style>
