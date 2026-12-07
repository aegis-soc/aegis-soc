<template>
  <div class="page">
    <div class="page-header">
      <div>
        <h2 class="page-title">{{ t('dashboard.title') }}</h2>
        <p class="page-desc">{{ t('dashboard.desc') }}</p>
      </div>
      <el-button :icon="Refresh" @click="load">{{ t('common.action.refresh') }}</el-button>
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

    <div class="table-card" style="margin-bottom: 16px; margin-top: 16px">
      <h3 style="margin: 0 0 12px; font-size: 14px">{{ t('dashboard.risk.title') }}</h3>
      <el-space wrap>
        <el-tag v-for="(count, level) in data.risk_distribution" :key="level" :type="riskType(level)" effect="light">
          {{ riskLabel(level) }}：{{ count }}
        </el-tag>
        <span v-if="!Object.keys(data.risk_distribution || {}).length" class="text-muted">{{ t('dashboard.risk.empty') }}</span>
      </el-space>
    </div>

    <div class="table-card">
      <h3 style="margin: 0 0 12px; font-size: 14px">{{ t('dashboard.recent.title') }}</h3>
      <el-table :data="data.recent_alerts || []" size="small" stripe>
        <el-table-column prop="received_at" :label="t('dashboard.recent.time')" width="170">
          <template #default="{ row }">{{ fmt(row.received_at) }}</template>
        </el-table-column>
        <el-table-column prop="title" :label="t('dashboard.recent.alertTitle')" min-width="180" show-overflow-tooltip />
        <el-table-column prop="source_system" :label="t('dashboard.recent.source')" width="100" />
        <el-table-column prop="risk_level" :label="t('dashboard.recent.risk')" width="90">
          <template #default="{ row }"><el-tag size="small" :type="riskType(row.risk_level)">{{ riskLabel(row.risk_level) }}</el-tag></template>
        </el-table-column>
        <el-table-column prop="status" :label="t('dashboard.recent.status')" width="120" />
      </el-table>
    </div>
  </div>
</template>

<script setup>
import { computed, onMounted, reactive } from 'vue'
import { fmtDateTime as fmt } from '../utils/time'
import { useI18n } from 'vue-i18n'
import { Refresh } from '@element-plus/icons-vue'
import { api } from '../api'

const { t, te } = useI18n()
const data = reactive({
  alerts_today: 0, alerts_total: 0, ioc_active: 0, ioc_expired: 0, ioc_rejected: 0,
  whitelist_count: 0, device_online: 0, device_total: 0,
  task_pending: 0, task_success: 0, task_failed: 0, task_total: 0,
  kill_switch: false, risk_distribution: {}, recent_alerts: [],
  lba_active_users: 0, lba_devices: 0, lba_high_risk_users: 0,
  lba_pending_anomaly: 0, lba_source: 'store_empty', edge_protection: [],
  ineffective_block: { ips: 0, records: 0, items: [] },
})

function riskType(level) {
  return ({ critical: 'danger', high: 'warning', medium: 'primary', low: 'info' })[level] || 'info'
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
onMounted(load)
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
</style>
