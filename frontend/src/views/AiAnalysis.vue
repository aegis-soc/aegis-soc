<template>
  <div class="page">
    <div class="page-header">
      <div>
        <h2 class="page-title">{{ t('ai.title') }}</h2>
        <p class="page-desc">{{ t('ai.desc') }}</p>
      </div>
      <el-button :loading="loading" @click="load">{{ t('ai.refresh') }}</el-button>
    </div>

    <template v-if="status">
      <div class="stat-grid">
        <div class="stat-card">
          <div class="stat-label">{{ t('ai.card.access') }}</div>
          <div class="stat-value" :style="{ color: status.configured ? 'var(--el-color-success)' : 'var(--el-color-info)' }">
            {{ status.configured ? t('ai.card.connected') : t('ai.card.disconnected') }}
          </div>
          <div class="stat-hint mono">{{ status.model || '—' }}</div>
        </div>
        <div class="stat-card">
          <div class="stat-label">{{ t('ai.card.level') }}</div>
          <div class="stat-value" style="font-size: 20px">{{ t(`ai.level.${status.level}`) }}</div>
          <div class="stat-hint">{{ t(`ai.levelHint.${status.level}`) }}</div>
        </div>
        <div class="stat-card">
          <div class="stat-label">{{ t('ai.card.calls24h') }}</div>
          <div class="stat-value">{{ totalCalls }}</div>
          <div class="stat-hint">
            {{ t('ai.card.callsDetail', { ok: status.stats.ok || 0, failed: status.stats.failed || 0, blocked: status.stats.blocked || 0 }) }}
          </div>
        </div>
        <div class="stat-card">
          <div class="stat-label">{{ t('ai.card.chars') }}</div>
          <div class="stat-value" style="font-size: 20px">{{ charText }}</div>
          <div class="stat-hint">{{ t('ai.card.charsHint') }}</div>
        </div>
      </div>

      <el-alert
        v-for="(note, i) in status.notes" :key="i"
        :type="note.level" :title="note.text" :closable="false" show-icon
        style="margin-bottom: 10px"
      />

      <div class="table-card" style="margin-top: 6px">
        <div class="card-title">{{ t('ai.scope.title') }}</div>
        <p class="page-desc" style="margin-bottom: 12px">{{ t('ai.scope.desc') }}</p>
        <div class="scope-row">
          <span class="scope-key">{{ t('ai.scope.safe') }}</span>
          <el-tag v-for="f in status.field_scope.safe" :key="f" size="small" type="success" effect="plain" style="margin: 0 6px 6px 0">{{ f }}</el-tag>
        </div>
        <div class="scope-row">
          <span class="scope-key">{{ t('ai.scope.masked') }}</span>
          <el-tag v-for="f in status.field_scope.masked" :key="f" size="small" type="warning" effect="plain" style="margin: 0 6px 6px 0">{{ f }}</el-tag>
        </div>
        <div class="scope-row">
          <span class="scope-key">{{ t('ai.scope.forbidden') }}</span>
          <span class="text-muted">{{ t('ai.scope.forbiddenText', { n: status.field_scope.forbidden_count }) }}</span>
        </div>
      </div>

      <div class="table-card" style="margin-top: 14px">
        <div class="card-title" style="display: flex; align-items: center; justify-content: space-between">
          <span>{{ t('ai.log.title') }}</span>
          <el-select v-model="limit" size="small" style="width: 110px" @change="loadCalls">
            <el-option :label="t('ai.log.limit', { n: 20 })" :value="20" />
            <el-option :label="t('ai.log.limit', { n: 50 })" :value="50" />
            <el-option :label="t('ai.log.limit', { n: 100 })" :value="100" />
          </el-select>
        </div>
        <p class="page-desc" style="margin-bottom: 12px">{{ t('ai.log.desc') }}</p>

        <el-empty v-if="!calls.length" :description="t('ai.log.empty')" :image-size="80" />
        <el-table v-else :data="calls" size="small" stripe>
          <el-table-column :label="t('ai.col.time')" width="150">
            <template #default="{ row }"><span class="mono">{{ fmtTime(row.created_at) }}</span></template>
          </el-table-column>
          <el-table-column prop="purpose" :label="t('ai.col.purpose')" width="160" show-overflow-tooltip />
          <el-table-column :label="t('ai.col.status')" width="96">
            <template #default="{ row }">
              <el-tag size="small" :type="statusType(row.status)" :effect="row.status === 'ok' ? 'plain' : 'light'">
                {{ t(`ai.status.${row.status}`) }}
              </el-tag>
            </template>
          </el-table-column>
          <el-table-column :label="t('ai.col.model')" min-width="150">
            <template #default="{ row }">
              <div class="mono" style="font-size: 11px">{{ row.model }}</div>
              <div class="text-muted" style="font-size: 11px">{{ row.provider }} · {{ row.level }}</div>
            </template>
          </el-table-column>
          <el-table-column :label="t('ai.col.fields')" min-width="200">
            <template #default="{ row }">
              <el-tag v-for="f in row.fields" :key="f" size="small" effect="plain" style="margin: 0 4px 4px 0">{{ f }}</el-tag>
              <span v-if="!row.fields || !row.fields.length" class="text-muted">—</span>
            </template>
          </el-table-column>
          <el-table-column :label="t('ai.col.chars')" width="120" align="right">
            <template #default="{ row }">
              <span class="mono">{{ row.chars_in }}</span>
              <span class="text-muted"> → </span>
              <span class="mono">{{ row.chars_out }}</span>
            </template>
          </el-table-column>
          <el-table-column :label="t('ai.col.redactions')" width="82" align="right">
            <template #default="{ row }">
              <span v-if="row.redactions" class="mono">{{ row.redactions }}</span>
              <span v-else class="text-muted">—</span>
            </template>
          </el-table-column>
          <el-table-column :label="t('ai.col.duration')" width="86" align="right">
            <template #default="{ row }"><span class="mono">{{ row.duration_ms }}ms</span></template>
          </el-table-column>
          <el-table-column :label="t('ai.col.detail')" min-width="220">
            <template #default="{ row }">
              <span v-if="row.error" style="color: var(--el-color-danger)">{{ row.error }}</span>
              <span v-else-if="row.sensitive && row.sensitive.length" style="color: var(--el-color-warning)">
                {{ t('ai.log.sensitive', { items: row.sensitive.join('、') }) }}
              </span>
              <span v-else class="text-muted">{{ t('ai.log.hash', { n: row.prompt_hash || '—' }) }}</span>
            </template>
          </el-table-column>
        </el-table>
      </div>
    </template>
  </div>
</template>

<script setup>
import { computed, onMounted, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import { api } from '../api'
import { fmtDateTime as fmtTime } from '../utils/time'

const { t } = useI18n()
const status = ref(null)
const calls = ref([])
const loading = ref(false)
const limit = ref(20)

const totalCalls = computed(() => {
  const s = status.value?.stats || {}
  return (s.ok || 0) + (s.failed || 0) + (s.blocked || 0)
})

const charText = computed(() => {
  const inChars = status.value?.chars_in || 0
  const outChars = status.value?.chars_out || 0
  if (!inChars && !outChars) return '—'
  return `${inChars} / ${outChars}`
})

// blocked 不是成功：它表示出口复检拦下了一次带敏感内容的请求，说明上游脱敏漏了
const TYPE_MAP = { ok: 'success', blocked: 'warning', failed: 'danger' }
function statusType(key) { return TYPE_MAP[key] || 'info' }

async function loadCalls() {
  const res = await api.aiCalls({ limit: limit.value })
  calls.value = res?.items || []
}

async function load() {
  loading.value = true
  try {
    status.value = await api.aiStatus()
    await loadCalls()
  } finally {
    loading.value = false
  }
}

onMounted(load)
</script>

<style scoped>
.scope-row {
  display: flex;
  align-items: flex-start;
  gap: 8px;
  margin-bottom: 8px;
  flex-wrap: wrap;
}
.scope-key {
  flex: 0 0 96px;
  font-size: 12px;
  color: #606266;
  line-height: 24px;
}
.card-title { font-weight: 600; margin-bottom: 4px; }
</style>
