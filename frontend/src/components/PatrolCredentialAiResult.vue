<template>
  <!-- 凭据盗用专属 AI 复核结果：本轮卡片与详情抽屉复用。
       结论只标注不处置——封不封由人决定（见 services/patrol_credential_ai.py）。 -->
  <div v-if="analysis && analysis.status === 'ok' && analysis.parsed !== false">
    <p v-if="analysis.summary" class="cred-summary">{{ analysis.summary }}</p>
    <p v-else class="text-muted">{{ t('patrol.credAi.noSummary') }}</p>
    <p v-if="analysis.candidates_total != null" class="text-muted cred-count">
      {{ t('patrol.credAi.reviewed', { n: analysis.ai_analyzed ?? analysis.candidates_total }) }}
    </p>
    <el-table :data="analysis.findings || []" size="small" class="cred-table">
      <el-table-column :label="t('patrol.credAi.colIp')" width="150">
        <template #default="{ row }">
          <span class="mono">{{ row.ip || row.candidate }}</span>
        </template>
      </el-table-column>
      <el-table-column :label="t('patrol.credAi.colVerdict')" width="120">
        <template #default="{ row }">
          <el-tag size="small" :type="verdictType(row.verdict)" effect="light">
            {{ verdictText(row.verdict) }}
          </el-tag>
        </template>
      </el-table-column>
      <el-table-column :label="t('patrol.credAi.colConfidence')" width="80" align="right">
        <template #default="{ row }">{{ Math.round((row.confidence || 0) * 100) }}%</template>
      </el-table-column>
      <el-table-column prop="reason" :label="t('patrol.credAi.colReason')" min-width="220" show-overflow-tooltip />
      <el-table-column prop="advice" :label="t('patrol.credAi.colAdvice')" min-width="180" show-overflow-tooltip />
    </el-table>
    <div class="text-muted cred-foot">{{ t('patrol.credAi.foot') }}</div>
  </div>
  <div v-else-if="analysis && analysis.status === 'ok' && analysis.parsed === false" class="text-muted">
    {{ t('patrol.credAi.parseFallback') }}
    <pre class="cred-raw">{{ analysis.text }}</pre>
  </div>
  <div v-else-if="analysis" class="text-muted">
    {{ analysis.error || analysis.reason || t('patrol.credAi.notTriggered') }}
  </div>
  <div v-else class="text-muted">{{ t('patrol.credAi.notTriggered') }}</div>
</template>

<script setup>
import { useI18n } from 'vue-i18n'

defineProps({
  analysis: { type: Object, default: null },
})

const { t } = useI18n()

// real_attack=危险（红）、false_positive=误报（绿）、uncertain=存疑（黄）
const VERDICT_TYPE = { real_attack: 'danger', false_positive: 'success', uncertain: 'warning' }
function verdictType(v) { return VERDICT_TYPE[v] || 'info' }
function verdictText(v) {
  const key = `patrol.credAi.verdictLabel.${v}`
  return t(key) !== key ? t(key) : v || '—'
}
</script>

<style scoped>
.cred-summary { margin: 4px 0 10px; line-height: 1.6; }
.cred-count { font-size: 12px; margin: 0 0 6px; }
.cred-table { margin-bottom: 6px; }
.cred-foot { font-size: 12px; }
.cred-raw { white-space: pre-wrap; word-break: break-all; font-size: 12px; max-height: 240px; overflow: auto; }
</style>