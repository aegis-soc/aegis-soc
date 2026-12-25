<template>
  <div class="ai-result">
    <template v-if="analysis">
      <template v-if="analysis.status === 'ok' && analysis.parsed !== false">
        <div class="ai-summary">{{ analysis.summary || t('patrol.ai.noSummary') }}</div>
        <div v-if="analysis.behavior" class="ai-behavior">
          <span class="ai-behavior-label">{{ t('patrol.ai.behaviorLabel') }}</span>{{ analysis.behavior }}
        </div>
        <div v-if="(analysis.findings || []).length" class="ai-findings">
          <div v-for="(f, i) in analysis.findings" :key="i" class="ai-finding">
            <el-tag size="small" :type="findingRiskType(f.risk)" effect="plain">
              {{ findingRiskText(f.risk) }}
            </el-tag>
            <span v-if="f.ip" class="mono ai-cand">{{ f.ip }}</span>
            <span v-else-if="f.candidate" class="mono ai-cand">{{ f.candidate }}</span>
            <span class="ai-finding-label">{{ f.label || t('patrol.ai.unknownType') }}</span>
            <span class="ai-finding-reason">{{ f.reason }}</span>
          </div>
        </div>
        <ul v-if="(analysis.advice || []).length" class="ai-advice">
          <li v-for="(a, i) in analysis.advice" :key="i">{{ a }}</li>
        </ul>
      </template>
      <template v-else-if="analysis.status === 'ok'">
        <div class="ai-raw">{{ analysis.text }}</div>
        <div class="text-muted ai-hint">{{ t('patrol.ai.parseFallback') }}</div>
      </template>
      <el-alert v-else type="info" :closable="false" show-icon
                :title="statusText" :description="analysis.error || ''" />
    </template>
    <div v-else class="text-muted ai-hint">{{ emptyText || t('patrol.ai.emptyHint') }}</div>
  </div>
</template>

<script setup>
import { computed } from 'vue'
import { useI18n } from 'vue-i18n'

const props = defineProps({
  // PatrolRun.ai_analysis 落库字典；为空表示该轮未触发 AI 研判
  analysis: { type: Object, default: null },
  // 为空时的说明文案；历史清单里传「本轮未触发」而不是「可点按钮重跑」
  emptyText: { type: String, default: '' },
})

const { t, te } = useI18n()

function pick(namespace, value) {
  if (!value) return '-'
  const key = `${namespace}.${value}`
  return te(key) ? t(key) : value
}
const statusText = computed(() => {
  const a = props.analysis
  if (!a) return t('patrol.ai.status.skipped')
  if (a.status === 'ok') return pick('patrol.ai.risk', a.risk_level || 'unknown')
  return pick('patrol.ai.status', a.status)
})
function findingRiskText(risk) { return pick('patrol.ai.findingRisk', risk || 'unknown') }
function findingRiskType(risk) {
  if (risk === 'high') return 'danger'
  if (risk === 'medium') return 'warning'
  return 'info'
}
</script>

<style scoped>
.ai-summary { font-size: 14px; font-weight: 600; line-height: 1.7; margin: 4px 0 8px; }
.ai-behavior { font-size: 13px; line-height: 1.7; color: var(--el-text-color-regular); margin-bottom: 8px; }
.ai-behavior-label { color: var(--el-text-color-secondary); }
.ai-findings { display: flex; flex-direction: column; gap: 6px; margin-bottom: 8px; }
.ai-finding { display: flex; align-items: baseline; flex-wrap: wrap; gap: 6px 8px; font-size: 13px; line-height: 1.6; padding: 6px 8px; border-radius: 6px; background: var(--el-fill-color-light); }
.ai-cand { font-size: 12px; color: var(--el-text-color-regular); }
.ai-finding-label { font-weight: 600; }
.ai-finding-reason { color: var(--el-text-color-regular); }
.ai-advice { margin: 4px 0 0; padding-left: 18px; font-size: 13px; line-height: 1.7; color: var(--el-text-color-regular); }
.ai-raw { font-size: 12px; line-height: 1.6; white-space: pre-wrap; word-break: break-word; background: var(--el-fill-color-light); border-radius: 6px; padding: 8px 10px; margin-bottom: 6px; }
.ai-hint { font-size: 12px; line-height: 1.6; margin-bottom: 0; }
</style>
