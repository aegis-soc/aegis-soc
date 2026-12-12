<template>
  <div class="ev">
    <div v-for="rule in rules || []" :key="rule.key" class="ev-item">
      <div class="ev-head">
        <el-tag size="small" :type="(typeMap || {})[rule.key] || 'info'" effect="plain">
          {{ rule.name }}
        </el-tag>
        <span v-if="rule.count" class="ev-count">×{{ rule.count }}</span>
        <span v-if="rule.threshold" class="ev-threshold">{{ rule.threshold }}</span>
      </div>
      <div v-if="rule.desc" class="ev-desc">{{ rule.desc }}</div>
      <ul v-if="(rule.evidence || []).length" class="ev-list">
        <li v-for="(item, i) in rule.evidence" :key="i">{{ item }}</li>
      </ul>
      <div v-else class="ev-none">{{ t('patrol.evidence.none') }}</div>
    </div>
    <div v-if="!(rules || []).length" class="ev-none">{{ t('patrol.evidence.empty') }}</div>
  </div>
</template>

<script setup>
import { useI18n } from 'vue-i18n'

defineProps({
  rules: { type: Array, default: () => [] },
  typeMap: { type: Object, default: () => ({}) },
})

const { t } = useI18n()
</script>

<style scoped>
.ev { padding: 4px 8px 8px 8px; }
.ev-item { padding: 6px 0; border-bottom: 1px dashed var(--el-border-color-lighter); }
.ev-item:last-child { border-bottom: none; }
.ev-head { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.ev-count { font-size: 12px; color: var(--el-text-color-regular); }
.ev-threshold { font-size: 12px; color: var(--el-text-color-secondary); }
.ev-desc { font-size: 12px; color: var(--el-text-color-secondary); margin-top: 3px; }
.ev-list { margin: 4px 0 0; padding-left: 18px; }
.ev-list li { font-size: 12px; color: var(--el-text-color-regular); line-height: 1.7; word-break: break-all; }
.ev-none { font-size: 12px; color: var(--el-text-color-placeholder); margin-top: 4px; }
</style>
