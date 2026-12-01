<template>
  <div class="guide">
    <el-card shadow="never" class="hero">
      <div class="hero-inner">
        <div class="hero-title">{{ t('guide.hero.title') }}</div>
        <div class="hero-sub">{{ t('guide.hero.sub') }}</div>
      </div>
    </el-card>

    <el-row :gutter="16" class="cards">
      <el-col :span="8">
        <el-card shadow="never" class="step-card ingest">
          <div class="step-no">1</div>
          <div class="step-title">{{ t('guide.card.ingest.title') }}</div>
          <div class="step-desc">{{ t('guide.card.ingest.desc') }}</div>
          <div class="step-status" :class="{ ok: sourceCount > 0 }">
            {{ sourceCount > 0 ? t('guide.card.ingest.ready', { n: sourceCount }) : t('guide.card.ingest.todo') }}
          </div>
          <el-button type="primary" size="small" plain @click="$router.push('/log-sources')">
            {{ t('guide.card.ingest.action') }}
          </el-button>
        </el-card>
      </el-col>
      <el-col :span="8">
        <el-card shadow="never" class="step-card analysis">
          <div class="step-no">2</div>
          <div class="step-title">{{ t('guide.card.analysis.title') }}</div>
          <div class="step-desc">{{ t('guide.card.analysis.desc') }}</div>
          <div class="step-status ok">{{ t('guide.card.analysis.ready') }}</div>
          <el-button type="primary" size="small" plain @click="$router.push('/lba/login')">
            {{ t('guide.card.analysis.action') }}
          </el-button>
        </el-card>
      </el-col>
      <el-col :span="8">
        <el-card shadow="never" class="step-card block">
          <div class="step-no">3</div>
          <div class="step-title">{{ t('guide.card.block.title') }}</div>
          <div class="step-desc">{{ t('guide.card.block.desc') }}</div>
          <div class="step-status" :class="{ ok: deviceCount > 0 }">
            {{ deviceCount > 0 ? t('guide.card.block.ready', { n: deviceCount }) : t('guide.card.block.todo') }}
          </div>
          <el-button type="primary" size="small" plain @click="$router.push('/devices')">
            {{ t('guide.card.block.action') }}
          </el-button>
        </el-card>
      </el-col>
    </el-row>

    <el-card shadow="never" class="flow">
      <template #header><span>{{ t('guide.flow.title') }}</span></template>
      <svg viewBox="0 0 640 120" width="100%" role="img">
        <defs>
          <marker id="garr" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
            <path d="M2 1L8 5L2 9" fill="none" stroke="#85B7EB" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"/>
          </marker>
        </defs>
        <rect x="20" y="40" width="130" height="40" rx="8" fill="#E6F1FB" stroke="#185FA5" stroke-width="0.5"/>
        <text x="85" y="60" text-anchor="middle" dominant-baseline="central" font-size="12" fill="#0C447C">{{ t('guide.flow.graylog') }}</text>
        <path d="M155 60 L205 60" fill="none" stroke="#85B7EB" stroke-width="1.5" marker-end="url(#garr)"/>
        <rect x="210" y="20" width="150" height="36" rx="8" fill="#EEEDFE" stroke="#534AB7" stroke-width="0.5"/>
        <text x="285" y="38" text-anchor="middle" dominant-baseline="central" font-size="12" fill="#3C3489">{{ t('guide.flow.userBehavior') }}</text>
        <rect x="210" y="64" width="150" height="36" rx="8" fill="#EEEDFE" stroke="#534AB7" stroke-width="0.5"/>
        <text x="285" y="82" text-anchor="middle" dominant-baseline="central" font-size="12" fill="#3C3489">{{ t('guide.flow.edge') }}</text>
        <path d="M365 60 L415 60" fill="none" stroke="#85B7EB" stroke-width="1.5" marker-end="url(#garr)"/>
        <rect x="420" y="40" width="90" height="40" rx="8" fill="#FAEEDA" stroke="#854F0B" stroke-width="0.5"/>
        <text x="465" y="60" text-anchor="middle" dominant-baseline="central" font-size="12" fill="#633806">{{ t('guide.flow.blacklist') }}</text>
        <path d="M515 60 L555 60" fill="none" stroke="#85B7EB" stroke-width="1.5" marker-end="url(#garr)"/>
        <rect x="560" y="40" width="60" height="40" rx="8" fill="#FCEBEB" stroke="#A32D2D" stroke-width="0.5"/>
        <text x="590" y="60" text-anchor="middle" dominant-baseline="central" font-size="12" fill="#791F1F">{{ t('guide.flow.device') }}</text>
        <text x="470" y="102" text-anchor="middle" font-size="11" fill="#8B97AB">{{ t('guide.flow.pushNote') }}</text>
      </svg>
    </el-card>

    <el-card shadow="never">
      <template #header><span>{{ t('guide.checklist.title') }}</span></template>
      <div v-for="(item, i) in steps" :key="i" class="check-item">
        <span class="check-mark" :class="{ done: item.done }">{{ item.done ? '✓' : i + 1 }}</span>
        <span :class="{ done: item.done }">{{ item.text }}</span>
      </div>
    </el-card>
  </div>
</template>

<script setup>
import { computed, onMounted, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import { api } from '../api'

const { t } = useI18n()
const sourceCount = ref(0)
const deviceCount = ref(0)
const patrolDone = ref(false)

// checklist 第 1/3 步按真实配置状态打勾，2/4 是使用动作不追状态
const steps = computed(() => [
  { done: sourceCount.value > 0, text: t('guide.checklist.s1') },
  { done: false, text: t('guide.checklist.s2') },
  { done: deviceCount.value > 0, text: t('guide.checklist.s3') },
  { done: false, text: t('guide.checklist.s4') },
])

onMounted(async () => {
  try {
    const res = await api.logSources()
    sourceCount.value = (res?.items || []).length
  } catch (e) { /* 拦截器已提示 */ }
  try {
    const res = await api.devices({ page_size: 200 })
    deviceCount.value = (res?.items || []).length
  } catch (e) { /* 拦截器已提示 */ }
})
</script>

<style scoped>
.guide { max-width: 1100px; }
.hero { background: #f6f9fe; border: 1px solid #d9e6f7; }
.hero-inner { padding: 8px 4px; }
.hero-title { font-size: 20px; font-weight: 600; color: #0c447c; }
.hero-sub { font-size: 13px; color: #606266; margin-top: 6px; line-height: 1.6; }
.cards { margin-top: 16px; }
.step-card { min-height: 170px; border-top: 3px solid #378add; }
.step-card.analysis { border-top-color: #7f77dd; }
.step-card.block { border-top-color: #e24b4a; }
.step-no { display: inline-block; width: 24px; height: 24px; border-radius: 50%; background: #e6f1fb; color: #185fa5; text-align: center; line-height: 24px; font-size: 13px; font-weight: 600; margin-bottom: 8px; }
.step-card.analysis .step-no { background: #eeedfe; color: #534ab7; }
.step-card.block .step-no { background: #fcebeb; color: #a32d2d; }
.step-title { font-size: 15px; font-weight: 600; }
.step-desc { font-size: 12px; color: #909399; margin: 6px 0 8px; line-height: 1.6; }
.step-status { font-size: 12px; margin-bottom: 12px; color: #ba7517; }
.step-status.ok { color: #3b6d11; }
.flow { margin-top: 16px; }
.check-item { display: flex; align-items: center; gap: 10px; padding: 6px 0; font-size: 13px; color: #303133; }
.check-item .done { color: #909399; text-decoration: line-through; }
.check-mark { display: inline-flex; width: 22px; height: 22px; border-radius: 50%; border: 1px solid #dcdfe6; color: #909399; align-items: center; justify-content: center; font-size: 12px; flex: none; }
.check-mark.done { background: #eaf3de; border-color: #97c459; color: #3b6d11; }
</style>
