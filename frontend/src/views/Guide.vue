<template>
  <div class="guide">
    <el-card shadow="never" class="hero">
      <div class="hero-inner">
        <div class="hero-copy">
          <div class="hero-eyebrow">{{ t('guide.hero.eyebrow') }}</div>
          <div class="hero-title">{{ t('guide.hero.title') }}</div>
          <div class="hero-sub">{{ t('guide.hero.sub') }}</div>
        </div>
        <div class="hero-tags">
          <span class="hero-tag blue">{{ t('guide.hero.tagPatrol') }}</span>
          <span class="hero-tag purple">{{ t('guide.hero.tagHealth') }}</span>
          <span class="hero-tag green">{{ t('guide.hero.tagAi') }}</span>
        </div>
      </div>
    </el-card>

    <el-row :gutter="16" class="cards">
      <el-col :span="8">
        <el-card shadow="never" class="step-card ingest">
          <div class="step-head">
            <span class="step-no">1</span>
            <span class="step-title">{{ t('guide.card.ingest.title') }}</span>
          </div>
          <div class="step-desc">{{ t('guide.card.ingest.desc') }}</div>
          <div class="step-status" :class="{ ok: sourceCount > 0 }">
            {{ sourceCount > 0 ? t('guide.card.ingest.ready', { n: sourceCount }) : t('guide.card.ingest.todo') }}
          </div>
          <div class="step-actions">
            <el-button type="primary" size="small" plain @click="$router.push('/log-sources')">
              {{ t('guide.card.ingest.action') }}
            </el-button>
            <span class="step-links">
              <router-link to="/trace" class="step-link">{{ t('guide.card.ingest.linkTrace') }}</router-link>
            </span>
          </div>
        </el-card>
      </el-col>
      <el-col :span="8">
        <el-card shadow="never" class="step-card analysis">
          <div class="step-head">
            <span class="step-no">2</span>
            <span class="step-title">{{ t('guide.card.analysis.title') }}</span>
          </div>
          <div class="step-desc">{{ t('guide.card.analysis.desc') }}</div>
          <div class="step-status ok">{{ t('guide.card.analysis.ready') }}</div>
          <div class="step-actions">
            <el-button type="primary" size="small" plain @click="$router.push('/patrol')">
              {{ t('guide.card.analysis.action') }}
            </el-button>
            <span class="step-links">
              <router-link to="/inspections" class="step-link">{{ t('guide.card.analysis.linkHealth') }}</router-link>
              <router-link to="/chat" class="step-link">{{ t('guide.card.analysis.linkChat') }}</router-link>
            </span>
          </div>
        </el-card>
      </el-col>
      <el-col :span="8">
        <el-card shadow="never" class="step-card block">
          <div class="step-head">
            <span class="step-no">3</span>
            <span class="step-title">{{ t('guide.card.block.title') }}</span>
          </div>
          <div class="step-desc">{{ t('guide.card.block.desc') }}</div>
          <div class="step-status" :class="{ ok: deviceCount > 0 }">
            {{ deviceCount > 0 ? t('guide.card.block.ready', { n: deviceCount }) : t('guide.card.block.todo') }}
          </div>
          <div class="step-actions">
            <el-button type="primary" size="small" plain @click="$router.push('/devices')">
              {{ t('guide.card.block.action') }}
            </el-button>
            <span class="step-links">
              <router-link to="/policies" class="step-link">{{ t('guide.card.block.linkPolicy') }}</router-link>
              <router-link to="/blacklist-ip" class="step-link">{{ t('guide.card.block.linkBlacklist') }}</router-link>
            </span>
          </div>
        </el-card>
      </el-col>
    </el-row>

    <el-card shadow="never" class="flow">
      <template #header>
        <div class="card-head">
          <span class="card-title">{{ t('guide.flow.title') }}</span>
          <span class="card-hint">{{ t('guide.flow.hint') }}</span>
        </div>
      </template>
      <div class="flow-track">
        <div class="flow-node source">
          <div class="flow-node-title">{{ t('guide.flow.graylog') }}</div>
          <div class="flow-node-sub">{{ t('guide.flow.graylogSub') }}</div>
        </div>
        <div class="flow-arrow" aria-hidden="true">→</div>
        <div class="flow-node ai">
          <div class="flow-node-title">{{ t('guide.flow.ai') }}</div>
          <div class="flow-node-sub">{{ t('guide.flow.aiSub') }}</div>
        </div>
        <div class="flow-arrow" aria-hidden="true">→</div>
        <div class="flow-node block">
          <div class="flow-node-title">{{ t('guide.flow.blacklist') }}</div>
          <div class="flow-node-sub">{{ t('guide.flow.blacklistSub') }}</div>
        </div>
        <div class="flow-arrow" aria-hidden="true">→</div>
        <div class="flow-node device">
          <div class="flow-node-title">{{ t('guide.flow.device') }}</div>
          <div class="flow-node-sub">{{ t('guide.flow.deviceSub') }}</div>
        </div>
      </div>
      <div class="flow-note">{{ t('guide.flow.pushNote') }}</div>
    </el-card>

    <el-card shadow="never" class="map-card">
      <template #header>
        <div class="card-head">
          <span class="card-title">{{ t('guide.map.title') }}</span>
          <span class="card-hint">{{ t('guide.map.hint') }}</span>
        </div>
      </template>
      <div class="map-grid">
        <div v-for="group in featureMap" :key="group.key" class="map-group">
          <div class="map-group-title">{{ t(`guide.map.groups.${group.key}`) }}</div>
          <div class="map-items">
            <router-link v-for="item in group.items" :key="item.to" :to="item.to" class="map-item">
              <span class="map-item-name">{{ t(`guide.map.items.${item.key}.name`) }}</span>
              <span class="map-item-desc">{{ t(`guide.map.items.${item.key}.desc`) }}</span>
            </router-link>
          </div>
        </div>
      </div>
    </el-card>

    <el-card shadow="never" class="checklist">
      <template #header>
        <div class="card-head">
          <span class="card-title">{{ t('guide.checklist.title') }}</span>
          <span class="card-hint">{{ t('guide.checklist.hint') }}</span>
        </div>
      </template>
      <div v-for="(item, i) in steps" :key="i" class="check-item">
        <span class="check-mark" :class="{ done: item.done }">{{ item.done ? '✓' : i + 1 }}</span>
        <span class="check-text" :class="{ done: item.done }">{{ item.text }}</span>
        <router-link :to="item.to" class="check-link">{{ t('guide.checklist.go') }} →</router-link>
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

const featureMap = [
  {
    key: 'ingest',
    items: [
      { key: 'logSources', to: '/log-sources' },
      { key: 'trace', to: '/trace' },
    ],
  },
  {
    key: 'analyze',
    items: [
      { key: 'patrol', to: '/patrol' },
      { key: 'inspections', to: '/inspections' },
      { key: 'dashboard', to: '/dashboard' },
      { key: 'lba', to: '/lba/login' },
      { key: 'edge', to: '/analysis/ips' },
      { key: 'threatDomains', to: '/threat-domains' },
      { key: 'chat', to: '/chat' },
      { key: 'aiGateway', to: '/ai' },
    ],
  },
  {
    key: 'block',
    items: [
      { key: 'blacklistIp', to: '/blacklist-ip' },
      { key: 'blacklistDomain', to: '/blacklist-domain' },
      { key: 'whitelistIp', to: '/whitelist-ip' },
      { key: 'devices', to: '/devices' },
      { key: 'policies', to: '/policies' },
      { key: 'tasks', to: '/tasks' },
    ],
  },
  {
    key: 'ops',
    items: [
      { key: 'alerts', to: '/alerts' },
      { key: 'audit', to: '/audit' },
      { key: 'plugins', to: '/plugins' },
      { key: 'system', to: '/system' },
    ],
  },
]

// 上手中第 1/3 步按真实配置状态打勾，其余是使用动作不追状态
const steps = computed(() => [
  { done: sourceCount.value > 0, text: t('guide.checklist.s1'), to: '/log-sources' },
  { done: false, text: t('guide.checklist.s2'), to: '/patrol' },
  { done: deviceCount.value > 0, text: t('guide.checklist.s3'), to: '/devices' },
  { done: false, text: t('guide.checklist.s4'), to: '/policies' },
  { done: false, text: t('guide.checklist.s5'), to: '/inspections' },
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
.guide { max-width: 1120px; }
.hero {
  background: linear-gradient(135deg, #f4f8ff 0%, #f7f5ff 100%);
  border: 1px solid #dbe6f6;
}
.hero-inner { display: flex; justify-content: space-between; gap: 20px; padding: 6px 4px; flex-wrap: wrap; }
.hero-copy { max-width: 720px; }
.hero-eyebrow { font-size: 12px; letter-spacing: .08em; color: #4b6b9a; margin-bottom: 6px; }
.hero-title { font-size: 21px; font-weight: 600; color: #12365f; }
.hero-sub { font-size: 13px; color: #5a6472; margin-top: 8px; line-height: 1.7; }
.hero-tags { display: flex; flex-direction: column; gap: 8px; align-items: flex-start; justify-content: center; }
.hero-tag { font-size: 12px; padding: 4px 10px; border-radius: 999px; border: 1px solid transparent; white-space: nowrap; }
.hero-tag.blue { background: #e8f1fd; border-color: #c5daf6; color: #1c4f8a; }
.hero-tag.purple { background: #f0eefc; border-color: #d6d0f3; color: #463a8a; }
.hero-tag.green { background: #eaf5ea; border-color: #c6e3c6; color: #2f6b3a; }

.cards { margin-top: 16px; }
.step-card { height: 100%; border-top: 3px solid #4c8fdc; }
.step-card.analysis { border-top-color: #7c6fd8; }
.step-card.block { border-top-color: #d9706e; }
.step-head { display: flex; align-items: center; gap: 8px; }
.step-no { display: inline-flex; width: 22px; height: 22px; border-radius: 50%; background: #e8f1fd; color: #1c5fa8; align-items: center; justify-content: center; font-size: 12px; font-weight: 600; flex: none; }
.step-card.analysis .step-no { background: #f0eefc; color: #5343a6; }
.step-card.block .step-no { background: #fceceb; color: #a23c39; }
.step-title { font-size: 15px; font-weight: 600; }
.step-desc { font-size: 12px; color: var(--el-text-color-secondary); margin: 8px 0; line-height: 1.7; min-height: 66px; }
.step-status { font-size: 12px; margin-bottom: 12px; color: #b27318; }
.step-status.ok { color: #3b7a3f; }
.step-actions { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }
.step-links { display: inline-flex; gap: 10px; flex-wrap: wrap; }
.step-link { font-size: 12px; color: var(--el-color-primary); text-decoration: none; }
.step-link:hover { text-decoration: underline; }

.flow { margin-top: 16px; }
.card-head { display: flex; align-items: baseline; gap: 10px; flex-wrap: wrap; }
.card-title { font-size: 14px; font-weight: 600; }
.card-hint { font-size: 12px; color: var(--el-text-color-secondary); }
.flow-track { display: flex; align-items: stretch; gap: 8px; }
.flow-node { flex: 1; min-width: 0; border-radius: 8px; padding: 12px 14px; border: 1px solid transparent; }
.flow-node-title { font-size: 13px; font-weight: 600; }
.flow-node-sub { font-size: 12px; opacity: .82; margin-top: 4px; line-height: 1.5; }
.flow-node.source { background: #eaf3fd; border-color: #c9dff7; color: #174a80; }
.flow-node.ai { background: #f1eefc; border-color: #d9d1f4; color: #423583; }
.flow-node.block { background: #fdf3e3; border-color: #f1ddb8; color: #7a4a08; }
.flow-node.device { background: #fceceb; border-color: #f2c9c6; color: #8f2f2c; }
.flow-arrow { display: flex; align-items: center; color: #9db4d3; font-size: 16px; flex: none; }
.flow-note { margin-top: 10px; font-size: 12px; color: var(--el-text-color-secondary); }

.map-card { margin-top: 16px; }
.map-grid { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 16px; }
.map-group { border: 1px solid var(--el-border-color-lighter); border-radius: 8px; padding: 12px 14px; }
.map-group-title { font-size: 13px; font-weight: 600; margin-bottom: 8px; color: var(--el-text-color-primary); }
.map-items { display: grid; grid-template-columns: repeat(auto-fit, minmax(190px, 1fr)); gap: 6px; }
.map-item { display: flex; flex-direction: column; gap: 2px; padding: 7px 9px; border-radius: 6px; text-decoration: none; color: inherit; background: var(--el-fill-color-lighter); transition: background-color .15s; }
.map-item:hover { background: var(--el-color-primary-light-9); }
.map-item-name { font-size: 13px; font-weight: 500; color: var(--el-color-primary); }
.map-item-desc { font-size: 11px; color: var(--el-text-color-secondary); line-height: 1.5; }

.checklist { margin-top: 16px; }
.check-item { display: flex; align-items: center; gap: 10px; padding: 7px 0; font-size: 13px; color: var(--el-text-color-primary); }
.check-item + .check-item { border-top: 1px dashed var(--el-border-color-lighter); }
.check-text { flex: 1; line-height: 1.6; }
.check-text.done { color: var(--el-text-color-secondary); }
.check-mark { display: inline-flex; width: 22px; height: 22px; border-radius: 50%; border: 1px solid var(--el-border-color); color: var(--el-text-color-secondary); align-items: center; justify-content: center; font-size: 12px; flex: none; }
.check-mark.done { background: #eaf3de; border-color: #97c459; color: #3b6d11; }
.check-link { font-size: 12px; color: var(--el-color-primary); text-decoration: none; white-space: nowrap; }
.check-link:hover { text-decoration: underline; }

@media (max-width: 900px) {
  .map-grid { grid-template-columns: 1fr; }
  .flow-track { flex-direction: column; }
  .flow-arrow { transform: rotate(90deg); justify-content: center; }
}
</style>
