<template>
  <div class="edge">
    <el-card shadow="never">
      <div class="head">
        <div class="badge">{{ t('guide.edge.building') }}</div>
        <div class="title">{{ t(meta.titleKey) }}</div>
        <div class="sub">{{ t(meta.descKey) }}</div>
      </div>
      <el-descriptions :column="1" border class="info">
        <el-descriptions-item :label="t('guide.edge.source')">
          <span class="mono">{{ meta.source }}</span>
        </el-descriptions-item>
        <el-descriptions-item :label="t('guide.edge.plan')">
          <ul class="plan">
            <li v-for="(k, i) in meta.planKeys" :key="i">{{ t(k) }}</li>
          </ul>
        </el-descriptions-item>
        <el-descriptions-item :label="t('guide.edge.now')">{{ t('guide.edge.nowDesc') }}</el-descriptions-item>
      </el-descriptions>
      <div class="actions">
        <el-button type="primary" plain size="small" @click="$router.push('/log-sources')">
          {{ t('guide.edge.checkSource') }}
        </el-button>
        <el-button plain size="small" @click="$router.push('/patrol')">
          {{ t('guide.edge.toPatrol') }}
        </el-button>
      </div>
    </el-card>
  </div>
</template>

<script setup>
import { computed } from 'vue'
import { useI18n } from 'vue-i18n'
import { useRoute } from 'vue-router'

// 三个边界产品分析占位页共用本组件，路由 /analysis/:module 以 props 传入
// 模块定位与规划能力先静态写死，实装时替换为各自的分析视图
const CONFIG = {
  ips: {
    titleKey: 'guide.edge.ips.title',
    descKey: 'guide.edge.ips.desc',
    source: 'Graylog · IPS 告警流',
    planKeys: ['guide.edge.ips.p1', 'guide.edge.ips.p2', 'guide.edge.ips.p3'],
  },
  waf: {
    titleKey: 'guide.edge.waf.title',
    descKey: 'guide.edge.waf.desc',
    source: 'Graylog · WAF 告警流',
    planKeys: ['guide.edge.waf.p1', 'guide.edge.waf.p2', 'guide.edge.waf.p3'],
  },
  situ: {
    titleKey: 'guide.edge.situ.title',
    descKey: 'guide.edge.situ.desc',
    source: 'Graylog · 态势感知告警流',
    planKeys: ['guide.edge.situ.p1', 'guide.edge.situ.p2', 'guide.edge.situ.p3'],
  },
}

const { t } = useI18n()
const route = useRoute()
const meta = computed(() => CONFIG[route.params.module] || CONFIG.ips)
</script>

<style scoped>
.edge { max-width: 860px; }
.head { padding: 8px 4px 4px; }
.badge { display: inline-block; font-size: 11px; color: #854f0b; background: #faeeda; border-radius: 4px; padding: 2px 8px; margin-bottom: 8px; }
.title { font-size: 18px; font-weight: 600; }
.sub { font-size: 13px; color: #606266; margin-top: 6px; line-height: 1.6; }
.info { margin-top: 16px; }
.plan { margin: 0; padding-left: 16px; line-height: 1.8; }
.mono { font-family: var(--el-font-family-mono, monospace); font-size: 12px; }
.actions { margin-top: 16px; }
</style>
