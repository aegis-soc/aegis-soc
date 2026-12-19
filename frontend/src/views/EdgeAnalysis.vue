<template>
  <div v-loading="loading">
    <div class="top-bar">
      <div>
        <div class="page-title">{{ meta.label }}</div>
        <div class="sub">{{ t('edge.desc') }}</div>
      </div>
      <div class="top-actions">
        <el-radio-group v-model="range" @change="load(false)">
          <el-radio-button v-for="r in LBA_RANGES" :key="r" :value="r">
            {{ t('lba.range.' + r) }}
          </el-radio-button>
        </el-radio-group>
        <el-button type="primary" :icon="Refresh" :loading="loading" @click="load(true)">
          {{ t('lba.report.refresh') }}
        </el-button>
      </div>
    </div>

    <el-alert v-if="overview.source === 'store_empty'" type="info" :closable="false" show-icon
      :title="t('edge.storeEmpty')" style="margin-bottom: 16px" />

    <div class="window-desc" v-if="overview.window_desc">
      {{ t('edge.windowDesc', {
        start: overview.window_desc.window_start, end: overview.window_desc.window_end,
        rows: overview.window_desc.rows, src: t('lba.source.' + overview.source) }) }}
    </div>

    <el-row :gutter="12">
      <el-col :span="8" v-for="card in kpiCards" :key="card.key">
        <el-card shadow="never" class="kpi-card">
          <div class="kpi-num" :class="card.tone">{{ card.value }}</div>
          <div class="kpi-label">{{ card.label }}</div>
          <div v-if="card.hint" class="kpi-hint">{{ card.hint }}</div>
        </el-card>
      </el-col>
    </el-row>

    <el-row :gutter="12" style="margin-top: 12px">
      <el-col :span="10">
        <el-card shadow="never">
          <template #header><span>{{ t('edge.actionChart') }}</span></template>
          <div ref="actionChartEl" class="chart-box"></div>
          <el-empty v-if="!actionData.length" :description="t('lba.report.noData')" />
        </el-card>
      </el-col>
      <el-col :span="14">
        <el-card shadow="never">
          <template #header><span>{{ t('edge.trendChart') }}</span></template>
          <div ref="trendChartEl" class="chart-box"></div>
          <el-empty v-if="!trendData.length" :description="t('lba.report.noData')" />
        </el-card>
      </el-col>
    </el-row>

    <el-card shadow="never" style="margin-top: 12px">
      <template #header>
        <div class="card-head">
          <span>{{ t('edge.topIpTitle') }}</span>
          <span class="dim">{{ t('edge.topIpHint') }}</span>
        </div>
      </template>
      <el-table :data="overview.top_ips || []" size="small" v-loading="listLoading">
        <el-table-column :label="t('edge.col.ip')" prop="ip" min-width="170" />
        <el-table-column :label="t('edge.col.count')" prop="count" width="100" sortable />
        <el-table-column :label="t('edge.col.dst')" min-width="200">
          <template #default="{ row }">
            <template v-if="row.dst_ips && row.dst_ips.length">
              <el-tag v-for="d in row.dst_ips" :key="d.ip" size="small" type="info"
                effect="plain" class="cell-tag">
                {{ d.ip }}<span v-if="row.dst_ips.length > 1" class="dim"> ×{{ d.count }}</span>
              </el-tag>
            </template>
            <span v-else class="dim">{{ t('edge.noDetail') }}</span>
          </template>
        </el-table-column>
        <el-table-column :label="t('edge.col.dstDomain')" min-width="180">
          <template #default="{ row }">
            <template v-if="row.dst_domains && row.dst_domains.length">
              <el-tag v-for="d in row.dst_domains" :key="d.domain" size="small" type="info"
                effect="plain" class="cell-tag">
                {{ d.domain }}<span v-if="row.dst_domains.length > 1" class="dim"> ×{{ d.count }}</span>
              </el-tag>
            </template>
            <span v-else class="dim">{{ t('edge.noDetail') }}</span>
          </template>
        </el-table-column>
        <el-table-column :label="t('edge.col.action')" min-width="190">
          <template #default="{ row }">
            <template v-if="row.actions && Object.keys(row.actions).length">
              <el-tag v-for="(cnt, key) in row.actions" :key="key" size="small"
                :type="ACTION_TAG[key] || 'info'" class="cell-tag">
                {{ t('edge.act.' + key) }} {{ cnt }}
              </el-tag>
            </template>
            <span v-else class="dim">{{ t('edge.noDetail') }}</span>
          </template>
        </el-table-column>
        <el-table-column :label="t('edge.col.category')" min-width="190">
          <template #default="{ row }">
            <template v-if="row.categories && row.categories.length">
              <el-tag v-for="c in row.categories" :key="c.key" size="small"
                :type="CAT_TAG[c.key] || 'warning'" class="cell-tag"
                :title="ruleHint(row)">
                {{ t('edge.cat.' + c.key) }} {{ c.count }}
              </el-tag>
            </template>
            <span v-else class="dim">{{ t('edge.noDetail') }}</span>
          </template>
        </el-table-column>
        <el-table-column :label="t('edge.col.oper')" width="100">
          <template #default="{ row }">
            <el-button link type="danger" size="small" @click="blockIp(row.ip)">
              {{ t('edge.block') }}
            </el-button>
          </template>
        </el-table-column>
      </el-table>
      <div v-if="overview.proxy_ips && overview.proxy_ips.length" class="proxy-ips">
        <span class="proxy-title">{{ t('edge.proxyIpTitle') }}</span>
        <el-tag v-for="p in overview.proxy_ips" :key="p.ip" size="small" type="info" class="proxy-tag">
          {{ p.ip }} · {{ p.count }}
        </el-tag>
        <span class="dim">{{ t('edge.proxyIpHint') }}</span>
      </div>
    </el-card>

    <div class="collect" v-if="overview.collect">
      {{ t('edge.collectStatus', {
        status: overview.collect.last_status || '-',
        at: overview.collect.last_run_at || '-',
        rows: overview.collect.fetched_total }) }}
    </div>
  </div>
</template>

<script setup>
import * as echarts from 'echarts'
import { nextTick, onBeforeUnmount, onMounted, computed, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import { useRoute } from 'vue-router'
import { ElMessage, ElMessageBox } from 'element-plus'
import { Refresh } from '@element-plus/icons-vue'
import { api } from '../api'
import { LBA_RANGES } from '../api/lba'

const { t } = useI18n()
const route = useRoute()

// 兼容历史静态菜单用过的 /analysis/situ（态感），统一到规范 code nta
const source = computed(() => {
  const m = (route.params.module || 'ips').toLowerCase()
  return m === 'situ' ? 'nta' : m
})
const SOURCE_LABELS = { ips: 'menu.ipsAnalysis', waf: 'menu.wafAnalysis', nta: 'menu.situAnalysis' }
const meta = computed(() => ({ label: t(SOURCE_LABELS[source.value] || 'menu.edgeAnalysis') }))

const range = ref('24h')
const loading = ref(false)
const listLoading = ref(false)
const overview = ref({})

const kpiCards = computed(() => {
  const ov = overview.value
  const proxyCount = ov.proxy_ip_count ?? 0
  return [
    { key: 'req', value: ov.requests_total ?? '-', label: t('edge.kpi.requests') },
    { key: 'ip', value: ov.src_ip_count ?? '-', label: t('edge.kpi.srcIps'), tone: 'danger',
      // 事件总量含代理源，攻击源只算真实客户端——不同口径要明示，避免运营误读
      hint: proxyCount > 0 ? t('edge.kpi.srcIpsHint', { n: proxyCount }) : '' },
    { key: 'action', value: Object.keys(ov.action_breakdown || {}).length,
      label: t('edge.kpi.actions') },
  ]
})

const actionData = computed(() => toChartData(overview.value.action_breakdown))
const trendData = computed(() => (overview.value.trend || []).map((x) => ({ hour: x.hour, value: x.count })))

function toChartData(breakdown) {
  return Object.entries(breakdown || {}).map(([k, v]) => ({ key: k, name: k, value: v }))
}

// 动作标签配色：「已处置」用红/深红，「未处置」用橙，「判不出来」用灰。
// 橙色给「通过」是刻意的——攻击被放过去了才是要看的那一行，别被红色误导。
const ACTION_TAG = {
  banned: 'danger', blocked: 'danger', passed: 'warning',
  monitored: 'info', unknown: 'info',
}
// 分类配色：能直接导致失陷的用红，探测类用橙，归不进去的用灰
const CAT_TAG = {
  webshell: 'danger', c2: 'danger', sqli: 'danger', exploit: 'danger',
  bruteforce: 'warning', scan: 'warning', xss: 'warning', other: 'info',
}

// 规则名放悬停提示：分类是我们归的，规则名是设备的原话，两者对不上时能当场看出来
function ruleHint(row) {
  const rules = (row.rules || []).map((r) => `${r.name} ×${r.count}`)
  return rules.length ? rules.join('\n') : ''
}

const PIE_COLORS = ['#5470c6', '#91cc75', '#fac858', '#ee6666', '#73c0de', '#3ba272', '#fc8452']
let actionChart = null
let trendChart = null
const actionChartEl = ref(null)
const trendChartEl = ref(null)

function renderPie(el, instance, data) {
  if (!el || !data.length) { if (instance) instance.clear(); return instance }
  const chart = instance || echarts.init(el)
  chart.setOption({
    tooltip: { trigger: 'item', formatter: '{b}: {c} ({d}%)' },
    legend: { type: 'scroll', orient: 'vertical', right: 8, top: 'middle',
      textStyle: { color: '#606266', fontSize: 12 } },
    color: data.map((d, i) => PIE_COLORS[i % PIE_COLORS.length]),
    series: [{
      type: 'pie', radius: ['42%', '68%'], center: ['38%', '50%'],
      avoidLabelOverlap: true,
      itemStyle: { borderColor: '#fff', borderWidth: 2 },
      label: { show: false },
      emphasis: { label: { show: true, fontSize: 13, fontWeight: 'bold' } },
      data: data.map((d) => ({ name: d.name, value: d.value })),
    }],
  }, true)
  return chart
}

function renderTrend(el, instance, data) {
  if (!el || !data.length) { if (instance) instance.clear(); return instance }
  const chart = instance || echarts.init(el)
  chart.setOption({
    tooltip: { trigger: 'axis' },
    grid: { left: 48, right: 20, top: 24, bottom: 40 },
    xAxis: { type: 'category', data: data.map((d) => d.hour), axisLabel: { fontSize: 11, rotate: 30 } },
    yAxis: { type: 'value', minInterval: 1 },
    series: [{ type: 'bar', data: data.map((d) => d.value), itemStyle: { color: '#5470c6' } }],
  }, true)
  return chart
}

async function renderCharts() {
  await nextTick()
  actionChart = renderPie(actionChartEl.value, actionChart, actionData.value)
  trendChart = renderTrend(trendChartEl.value, trendChart, trendData.value)
}

async function load(refresh = false) {
  loading.value = true
  try {
    const data = await api.edgeOverview(source.value, range.value, refresh)
    overview.value = data || {}
    await renderCharts()
  } catch (e) {
    console.error('[edge] 取数失败:', e)
  } finally {
    loading.value = false
  }
}

async function blockIp(ip) {
  try {
    await ElMessageBox.confirm(t('edge.blockConfirm'), ip, { type: 'warning' })
    await api.addIocIp({ ioc_type: 'IP', ioc_value: ip,
      remark: t('edge.blockRemark', { source: meta.value.label }) })
    ElMessage.success(t('edge.blockDone'))
  } catch (e) { /* 取消或失败已提示 */ }
}

function onResize() {
  actionChart?.resize(); trendChart?.resize()
}

// /analysis/:module 是同一路由只换 params，组件实例会被复用、onMounted 不再触发。
// 必须显式监听 source 变化重新取数，否则从 IPS 切到 WAF 标题变了但数据还是上一个源的。
watch(source, () => { load(false) })
onMounted(load)
onMounted(() => window.addEventListener('resize', onResize))
onBeforeUnmount(() => {
  window.removeEventListener('resize', onResize)
  actionChart?.dispose(); trendChart?.dispose()
})
watch(() => overview.value, () => { renderCharts() })
</script>

<style scoped>
.cell-tag { margin: 0 4px 2px 0; }
.top-bar { display: flex; align-items: center; justify-content: space-between; margin-bottom: 16px; }
.page-title { font-size: 18px; font-weight: 600; }
.sub { font-size: 13px; color: #606266; margin-top: 6px; }
.top-actions { display: flex; align-items: center; gap: 12px; }
.kpi-card { text-align: center; }
/* 动作饼图与趋势图同排：两者高度一致，卡片底部才对齐 */
.chart-box { height: 260px; }
.window-desc { color: #909399; font-size: 12px; margin: 8px 4px 12px; }
.kpi-num { font-size: 28px; font-weight: 600; line-height: 1.3; }
.kpi-num.danger { color: #f56c6c; }
.kpi-label { color: #909399; font-size: 13px; margin-top: 4px; }
.kpi-hint { color: #e6a23c; font-size: 12px; margin-top: 4px; line-height: 1.3; }
.card-head { display: flex; justify-content: space-between; align-items: center; }
.dim { color: #909399; font-size: 12px; font-weight: 400; }
.collect { color: #909399; font-size: 12px; margin-top: 12px; }
.proxy-ips { margin-top: 12px; padding-top: 10px; border-top: 1px solid #ebeef5; display: flex; flex-wrap: wrap; gap: 8px; align-items: center; }
.proxy-title { font-size: 13px; color: #606266; }
.proxy-tag { margin-right: 2px; }
</style>
