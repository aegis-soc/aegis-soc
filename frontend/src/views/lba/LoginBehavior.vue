<template>
  <div>
    <el-alert v-if="LBA_MOCK" type="info" :closable="false" show-icon style="margin-bottom: 16px"
      :title="t('lba.anomaly.title')" description="演示数据（mock），非实际统计结果。接口契约见 docs/lba-api.md。" />

    <!-- 顶部：标题 + 更新按钮 + 时间范围标签 -->
    <div class="top-bar">
      <span class="page-title">{{ t('lba.report.title') }}</span>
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

    <!-- 总报表看板：静态展示，点更新或切标签才刷新 -->
    <div v-loading="loading" class="report-board">
      <el-row :gutter="16">
        <el-col v-for="card in kpiCards" :key="card.key" :span="6">
          <el-card shadow="never" class="kpi-card">
            <div class="kpi-num" :class="card.tone">{{ card.value }}</div>
            <div class="kpi-label">{{ card.label }}</div>
          </el-card>
        </el-col>
      </el-row>

      <el-row :gutter="16" style="margin-top: 16px">
        <el-col :span="12">
          <el-card shadow="never">
            <template #header><span>{{ t('lba.report.deviceChart') }}</span></template>
            <div ref="deviceChartEl" class="chart-box"></div>
            <el-empty v-if="!deviceChartData.length" :description="t('lba.report.noData')" :image-size="60" />
          </el-card>
        </el-col>
        <el-col :span="12">
          <el-card shadow="never">
            <template #header><span>{{ t('lba.report.countryChart') }}</span></template>
            <div ref="countryChartEl" class="chart-box"></div>
            <el-empty v-if="!countryChartData.length" :description="t('lba.report.noData')" :image-size="60" />
          </el-card>
        </el-col>
      </el-row>

      <div v-if="windowDesc.fetched !== undefined || windowDesc.source" class="window-desc">
        {{ t('lba.windowDesc', {
          start: windowDesc.window_start || '-', end: windowDesc.window_end || '-',
          n: windowDesc.fetched, first: windowDesc.data_first_seen || '-', last: windowDesc.data_last_seen || '-',
          src: sourceLabel }) }}
      </div>
      <el-alert v-if="windowDesc.source === 'store_empty' || windowDesc.source === 'store_error'"
        type="warning" :closable="false" show-icon style="margin-top: 8px"
        :title="t('lba.report.storeEmpty')" />
    </div>

    <!-- 异常行为明细列表 -->
    <el-card shadow="never" style="margin-top: 16px">
      <template #header>
        <div class="card-head">
          <span>{{ t('lba.anomaly.title') }} · {{ t('lba.range.' + range) }}</span>
          <el-select v-model="riskFilter" clearable :placeholder="t('lba.anomaly.filterRisk')" style="width: 160px" @change="loadList">
            <el-option v-for="lv in ['high', 'medium', 'low']" :key="lv" :value="lv" :label="riskLabel(lv)" />
          </el-select>
        </div>
      </template>

      <el-table :data="rows" v-loading="listLoading" @row-click="openDetail" row-class-name="clickable">
        <el-table-column :label="t('lba.anomaly.col.user')" prop="username" width="150" show-overflow-tooltip />
        <el-table-column :label="t('lba.anomaly.col.name')" min-width="110">
          <template #default="{ row }">{{ row.display_name || '-' }}</template>
        </el-table-column>
        <el-table-column :label="t('lba.anomaly.col.homeRegion')" min-width="130">
          <template #default="{ row }">
            <el-tag size="small" :type="homeRegionTag(row)" effect="plain">{{ row.home_region || '未知' }}</el-tag>
            <el-tooltip v-if="row.home_region_mixed" :content="t('lba.anomaly.homeRegionMixedTip')" placement="top">
              <el-tag size="small" type="warning" effect="dark" style="margin-left: 4px">!</el-tag>
            </el-tooltip>
          </template>
        </el-table-column>
        <el-table-column :label="t('lba.anomaly.col.device')" min-width="200">
          <template #default="{ row }">
            <span>{{ t('lba.anomaly.devices', { n: row.device_count }) }}</span>
            <el-tag v-for="tp in row.device_types" :key="tp" size="small" style="margin-left: 6px" type="info">
              {{ pick('lba.detail.deviceClassValue', tp) }}
            </el-tag>
          </template>
        </el-table-column>
        <el-table-column :label="t('lba.anomaly.col.ipChange')" min-width="180">
          <template #default="{ row }">
            <span v-if="!row.ip_count_7d" class="internal-only">{{ t('lba.anomaly.internalOnly') }}</span>
            <span v-else>{{ t('lba.anomaly.ipChange', { n: row.ip_count_7d, m: row.country_count_7d }) }}</span>
          </template>
        </el-table-column>
        <el-table-column :label="t('lba.anomaly.col.risk')" width="100">
          <template #default="{ row }"><el-tag :type="riskTag(row.risk)">{{ riskLabel(row.risk) }}</el-tag></template>
        </el-table-column>
        <el-table-column :label="t('lba.anomaly.col.pending')" prop="pending_events" width="110" />
        <el-table-column :label="t('lba.anomaly.col.lastActive')" prop="last_active" width="180" />
        <el-table-column :label="t('lba.anomaly.col.action')" width="110">
          <template #default="{ row }">
            <el-button link type="primary" @click.stop="openDetail(row)">{{ t('lba.anomaly.viewDetail') }}</el-button>
          </template>
        </el-table-column>
      </el-table>
    </el-card>
  </div>
</template>

<script setup>
import { computed, nextTick, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import { useRouter } from 'vue-router'
import { useI18n } from 'vue-i18n'
import { Refresh } from '@element-plus/icons-vue'
import * as echarts from 'echarts'
import { LBA_MOCK, LBA_RANGES, lbaApi } from '../../api/lba'

const { t, te } = useI18n()
const router = useRouter()

const overview = ref({})
const rows = ref([])
const loading = ref(false)
const listLoading = ref(false)
const riskFilter = ref('')
const range = ref('24h')          // 进入页面默认 24h 总报表（store-only，秒开）

const deviceChartEl = ref(null)
const countryChartEl = ref(null)
let deviceChart = null
let countryChart = null

const windowDesc = computed(() => overview.value.window_desc || {})
const sourceLabel = computed(() => {
  const s = windowDesc.value.source
  if (s === 'store') return t('lba.source.store')
  if (s === 'store_empty' || s === 'store_error') return t('lba.source.storePending')
  return t('lba.source.live')
})

// 客户端分布（判定树：飞书移动/飞书PC/移动/PC…），窗口内设备数
const clientBreakdown = computed(() => {
  const cb = overview.value.client_breakdown || {}
  const order = ['feishu_mobile', 'feishu_pc', 'mobile', 'pc', 'feishu', 'tablet', 'unknown']
  return order.filter((k) => cb[k]).map((k) => ({
    type: k, count: cb[k], label: pick('lba.detail.deviceClassValue', k),
  }))
})

// 国家/地区分布（按 AI 预判常住地统计用户数，后端 overview.country_breakdown）
const countryChartData = computed(() => {
  const cb = overview.value.country_breakdown || {}
  return Object.entries(cb).map(([name, value]) => ({ name, value, key: name }))
})
const deviceChartData = computed(() => clientBreakdown.value.map((c) => ({
  name: c.label, value: c.count, key: c.type })))

const pick = (ns, v) => (v ? (te(`${ns}.${v}`) ? t(`${ns}.${v}`) : v) : '-')
const riskLabel = (v) => pick('enums.risk', v)
const riskTag = (v) => ({ high: 'danger', medium: 'warning', low: 'success' }[v] || 'info')
const homeRegionTag = (row) => {
  if (!row.home_region || row.home_region === '未知') return 'info'
  if (row.home_region === '内网') return 'info'
  return row.home_region_mixed ? 'warning' : 'success'
}

const kpiCards = computed(() => {
  const suffix = range.value ? `（${t('lba.range.' + range.value)}）` : ''
  return [
    { key: 'active', value: overview.value.active_users ?? '-', label: t('lba.kpi.activeUsers') + suffix, tone: '' },
    { key: 'devices', value: overview.value.devices_total ?? '-', label: t('lba.kpi.devices') + suffix, tone: '' },
    { key: 'pending', value: overview.value.pending_anomaly_users ?? '-', label: t('lba.kpi.pendingUsers') + suffix, tone: 'warn' },
    { key: 'high', value: overview.value.high_risk_users ?? '-', label: t('lba.kpi.highRiskUsers') + suffix, tone: 'danger' },
  ]
})

const PIE_COLORS = ['#5470c6', '#91cc75', '#fac858', '#ee6666', '#73c0de', '#3ba272', '#fc8452']
// 内网固定灰色、中国红色（中国区用暖色便于一眼识别），其余按调色板
const countryColor = (name, i) => {
  if (name === '内网') return '#909399'
  if (name === '中国') return '#ee6666'
  return PIE_COLORS[i % PIE_COLORS.length]
}

function renderChart(el, instance, data, colorOf) {
  if (!el || !data.length) { if (instance) instance.clear(); return }
  const chart = instance || echarts.init(el)
  chart.setOption({
    tooltip: { trigger: 'item', formatter: '{b}: {c} ({d}%)' },
    legend: { type: 'scroll', orient: 'vertical', right: 8, top: 'middle',
              textStyle: { color: '#606266', fontSize: 12 } },
    color: data.map((d, i) => (colorOf ? colorOf(d.key, i) : PIE_COLORS[i % PIE_COLORS.length])),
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

async function renderCharts() {
  await nextTick()
  deviceChart = renderChart(deviceChartEl.value, deviceChart,
                            deviceChartData.value, (_k, i) => PIE_COLORS[i % PIE_COLORS.length])
  countryChart = renderChart(countryChartEl.value, countryChart,
                             countryChartData.value, countryColor)
}

// refresh=true 仅跳过后端缓存重读本地预聚合，全程不打 Graylog——
// 「更新」按钮专用；首次进入/切标签走缓存（秒开）。
async function load(refresh = false) {
  if (!range.value) return
  loading.value = true
  try {
    const ov = await lbaApi.loginOverview(range.value, refresh)
    overview.value = ov
    await renderCharts()
    await loadList(refresh)
  } catch (e) {
    console.error('[lba] 取数失败:', e) /* axios 错误拦截器已提示 */
  } finally {
    loading.value = false
  }
}

async function loadList(refresh = false) {
  listLoading.value = true
  try {
    const list = await lbaApi.anomalyUsers({
      range: range.value, risk_level: riskFilter.value || undefined,
      page: 1, page_size: 20, refresh })
    rows.value = list.items
  } catch (e) {
    console.error('[lba] 列表取数失败:', e)
  } finally {
    listLoading.value = false
  }
}

function openDetail(row) {
  router.push({ path: `/lba/user/${encodeURIComponent(row.username)}`,
                query: range.value ? { range: range.value } : {} })
}

function onResize() {
  deviceChart?.resize()
  countryChart?.resize()
}

onMounted(() => {
  load()
  window.addEventListener('resize', onResize)
})
onBeforeUnmount(() => {
  window.removeEventListener('resize', onResize)
  deviceChart?.dispose()
  countryChart?.dispose()
})
watch(() => overview.value, () => { renderCharts() })
</script>

<style scoped>
.top-bar { display: flex; align-items: center; justify-content: space-between; margin-bottom: 16px; }
.page-title { font-size: 18px; font-weight: 600; }
.top-actions { display: flex; align-items: center; gap: 12px; }
.kpi-card { text-align: center; }
.chart-box { height: 260px; }
.window-desc { color: #909399; font-size: 12px; margin: 8px 4px 0; }
.kpi-num { font-size: 28px; font-weight: 600; line-height: 1.3; }
.kpi-num.warn { color: #e6a23c; }
.kpi-num.danger { color: #f56c6c; }
.kpi-label { color: #909399; font-size: 13px; margin-top: 4px; }
.card-head { display: flex; justify-content: space-between; align-items: center; }
:deep(.clickable) { cursor: pointer; }
.internal-only { color: var(--el-text-color-secondary); }
</style>
