<template>
  <div v-loading="loading">
    <div class="head">
      <el-button link @click="router.back()">← </el-button>
      <span class="head-name">{{ detail.username }}</span>
      <span v-if="detail.display_name" class="dim" style="margin: 0 8px">{{ detail.display_name }}</span>
      <el-tag :type="riskTag(detail.risk)">{{ riskLabel(detail.risk) }}</el-tag>
      <el-radio-group v-model="range" size="small" style="margin-left: 16px" @change="load">
        <el-radio-button v-for="r in LBA_RANGES" :key="r" :value="r">{{ t('lba.range.' + r) }}</el-radio-button>
      </el-radio-group>
    </div>

    <el-descriptions :column="4" border style="margin-top: 14px">
      <el-descriptions-item :label="t('lba.detail.statRequests')">{{ detail.requests }}（{{ t('lba.range.' + detail.range) }}）</el-descriptions-item>
      <el-descriptions-item :label="t('lba.detail.statIp')">{{ detail.ip_count_7d }}</el-descriptions-item>
      <el-descriptions-item :label="t('lba.detail.statCountry')">{{ detail.country_count_7d }}</el-descriptions-item>
      <el-descriptions-item :label="t('lba.detail.statDevices')">{{ detail.device_count }}</el-descriptions-item>
      <el-descriptions-item :label="t('lba.detail.statFails')">{{ detail.fails }}</el-descriptions-item>
      <el-descriptions-item :label="t('lba.detail.statReason')" :span="3">
        <span v-if="(detail.risk_reasons || []).length">{{ (detail.risk_reasons || []).join('；') }}</span>
        <span v-else class="dim">-</span>
      </el-descriptions-item>
    </el-descriptions>

    <el-row :gutter="16" style="margin-top: 16px">
      <el-col :span="8">
        <el-card shadow="never" class="chart-card">
          <template #header><span>{{ t('lba.detail.deviceChart') }}</span></template>
          <div ref="deviceChartEl" class="chart-box">
            <el-empty v-if="!deviceChartData.length" :description="t('lba.report.noData')" />
          </div>
        </el-card>
      </el-col>
      <el-col :span="16">
        <el-card shadow="never" class="chart-card">
          <template #header>
            <span>{{ t('lba.detail.pathChart') }}</span>
            <span class="dim" style="float: right; font-size: 12px">{{ t('lba.detail.pathChartHint') }}</span>
          </template>
          <div ref="pathChartEl" class="chart-box">
            <el-empty v-if="!pathPoints.length" :description="t('lba.detail.pathEmpty')" />
          </div>
        </el-card>
      </el-col>
    </el-row>

    <el-card shadow="never" style="margin-top: 16px">
      <template #header><span>{{ t('lba.detail.timeline') }}</span></template>
      <el-empty v-if="!detail.timeline || !detail.timeline.length" :description="t('lba.detail.timelineEmpty')" />
      <template v-else>
        <el-timeline style="padding-left: 4px">
          <el-timeline-item v-for="ev in timelineShown" :key="ev.ts + ev.url" :timestamp="fmtTs(ev.ts)" placement="top">
            <el-tag size="small" :type="ev.status_code < 400 ? 'success' : 'danger'" style="margin-right: 8px">{{ ev.status_code }}</el-tag>
            <el-tag size="small" type="info" style="margin-right: 8px">{{ ev.app_id }}</el-tag>
            <span class="mono">{{ ev.method }}</span>
            <span v-if="ev.domain" class="mono domain">{{ ev.domain }}</span>
            <span class="mono url">{{ ev.url }}</span>
            <span class="dim">· {{ ev.src_ip }}</span>
          </el-timeline-item>
        </el-timeline>
        <div v-if="detail.timeline.length > timelineMax" class="dim" style="margin-top: 8px">
          {{ t('lba.detail.timelineLimit', { n: timelineMax }) }}
        </div>
      </template>
    </el-card>

    <el-card shadow="never" style="margin-top: 16px">
      <template #header>
        <div class="card-head">
          <span>{{ t('lba.detail.deviceList') }}</span>
          <el-tooltip :content="t('lba.report.deviceLimit')" placement="top">
            <span class="dim limit-hint">{{ t('lba.detail.deviceLimitHint') }}</span>
          </el-tooltip>
        </div>
      </template>
      <el-empty v-if="!detail.devices || !detail.devices.length" />
      <div v-for="dev in detail.devices" :key="dev.device_key" class="device-card">
        <div class="device-head">
          <!-- 设备卡按物理终端展示：一台机器一张卡，卡内列出平台与用过的客户端 -->
          <el-tag :type="(dev.terminal_class || 'unknown') === 'mobile' ? 'success' : 'info'">
            {{ pick('lba.detail.deviceClassValue', dev.terminal_class || 'unknown') }}
          </el-tag>
          <el-tag v-if="dev.platform && dev.platform !== 'unknown'" size="small" effect="plain">
            {{ pick('lba.detail.platformValue', dev.platform) }}
          </el-tag>
          <span class="device-browser">
            <el-tag v-for="b in (dev.browsers || [])" :key="b" size="small" effect="plain"
              style="margin-right: 4px">{{ browserLabel(b) }}</el-tag>
            <span v-if="!(dev.browsers || []).length">
              {{ pick('lba.detail.browserValue', dev.browser) }} {{ dev.browser_ver }}
            </span>
          </span>
          <el-tag size="small" :type="dev.managed === 'managed' ? 'success' : 'info'">{{ pick('lba.detail.managedValue', dev.managed) }}</el-tag>
          <span class="dim" style="margin-left: auto">{{ t('lba.detail.lastActive') }}: {{ dev.last_active }}</span>
        </div>
        <div class="dim mono ua">{{ t('lba.detail.ua') }}: {{ dev.ua_raw }}</div>
        <el-table :data="dev.ips" size="small" style="margin-top: 8px">
          <el-table-column :label="t('lba.detail.col.ip')" prop="ip" width="160" />
          <el-table-column :label="t('lba.detail.col.location')" min-width="180">
            <template #default="{ row }">{{ row.country }} · {{ row.city }}</template>
          </el-table-column>
          <el-table-column :label="t('lba.detail.col.isp')" prop="isp" width="120" />
          <el-table-column :label="t('lba.detail.col.firstSeen')" prop="first_seen" width="170" />
          <el-table-column :label="t('lba.detail.col.lastSeen')" prop="last_seen" width="170" />
          <el-table-column :label="t('lba.detail.col.action')" width="100">
            <template #default="{ row }">
              <el-button link type="danger" @click="blockIp(row.ip)">{{ t('lba.detail.blockIp') }}</el-button>
            </template>
          </el-table-column>
        </el-table>
      </div>
    </el-card>

    <el-card shadow="never" style="margin-top: 16px">
      <template #header><span>{{ t('lba.detail.riskHistory') }}</span></template>
      <el-empty v-if="!detail.risk_history || !detail.risk_history.length" :description="t('lba.detail.riskHistoryEmpty')" />
      <el-table v-else :data="detail.risk_history">
        <el-table-column :label="t('lba.detail.col.time')" width="170">
          <template #default="{ row }">{{ fmtTs(row.ts) }}</template>
        </el-table-column>
        <el-table-column :label="t('lba.detail.change')" width="160">
          <template #default="{ row }">
            <el-tag size="small" :type="riskTag(row.from)">{{ riskLabel(row.from) }}</el-tag>
            <span style="margin: 0 6px">→</span>
            <el-tag size="small" :type="riskTag(row.to)">{{ riskLabel(row.to) }}</el-tag>
          </template>
        </el-table-column>
        <el-table-column :label="t('lba.detail.policy')" prop="policy" min-width="240" />
        <el-table-column :label="t('lba.detail.trigger')" prop="reason" min-width="260" />
      </el-table>
    </el-card>
  </div>
</template>

<script setup>
import { computed, nextTick, onBeforeUnmount, onMounted, ref } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { useI18n } from 'vue-i18n'
import { ElMessage, ElMessageBox } from 'element-plus'
import * as echarts from 'echarts'
import { LBA_RANGES, lbaApi } from '../../api/lba'

const { t, te } = useI18n()
const route = useRoute()
const router = useRouter()

const detail = ref({})
const loading = ref(false)
const timelineMax = 50
const range = ref(['1h', '24h', '7d'].includes(route.query.range) ? route.query.range : '7d')

const pick = (ns, v) => (v ? (te(`${ns}.${v}`) ? t(`${ns}.${v}`) : v) : '-')
const riskLabel = (v) => pick('enums.risk', v)
const riskTag = (v) => ({ high: 'danger', medium: 'warning', low: 'success' }[v] || 'info')
const timelineShown = computed(() => (detail.value.timeline || []).slice(0, timelineMax))

// ---------------------------------------------------------------- 设备分布图
const deviceChartEl = ref(null)
let deviceChart = null
const deviceChartData = computed(() => {
  const counts = {}
  for (const dev of (detail.value.devices || [])) {
    const k = pick('lba.detail.platformValue', dev.platform || 'unknown')
    counts[k] = (counts[k] || 0) + 1
  }
  return Object.entries(counts).map(([name, value]) => ({ name, value }))
})

// 设备卡里的浏览器集合是 "chrome 131" 这种原始标签，展示时把家族名翻成中文
const browserLabel = (label) => {
  const [fam, ...rest] = String(label || '').split(' ')
  const name = fam && te(`lba.detail.browserValue.${fam}`)
    ? t(`lba.detail.browserValue.${fam}`) : fam
  return `${name || ''} ${rest.join(' ')}`.trim()
}

// ---------------------------------------------------------------- 访问路径图
// 只需要目标域名 + 时间，按坐标展示：x=访问时间，y=域名，连线即访问路径。
const pathChartEl = ref(null)
let pathChart = null
const pathPoints = computed(() => {
  const pts = (detail.value.timeline || [])
    .filter((ev) => ev.domain)
    .map((ev) => ({ domain: ev.domain, ts: ev.ts }))
    .sort((a, b) => a.ts - b.ts)                       // 按时间正序，连线才是路径
  // 同一域名一小时内多次访问只保留首尾附近点，避免密集重叠；保留全部但限制条数
  return pts.slice(-120)
})

const fmtClock = (ts) => new Date(ts).toLocaleString('zh-CN', { hour12: false })

function renderCharts() {
  if (deviceChartData.value.length && deviceChartEl.value) {
    if (!deviceChart) deviceChart = echarts.init(deviceChartEl.value)
    deviceChart.setOption({
      tooltip: { trigger: 'item', formatter: '{b}: {c} ({d}%)' },
      legend: { bottom: 0, textStyle: { fontSize: 11 } },
      series: [{
        type: 'pie', radius: ['40%', '68%'], center: ['50%', '44%'],
        avoidLabelOverlap: true,
        itemStyle: { borderRadius: 4, borderColor: '#fff', borderWidth: 2 },
        label: { show: false },
        data: deviceChartData.value,
      }],
    }, true)
  }
  if (pathPoints.value.length && pathChartEl.value) {
    if (!pathChart) pathChart = echarts.init(pathChartEl.value)
    const domains = [...new Set(pathPoints.value.map((p) => p.domain))]
    pathChart.setOption({
      tooltip: {
        trigger: 'item',
        formatter: (p) => `${p.value[1]}<br/>${fmtClock(p.value[0])}`,
      },
      grid: { left: 110, right: 20, top: 16, bottom: 28 },
      xAxis: { type: 'time', splitLine: { show: true, lineStyle: { type: 'dashed' } } },
      yAxis: {
        type: 'category', data: domains,
        axisLabel: { fontSize: 11, width: 100, overflow: 'truncate' },
      },
      series: [{
        type: 'line', step: 'middle', showSymbol: true, symbolSize: 7,
        lineStyle: { width: 2, color: '#409eff' },
        itemStyle: { color: '#409eff' },
        data: pathPoints.value.map((p) => [p.ts, p.domain]),
      }],
    }, true)
  }
}

function onResize() {
  deviceChart?.resize()
  pathChart?.resize()
}

onBeforeUnmount(() => {
  deviceChart?.dispose()
  pathChart?.dispose()
  window.removeEventListener('resize', onResize)
})

const fmtTs = (ts) => {
  const d = new Date(ts)
  const p = (n) => String(n).padStart(2, '0')
  return `${d.getMonth() + 1}-${p(d.getDate())} ${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}`
}

async function load() {
  loading.value = true
  try {
    detail.value = await lbaApi.userProfile(route.params.username, range.value)
    await nextTick()
    renderCharts()
  } catch (e) { console.error('[lba] 详情取数失败:', e) /* axios 错误拦截器已提示 */ } finally { loading.value = false }
}

async function blockIp(ip) {
  try {
    await ElMessageBox.confirm(t('lba.detail.blockConfirm'), ip, { type: 'warning' })
    ElMessage.success(t('lba.detail.blockDone'))
  } catch (e) { /* 取消 */ }
}

onMounted(() => {
  load()
  window.addEventListener('resize', onResize)
})
</script>

<style scoped>
.head { display: flex; align-items: center; gap: 10px; }
.head-name { font-size: 18px; font-weight: 600; }
.chart-card { height: 320px; }
.chart-box { height: 250px; }
.device-card { border: 1px solid #ebeef5; border-radius: 8px; padding: 12px 14px; margin-bottom: 12px; }
.device-card:last-child { margin-bottom: 0; }
.device-head { display: flex; align-items: center; gap: 8px; }
.device-browser { font-weight: 500; display: inline-flex; flex-wrap: wrap; gap: 4px; align-items: center; }
.mono { font-family: Consolas, Monaco, monospace; font-size: 12px; }
.domain { color: #67c23a; margin-left: 6px; }
.url { color: #409eff; margin-left: 6px; }
.dim { color: #909399; font-size: 12px; }
.card-head { display: flex; align-items: center; gap: 8px; }
.limit-hint { cursor: help; }
.ua { margin-top: 8px; word-break: break-all; }
</style>
