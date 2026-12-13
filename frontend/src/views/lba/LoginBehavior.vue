<template>
  <div>
    <el-alert v-if="LBA_MOCK" type="info" :closable="false" show-icon style="margin-bottom: 16px"
      :title="t('lba.anomaly.title')" description="演示数据（mock），非实际统计结果。接口契约见 docs/lba-api.md。" />

    <!-- 顶部：标题 + 更新按钮 + 时间范围标签 -->
    <div class="top-bar">
      <span class="page-title">{{ t('lba.report.title') }}</span>
      <div class="top-actions">
        <el-autocomplete
          v-model="searchText" :fetch-suggestions="doSearch" :trigger-on-focus="false"
          :placeholder="t('lba.search.placeholder')" clearable class="search-box"
          @select="onSearchSelect">
          <template #prefix><el-icon><Search /></el-icon></template>
          <template #default="{ item }">
            <div class="search-item">
              <span>{{ item.username }}</span>
              <span v-if="item.display_name" class="dim">{{ item.display_name }}</span>
              <span class="search-meta">{{ item.match_type === 'ip' ? t('lba.search.byIp') : t('lba.search.byName') }} · {{ item.last_active }}</span>
            </div>
          </template>
        </el-autocomplete>
        <el-radio-group v-model="range" @change="load(false)">
          <el-radio-button v-for="r in LBA_RANGES" :key="r" :value="r">
            {{ t('lba.range.' + r) }}
          </el-radio-button>
        </el-radio-group>
        <el-button :icon="Setting" @click="openWhitelist">{{ t('lba.whitelist.button') }}</el-button>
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
        <el-col :span="14">
          <el-card shadow="never">
            <template #header>
              <div class="card-head">
                <span>{{ t('lba.report.deviceChart') }}</span>
                <span class="dim tree-hint">{{ t('lba.report.deviceTreeHint') }}</span>
              </div>
            </template>
            <div class="device-split">
              <div class="device-pie">
                <div ref="deviceChartEl" class="chart-box"></div>
                <el-empty v-if="!deviceChartData.length" :description="t('lba.report.noData')" :image-size="60" />
              </div>
              <!-- 三层：终端（台数）→ 平台（台数）→ 入口（并集，仅解释怎么进来的） -->
              <div v-if="deviceTree.length" class="device-tree">
                <div v-for="node in deviceTree" :key="node.terminal" class="tree-group">
                  <div class="tree-head">
                    <el-tag size="small" :type="node.terminal === 'mobile' ? 'success' : 'info'">
                      {{ pick('lba.detail.deviceClassValue', node.terminal) }}
                    </el-tag>
                    <span class="tree-total">{{ t('lba.report.deviceUnits', { n: node.count }) }}</span>
                  </div>
                  <div v-for="p in node.platforms" :key="p.platform" class="tree-row">
                    <i class="tree-dot" :style="{ background: platformColor(p.platform) }"></i>
                    <span class="tree-name">{{ pick('lba.detail.platformValue', p.platform) }}</span>
                    <span class="tree-count">{{ p.count }}</span>
                    <span class="tree-bar"><i :style="{ width: barWidth(p.count, node.count) }"></i></span>
                    <span class="tree-channels">
                      <el-tag v-for="(cn, ch) in p.channels" :key="ch" size="small" effect="plain">
                        {{ pick('lba.detail.browserValue', ch) }} {{ cn }}
                      </el-tag>
                    </span>
                  </div>
                </div>
                <div class="tree-note">{{ t('lba.report.channelNote') }}</div>
              </div>
            </div>
            <!-- 能力上限：UA 不含硬件标识，同系统两台机器无法区分，必须写出来 -->
            <div class="device-limit">{{ t('lba.report.deviceLimit') }}</div>
          </el-card>
        </el-col>
        <el-col :span="10">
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
      <el-alert v-if="collectNotice" :type="collectNotice.type" :closable="false" show-icon
        style="margin-top: 8px" :title="collectNotice.text" />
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
        <el-table-column :label="t('lba.anomaly.col.risk')" width="120">
          <template #default="{ row }">
            <el-tag :type="riskTag(row.risk)">{{ riskLabel(row.risk) }}</el-tag>
            <el-tooltip v-if="row.whitelisted || (row.white_rules && row.white_rules.length)"
              :content="t('lba.whitelist.hitRules', { names: (row.white_rules || []).join('、') })"
              placement="top">
              <el-tag size="small" type="success" effect="plain" style="margin-left: 4px">{{ t('lba.whitelist.tag') }}</el-tag>
            </el-tooltip>
          </template>
        </el-table-column>
        <el-table-column :label="t('lba.anomaly.col.fails')" prop="fails" width="100" />
        <el-table-column :label="t('lba.anomaly.col.riskReason')" min-width="220">
          <template #default="{ row }">
            <el-tooltip v-if="(row.risk_reasons || []).length"
              :content="(row.risk_reasons || []).join('；')" placement="top" :show-after="200">
              <span class="risk-reason">{{ (row.risk_reasons || []).join('；') }}</span>
            </el-tooltip>
            <span v-else class="dim">-</span>
          </template>
        </el-table-column>
        <el-table-column :label="t('lba.anomaly.col.pending')" prop="pending_events" width="110" />
        <el-table-column :label="t('lba.anomaly.col.lastActive')" prop="last_active" width="180" />
        <el-table-column :label="t('lba.anomaly.col.action')" width="180">
          <template #default="{ row }">
            <el-button link type="primary" @click.stop="openDetail(row)">{{ t('lba.anomaly.viewDetail') }}</el-button>
            <el-button link type="success" @click.stop="quickWhitelist(row)">{{ t('lba.whitelist.button') }}</el-button>
          </template>
        </el-table-column>
      </el-table>
    </el-card>

    <!-- 加白规则弹窗 -->
    <el-dialog v-model="wlVisible" :title="t('lba.whitelist.title')" width="900px" destroy-on-close>
      <div class="wl-toolbar">
        <el-button type="primary" :icon="Plus" @click="openRuleDialog()">{{ t('lba.whitelist.add') }}</el-button>
        <el-button :icon="CircleCheck" @click="enableFeishuPreset">{{ t('lba.whitelist.presetFeishu') }}</el-button>
        <el-alert type="info" :closable="false" show-icon class="wl-alert"
          :title="t('lba.whitelist.tip')" />
      </div>
      <el-table :data="wlRules" v-loading="wlLoading" size="small" border>
        <el-table-column prop="name" :label="t('lba.whitelist.col.name')" min-width="150" show-overflow-tooltip />
        <el-table-column :label="t('lba.whitelist.col.match')" min-width="230">
          <template #default="{ row }">
            <span class="mono">{{ row.field }}</span>
            <span class="wl-op">{{ operatorLabel(row.operator) }}</span>
            <span class="mono">{{ row.value }}</span>
          </template>
        </el-table-column>
        <el-table-column prop="scope" :label="t('lba.whitelist.col.scope')" width="90">
          <template #default="{ row }">{{ scopeLabel(row.scope) }}</template>
        </el-table-column>
        <el-table-column :label="t('lba.whitelist.col.enabled')" width="90">
          <template #default="{ row }">
            <el-switch :model-value="!!row.enabled" @change="(v) => toggleRule(row, v)" />
          </template>
        </el-table-column>
        <el-table-column prop="remark" :label="t('lba.whitelist.col.remark')" min-width="150" show-overflow-tooltip />
        <el-table-column :label="t('lba.whitelist.col.action')" width="120" fixed="right">
          <template #default="{ row }">
            <el-button v-if="!row.builtin" link type="primary" @click="openRuleDialog(row)">{{ t('lba.whitelist.edit') }}</el-button>
            <el-popconfirm v-if="!row.builtin" :title="t('lba.whitelist.deleteConfirm')" @confirm="removeRule(row)">
              <template #reference><el-button link type="danger">{{ t('lba.whitelist.delete') }}</el-button></template>
            </el-popconfirm>
            <el-tag v-else size="small" type="info" effect="plain">{{ t('lba.whitelist.builtin') }}</el-tag>
          </template>
        </el-table-column>
      </el-table>

      <template #footer>
        <el-button @click="wlVisible = false">{{ t('common.action.close') }}</el-button>
      </template>
    </el-dialog>

    <!-- 新增/编辑规则 -->
    <el-dialog v-model="ruleVisible" :title="ruleForm.id ? t('lba.whitelist.edit') : t('lba.whitelist.add')"
      width="540px" destroy-on-close>
      <el-form :model="ruleForm" label-width="110px">
        <el-form-item :label="t('lba.whitelist.form.name')" required>
          <el-input v-model="ruleForm.name" maxlength="64" />
        </el-form-item>
        <el-form-item :label="t('lba.whitelist.form.field')" required>
          <el-select v-model="ruleForm.field" style="width: 100%">
            <el-option v-for="f in wlFields" :key="f" :value="f" :label="fieldLabel(f)" />
          </el-select>
        </el-form-item>
        <el-form-item :label="t('lba.whitelist.form.operator')" required>
          <el-select v-model="ruleForm.operator" style="width: 100%">
            <el-option v-for="op in wlOperators" :key="op" :value="op" :label="operatorLabel(op)" />
          </el-select>
        </el-form-item>
        <el-form-item :label="t('lba.whitelist.form.value')" required>
          <el-input v-model="ruleForm.value" :placeholder="t('lba.whitelist.form.valueHint')" />
        </el-form-item>
        <el-form-item :label="t('lba.whitelist.form.scope')">
          <el-select v-model="ruleForm.scope" style="width: 100%">
            <el-option v-for="s in wlScopes" :key="s" :value="s" :label="scopeLabel(s)" />
          </el-select>
        </el-form-item>
        <el-form-item :label="t('lba.whitelist.form.enabled')">
          <el-switch v-model="ruleForm.enabled" />
        </el-form-item>
        <el-form-item :label="t('common.label.remark')">
          <el-input v-model="ruleForm.remark" type="textarea" :rows="2" maxlength="255" />
        </el-form-item>
      </el-form>
      <template #footer>
        <el-button @click="ruleVisible = false">{{ t('common.action.cancel') }}</el-button>
        <el-button type="primary" :loading="ruleSaving" @click="saveRule">{{ t('common.action.submit') }}</el-button>
      </template>
    </el-dialog>
  </div>
</template>

<script setup>
import { computed, nextTick, onBeforeUnmount, onMounted, reactive, ref, watch } from 'vue'
import { useRouter } from 'vue-router'
import { useI18n } from 'vue-i18n'
import { ElMessage } from 'element-plus'
import { CircleCheck, Plus, Refresh, Search, Setting } from '@element-plus/icons-vue'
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
const searchText = ref('')

// ---------------------------------------------------------------- 用户搜索
async function doSearch(query, cb) {
  const q = (query || '').trim()
  if (q.length < 2) { cb([]); return }
  try {
    const list = await lbaApi.searchUsers(q, 20)
    cb((list || []).map((u) => ({ ...u, value: u.username })))
  } catch (e) {
    console.error('[lba] 搜索失败:', e)
    cb([])
  }
}

function onSearchSelect(item) {
  if (!item || !item.username) return
  router.push({ path: `/lba/user/${encodeURIComponent(item.username)}`,
                query: { range: range.value } })
  searchText.value = ''
}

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

// 采集判据：把「窗口 0 条」拆成「采集停了 / 上游没日志 / 拉到了没入表」。
// 这三种在页面上原本一模一样，值班员只会读成「最近没人登录」。
// 只做提示，不改数据——空窗口该怎么显示还是怎么显示。
const collectHint = computed(() => windowDesc.value.collect || {})
const collectNotice = computed(() => {
  const c = collectHint.value
  const verdict = c.verdict
  if (!verdict) return null
  const fetched = Number(windowDesc.value.fetched || 0)
  const last = c.last_run_at || '-'
  const empty = fetched === 0
  // 表格本身是空的（store_empty/store_error）时，上面已有黄条说明数据未生成，
  // 这里只在采集器真出问题时补充更具体的原因，避免两条提示叠着说同一件事
  const tableEmpty = ['store_empty', 'store_error'].includes(windowDesc.value.source)

  if (verdict === 'stale') {
    return { type: 'error', text: t('lba.collect.stale', { lag: c.lag_minutes ?? '?', last }) }
  }
  if (verdict === 'error') {
    return { type: 'error', text: t('lba.collect.error', { msg: c.last_message || '-' }) }
  }
  if (verdict === 'skipped') {
    return { type: 'warning', text: t('lba.collect.skipped', { msg: c.last_message || '-' }) }
  }
  if (verdict === 'anonymous_only') {
    // 拉到了、但全部没有身份字段：这是映射问题，不是解析问题，更不是没人登录
    return { type: 'error', text: t('lba.collect.anonymousOnly', {
      fetched: c.last_fetched || 0, anon: c.last_anonymous || 0,
    }) }
  }
  if (verdict === 'parse_lost') {
    return { type: 'error', text: t('lba.collect.parseLost', { fetched: c.last_fetched || 0 }) }
  }
  if (verdict === 'unconfigured') {
    return tableEmpty ? { type: 'warning', text: t('lba.collect.unconfigured') } : null
  }
  if (verdict === 'upstream_empty') {
    // 只有窗口真空了才说「这段没人登录」；24h 有数据时上一轮恰好 0 条不该打扰
    return empty && !tableEmpty
      ? { type: 'info', text: t('lba.collect.upstreamEmpty', { last }) }
      : null
  }
  // verdict=ok：采集正常，但仍可能该窗口确实没人登录——给一句中性说明
  if (empty && !tableEmpty) {
    return { type: 'info', text: t('lba.collect.noActivity', { last: c.data_last_seen || '-' }) }
  }
  return null
})

// 三层设备构成：终端 → 平台 → 入口（后端 overview.device_tree；
// 台账未回填时后端用候选集算同一结构，所以页面不需要分支）
const deviceTree = computed(() => overview.value.device_tree || [])
const barWidth = (count, total) => `${Math.max(4, Math.round((count / (total || 1)) * 100))}%`

// 饼图按平台汇总：右侧明细与它同色，颜色本身就是图例（窄卡里不再放 echarts 图例）
const PLATFORM_COLORS = {
  windows: '#5470c6', macos: '#91cc75', linux: '#fac858',
  android: '#ee6666', ios: '#73c0de', harmony: '#3ba272',
  other: '#909399', unknown: '#c0c4cc',
}
const platformColor = (key) => PLATFORM_COLORS[key] || '#c0c4cc'
const deviceChartData = computed(() => {
  const list = []
  for (const node of deviceTree.value) {
    for (const p of node.platforms) {
      list.push({
        name: pick('lba.detail.platformValue', p.platform),
        value: p.count, key: p.platform,
      })
    }
  }
  return list
})

// 国家/地区分布（按 AI 预判常住地统计用户数，后端 overview.country_breakdown）
const countryChartData = computed(() => {
  const cb = overview.value.country_breakdown || {}
  return Object.entries(cb).map(([name, value]) => ({ name, value, key: name }))
})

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
  // 台账未回填时后端回退候选集口径（device_scope=candidates），必须在卡上标出来，
  // 否则又是一个「6000 用户 / 300 设备」的误读
  const devicesLabel = overview.value.device_scope === 'candidates'
    ? `${t('lba.kpi.devices')}（${t('lba.kpi.devicesFallback')}）`
    : t('lba.kpi.devices')
  return [
    { key: 'active', value: overview.value.active_users ?? '-', label: t('lba.kpi.activeUsers') + suffix, tone: '' },
    { key: 'devices', value: overview.value.devices_total ?? '-', label: devicesLabel + suffix, tone: '' },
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

function renderChart(el, instance, data, colorOf, opts = {}) {
  if (!el || !data.length) { if (instance) instance.clear(); return }
  const chart = instance || echarts.init(el)
  chart.setOption({
    tooltip: { trigger: 'item', formatter: '{b}: {c} ({d}%)' },
    legend: opts.legend === false ? { show: false }
      : { type: 'scroll', orient: 'vertical', right: 8, top: 'middle',
          textStyle: { color: '#606266', fontSize: 12 } },
    color: data.map((d, i) => (colorOf ? colorOf(d.key, i) : PIE_COLORS[i % PIE_COLORS.length])),
    series: [{
      type: 'pie', radius: opts.radius || ['42%', '68%'], center: opts.center || ['38%', '50%'],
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
  deviceChart = renderChart(deviceChartEl.value, deviceChart, deviceChartData.value,
                            platformColor, { legend: false, center: ['50%', '50%'],
                                             radius: ['46%', '72%'] })
  countryChart = renderChart(countryChartEl.value, countryChart,
                             countryChartData.value, countryColor)
}

// refresh=true 仅跳过后端缓存重读本地预聚合，全程不打 Graylog——
// 「更新」按钮专用；首次进入/切标签走缓存（秒开）。
async function load(refresh = false) {
  if (!range.value) return
  loading.value = true
  try {
    // 概览与异常列表互不依赖——并发发出，首屏耗时取 max 而非 sum
    const [ov] = await Promise.all([
      lbaApi.loginOverview(range.value, refresh),
      loadList(refresh),
    ])
    overview.value = ov
    await renderCharts()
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

// ---------------------------------------------------------------- 加白规则
const wlVisible = ref(false)
const wlRules = ref([])
const wlLoading = ref(false)
const ruleVisible = ref(false)
const ruleSaving = ref(false)
const wlFields = ['ua_class', 'ua_raw', 'browser', 'browser_ver', 'username', 'managed',
                  'src_ip', 'country', 'city', 'isp', 'dst_domain', 'app_id', 'url']
const wlOperators = ['eq', 'in', 'contains', 'prefix', 'regex', 'cidr']
const wlScopes = ['device', 'ip', 'event']
const ruleForm = reactive({ id: null, name: '', field: 'ua_class', operator: 'in',
                            value: '', scope: 'device', enabled: true, remark: '', builtin: 0 })

const operatorLabel = (v) => pick('lba.whitelist.operator', v) || v
const scopeLabel = (v) => pick('lba.whitelist.scope', v) || v
const fieldLabel = (v) => pick('lba.whitelist.field', v) || v

async function loadWhitelist() {
  wlLoading.value = true
  try {
    wlRules.value = await lbaApi.whitelist()
  } catch (e) {
    console.error('[lba] 加白规则取数失败:', e)
  } finally {
    wlLoading.value = false
  }
}

function openWhitelist() {
  wlVisible.value = true
  loadWhitelist()
}

function openRuleDialog(row = null) {
  Object.assign(ruleForm, row ? {
    id: row.id, name: row.name, field: row.field, operator: row.operator,
    value: row.value, scope: row.scope, enabled: !!row.enabled,
    remark: row.remark || '', builtin: row.builtin || 0,
  } : {
    id: null, name: '', field: 'ua_class', operator: 'in', value: '',
    scope: 'device', enabled: true, remark: '', builtin: 0,
  })
  ruleVisible.value = true
}

// 异常列表行内快捷：预填「该用户账号」规则，打开表单让人工确认后保存
function quickWhitelist(row) {
  Object.assign(ruleForm, {
    id: null, name: `${row.display_name || row.username} · 账号加白`,
    field: 'username', operator: 'eq', value: row.username,
    scope: 'device', enabled: true, remark: '', builtin: 0,
  })
  ruleVisible.value = true
}

async function saveRule() {
  if (!ruleForm.name || !ruleForm.value) {
    ElMessage.warning(t('lba.whitelist.form.required'))
    return
  }
  ruleSaving.value = true
  try {
    const payload = { name: ruleForm.name, field: ruleForm.field, operator: ruleForm.operator,
                      value: ruleForm.value, scope: ruleForm.scope, enabled: ruleForm.enabled,
                      remark: ruleForm.remark || null }
    if (ruleForm.id) await lbaApi.whitelistUpdate(ruleForm.id, payload)
    else await lbaApi.whitelistCreate(payload)
    ElMessage.success(t('lba.whitelist.saved'))
    ruleVisible.value = false
    await loadWhitelist()
    await load(true)   // 后端写接口已清 lba:* 缓存，强制重读让口径立即刷新
  } catch (e) {
    console.error('[lba] 保存加白规则失败:', e)
  } finally {
    ruleSaving.value = false
  }
}

async function toggleRule(row, enabled) {
  try {
    await lbaApi.whitelistUpdate(row.id, { name: row.name, field: row.field,
      operator: row.operator, value: row.value, scope: row.scope,
      enabled: !!enabled, remark: row.remark || null })
    row.enabled = enabled ? 1 : 0
    await load(true)
  } catch (e) {
    console.error('[lba] 切换加白规则失败:', e)
  }
}

async function removeRule(row) {
  try {
    await lbaApi.whitelistDelete(row.id)
    await loadWhitelist()
    await load(true)
  } catch (e) {
    console.error('[lba] 删除加白规则失败:', e)
  }
}

async function enableFeishuPreset() {
  try {
    await lbaApi.presetFeishu()
    ElMessage.success(t('lba.whitelist.presetDone'))
    await loadWhitelist()
    await load(true)
  } catch (e) {
    console.error('[lba] 启用飞书预设失败:', e)
  }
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
.search-box { width: 240px; }
.search-item { display: flex; align-items: center; gap: 8px; }
.search-meta { margin-left: auto; color: var(--el-text-color-secondary); font-size: 12px; }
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
.wl-toolbar { display: flex; align-items: center; gap: 10px; margin-bottom: 12px; }
.wl-alert { flex: 1; padding: 4px 12px; }
.mono { font-family: var(--font-mono, monospace); font-size: 12px; }
.wl-op { color: var(--el-text-color-secondary); font-size: 12px; margin: 0 4px; }
.risk-reason { display: inline-block; max-width: 100%; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; vertical-align: middle; cursor: help; }

/* 三层设备构成：左侧一级饼图，右侧终端 → 平台 → 入口明细 */
.device-split { display: flex; align-items: stretch; gap: 12px; }
.device-pie { flex: 0 0 44%; min-width: 0; }
.device-pie .chart-box { height: 268px; }
.device-tree { flex: 1 1 auto; min-width: 0; max-height: 268px; overflow-y: auto; padding-right: 4px; }
.tree-hint { font-size: 12px; font-weight: normal; }
.device-limit { margin-top: 10px; padding-top: 8px; border-top: 1px dashed var(--el-border-color-lighter);
                font-size: 12px; line-height: 1.6; color: var(--el-text-color-secondary); }
.tree-group + .tree-group { margin-top: 10px; }
.tree-head { display: flex; align-items: center; gap: 8px; }
.tree-total { font-size: 12px; color: var(--el-text-color-secondary); }
.tree-row { display: grid; grid-template-columns: 8px 74px 32px 1fr; align-items: center; gap: 6px; padding: 3px 0 0 4px; }
.tree-dot { width: 8px; height: 8px; border-radius: 50%; display: inline-block; }
.tree-name { font-size: 12px; }
.tree-count { font-size: 12px; text-align: right; color: var(--el-text-color-primary); }
.tree-bar { height: 6px; background: var(--el-fill-color-light); border-radius: 3px; overflow: hidden; }
.tree-bar i { display: block; height: 100%; background: var(--el-color-primary); border-radius: 3px; }
.tree-channels { grid-column: 1 / -1; display: flex; flex-wrap: wrap; gap: 4px; margin: 2px 0 4px; }
.tree-note { font-size: 11px; color: var(--el-text-color-secondary); margin-top: 6px; line-height: 1.5; }
</style>
