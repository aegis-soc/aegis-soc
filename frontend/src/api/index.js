import axios from 'axios'
import { ElMessage } from 'element-plus'
import { logout, store } from '../store'
import { i18n } from '../i18n'

// 拦截器不在组件 setup 里，走 i18n.global（legacy:false 下响应式，切语言即时生效）
const t = (key) => i18n.global.t(key)

export const http = axios.create({ baseURL: '/api/v1', timeout: 15000 })

http.interceptors.request.use((config) => {
  if (store.token) config.headers.Authorization = `Bearer ${store.token}`
  return config
})

http.interceptors.response.use(
  (response) => {
    if (response.config.responseType === 'blob') return response.data
    const body = response.data
    if (body && body.code !== 0) {
      ElMessage.error(body.msg || t('common.tip.requestFailed'))
      return Promise.reject(new Error(body.msg))
    }
    return body ? body.data : null
  },
  (error) => {
    const status = error.response?.status
    const msg = error.response?.data?.msg || error.message || t('common.tip.networkError')
    if (status === 401) {
      // 登录页自己的 401（口令错、原口令错）之前被静默吞掉，页面毫无反应；
      // 这里补一条提示。其余场景（会话过期）仍是登出 + 跳登录页。
      if (window.location.pathname === '/login') {
        ElMessage.error(t('login.failed'))
      } else {
        logout()
        window.location.assign('/login')
      }
    } else {
      ElMessage.error(`${status || ''} ${msg}`)
    }
    return Promise.reject(error)
  },
)

export const api = {
  login: (data) => http.post('/auth/login', data),
  changePassword: (data) => http.post('/auth/password/change', data),
  me: () => http.get('/auth/me'),

  dashboard: () => http.get('/dashboard'),
  // 首页大盘 AI 总结：同一份指标 10 分钟复用缓存；force=true 强制重新生成
  dashboardAiSummary: (force = false) =>
    http.post('/dashboard/ai-summary', null, { params: { force: force ? 1 : 0 }, timeout: 60000 }),
  inspectionLatest: () => http.get('/inspections/latest'),
  inspectionRun: () => http.post('/inspections/run', null, { timeout: 90000 }),
  inspectionReports: (params) => http.get('/inspections/reports', { params }),
  inspectionReport: (id) => http.get(`/inspections/reports/${id}`),
  aiStatus: () => http.get('/ai/status'),
  aiCalls: (params) => http.get('/ai/calls', { params }),

  patrolRun: () => http.post('/patrols/run', null, { timeout: 120000 }),
  // 巡检页重数据：默认带候选明细；首屏传 { candidates: false } 只拿轻量头，
  // 候选明细由页面随后按 run_id 异步补齐，避免与其它接口互相抢连接/DB。
  patrolLatest: (params) => http.get('/patrols/latest', { params, timeout: 30000 }),
  patrolRuns: (params) => http.get('/patrols', { params, timeout: 30000 }),
  patrolRunDetail: (id, params) => http.get(`/patrols/${id}`, { params, timeout: 30000 }),
  // 对该轮巡检手动重跑 AI 异常研判（同步等模型返回，最多约 25s）
  patrolAiAnalysis: (id) => http.post(`/patrols/${id}/ai-analysis`, null, { timeout: 60000 }),
  patrolCredentialAi: (id) => http.post(`/patrols/${id}/credential-ai`, null, { timeout: 60000 }),
  // 巡检日报 / 周报 / 月报：列表直接带聚合统计与 AI 总结（日报 30 天、周报 4 期、月报 2 期）
  patrolReports: (params) => http.get('/patrols/reports', { params, timeout: 30000 }),
  // 生成 / 重新生成指定周期报告（同步等 AI 总结，最长约 30s）
  patrolReportGenerate: (data) => http.post('/patrols/reports/generate', data, { timeout: 90000 }),
  patrolMcpStatus: () => http.get('/patrols/mcp/status', { timeout: 60000 }),
  patrolConfig: () => http.get('/patrols/config', { timeout: 30000 }),
  patrolConfigSave: (data) => http.put('/patrols/config', data),
  patrolRules: () => http.get('/patrols/rules', { timeout: 30000 }),
  // 近 N 小时命中过规则的候选 IP（按 IP 聚合）：历史批次大多是 0 行，逐页翻
  // 找不到「这两天到底有没有 IP 命中」，所以单独出一个反向聚合的口子。
  patrolRecentCandidates: (params) => http.get('/patrols/candidates/recent', { params, timeout: 30000 }),
  // 单 IP 封禁巡检候选（仅 would_block）：后端复核白名单/已封/判定后走手动黑名单链路
  patrolBanCandidate: (data) => http.post('/patrols/candidates/ban', data, { timeout: 30000 }),
  // 规则级 IP 白名单：针对某条规则加白后，该规则后续不再把该 IP 列为候选
  patrolRuleWhitelist: () => http.get('/patrols/rule-whitelist', { timeout: 30000 }),
  // 规则白名单明细（全局管理弹窗）：可按 IP 模糊 / 规则 key 筛选
  patrolRuleWhitelistItems: (params) =>
    http.get('/patrols/rule-whitelist/items', { params, timeout: 30000 }),
  patrolRuleWhitelistAdd: (data) => http.post('/patrols/rule-whitelist', data, { timeout: 30000 }),
  patrolRuleWhitelistRemove: (params) =>
    http.delete('/patrols/rule-whitelist', { params, timeout: 30000 }),
  // 单个 IP 的逐轮判定：排查「为什么上轮没封」时按 IP 反查，不必逐轮翻历史
  patrolIpHistory: (ip, params) =>
    http.get(`/patrols/ip/${encodeURIComponent(ip)}/history`, { params, timeout: 30000 }),
  patrolNotifyTest: () => http.post('/patrols/notify/test', null, { timeout: 20000 }),
  patrolMcpTest: (data) => http.post('/patrols/mcp/test', data, { timeout: 60000 }),
  banLayerStats: (params) => http.get('/ioc/stats/ban-layers', { params, timeout: 30000 }),

  logSources: () => http.get('/log-sources'),
  // 新增数据源流：允许同源多流（如 ZTNA 主流 + ZTNA-AUTH 认证前流），流名为唯一键
  logSourceCreate: (data) => http.post('/log-sources', data),
  // 契约字段目录：必填/复核下拉的唯一来源（前端不再硬编码字段名，否则和后端漂移）
  logSourceFields: () => http.get('/log-sources/field-catalog'),
  // key 可以是流名（同源多流精确命中，如 ZTNA-AUTH）或 source_code（兼容旧调用）
  logSourceUpdate: (key, data) => http.put(`/log-sources/${encodeURIComponent(key)}`, data),
  logSourceProbe: (key, params) => http.post(`/log-sources/${encodeURIComponent(key)}/probe`, null, { params, timeout: 60000 }),

  // 全局搜索：本地 5 层优先 + 可选 Graylog 实时任务（只读，不写表）
  traceConfig: () => http.get('/trace/config'),
  saveTraceConfig: (data) => http.put('/trace/config', data),
  traceSearch: (params) => http.get('/trace/search', { params, timeout: 60000 }),
  traceJob: (id) => http.get(`/trace/jobs/${id}`),
  cancelTraceJob: (id) => http.post(`/trace/jobs/${id}/cancel`),

  // 边界安全产品分析（IPS/WAF/NTA）：只读本地预聚合
  edgeSources: () => http.get('/edge/sources', { timeout: 60000 }),
  edgeOverview: (source, range, refresh = false) =>
    http.get('/edge/overview', { params: { source, range, refresh }, timeout: 60000 }),
  edgeCollectStatus: () => http.get('/edge/collect-status', { timeout: 60000 }),

  chatAsk: (data) => http.post('/chat/ask', data, { timeout: 120000 }),
  chatSessions: () => http.get('/chat/sessions'),
  chatSession: (id) => http.get(`/chat/sessions/${id}`),
  chatDeleteSession: (id) => http.delete(`/chat/sessions/${id}`),
  chatCatalog: () => http.get('/chat/catalog'),

  alerts: (params) => http.get('/alerts', { params }),
  alert: (id) => http.get(`/alerts/${id}`),
  genericAlert: (data) => http.post('/alerts/generic', data),

  iocIps: (params) => http.get('/ioc/ips', { params }),
  iocIp: (id) => http.get(`/ioc/ips/${id}`),
  addIocIp: (data) => http.post('/ioc/ips', data),
  updateIocIp: (id, data) => http.put(`/ioc/ips/${id}`, data),
  deleteIocIp: (id) => http.delete(`/ioc/ips/${id}`),
  exportIocIps: (params) => http.get('/ioc/ips/export', { params, responseType: 'blob' }),
  importIocIps: (formData) => http.post('/ioc/ips/import', formData, { timeout: 120000 }),
  iocDomains: (params) => http.get('/ioc/domains', { params }),
  iocDomain: (id) => http.get(`/ioc/domains/${id}`),
  addIocDomain: (data) => http.post('/ioc/domains', data),
  deleteIocDomain: (id) => http.delete(`/ioc/domains/${id}`),
  exportIocDomains: (params) => http.get('/ioc/domains/export', { params, responseType: 'blob' }),
  importIocDomains: (formData) => http.post('/ioc/domains/import', formData, { timeout: 120000 }),

  // 恶意域名清单：只备查不封禁（从微步 IPS 出向日志拉取）
  threatDomains: (params) => http.get('/threat-domains', { params }),
  threatDomainsOverview: () => http.get('/threat-domains/overview'),
  threatDomainsExport: (params) => http.get('/threat-domains/export', { params, responseType: 'blob' }),
  threatDomainConfig: () => http.get('/threat-domains/config'),
  threatDomainConfigSave: (data) => http.put('/threat-domains/config', data),
  threatDomainCollect: (params) => http.post('/threat-domains/collect', null, { params, timeout: 120000 }),

  whitelist: (params) => http.get('/whitelist/ips', { params }),
  checkWhitelist: (ip) => http.get('/whitelist/ips/check', { params: { ip } }),
  addWhitelist: (data) => http.post('/whitelist/ips', data),
  importWhitelist: (text) => http.post('/whitelist/ips/import', { text }),
  deleteWhitelist: (id) => http.delete(`/whitelist/ips/${id}`),

  devices: (params) => http.get('/devices', { params }),
  addDevice: (data) => http.post('/devices', data),
  updateDevice: (id, data) => http.put(`/devices/${id}`, data),
  deleteDevice: (id) => http.delete(`/devices/${id}`),
  testDevice: (id) => http.post(`/devices/${id}/test`),
  plugins: () => http.get('/plugins'),
  testPlugin: (data) => http.post('/plugins/test', data),

  policies: (params) => http.get('/policies', { params }),
  policy: (id) => http.get(`/policies/${id}`),
  addPolicy: (data) => http.post('/policies', data),
  updatePolicy: (id, data) => http.put(`/policies/${id}`, data),
  togglePolicy: (id) => http.post(`/policies/${id}/toggle`),
  deletePolicy: (id) => http.delete(`/policies/${id}`),

  tasks: (params) => http.get('/tasks', { params }),
  task: (id) => http.get(`/tasks/${id}`),
  retryTask: (id) => http.post(`/tasks/${id}/retry`),
  cancelTask: (id) => http.post(`/tasks/${id}/cancel`),
  approveTask: (id, approve, reason) =>
    http.post(`/tasks/${id}/approve`, null, { params: { approve, reason } }),
  taskMetrics: () => http.get('/tasks/metrics/summary'),

  audit: (params) => http.get('/audit', { params }),
  systemStatus: () => http.get('/system/status'),
  getKillSwitch: () => http.get('/system/kill-switch'),
  setKillSwitch: (data) => http.post('/system/kill-switch', data),
  users: () => http.get('/system/users'),
  systemSettings: () => http.get('/system/settings'),
  saveSystemSettings: (data) => http.put('/system/settings', data),
  systemConfig: () => http.get('/system/config'),
  saveSystemConfig: (values) => http.put('/system/config', { values }),
  testAiConnection: (data) => http.post('/system/config/ai/test', data),
  ipVerdictSettings: () => http.get('/system/ip-verdict'),
  saveIpVerdictSettings: (data) => http.put('/system/ip-verdict', data),
  recalcIpVerdict: () => http.post('/system/ip-verdict/recalc'),
  checkUpdate: (force = false) => http.get('/system/update/check', { params: { force: force ? 1 : 0 } }),
  // 配置备份（系统设置 → 备份与恢复）：导出为 JSON 文件（不含密钥）
  configExport: (scope) => http.get('/config/export', { params: { scope }, responseType: 'blob' }),
  configImportPreview: (data) => http.post('/config/import/preview', data, { timeout: 60000 }),
  configImport: (data) => http.post('/config/import', data, { timeout: 60000 }),
  // 配置快照：导入前自动留底 + 手动保存，支持下载与一键回滚
  configSnapshots: () => http.get('/config/snapshots', { timeout: 30000 }),
  configSnapshotCreate: (data) => http.post('/config/snapshots', data, { timeout: 30000 }),
  configSnapshotDownload: (id) => http.get(`/config/snapshots/${id}/download`, { responseType: 'blob' }),
  configSnapshotRestore: (id) => http.post(`/config/snapshots/${id}/restore`, null, { timeout: 60000 }),
  configSnapshotDelete: (id) => http.delete(`/config/snapshots/${id}`),
  // 生成主密钥并写入后端密钥卷；rotate=true 表示「承认已有凭据作废」
  generateMasterKey: (rotate = false) => http.post('/system/master-key', { rotate: Boolean(rotate) }),
}

export default api
