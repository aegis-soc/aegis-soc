// LBA（登录行为分析）API 层。
// 契约见 docs/lba-api.md——mock 与真实接口共用同一套响应结构，切真实接口组件零改动。
// Mock 开关：DEV 且未显式 VITE_LBA_MOCK=false 时启用；生产构建永远走真实接口。
import { http } from './index'

export const LBA_MOCK = import.meta.env.DEV && import.meta.env.VITE_LBA_MOCK !== 'false'

// ---------------------------------------------------------------------------
// mock 数据（示例数据，非实际统计；口径见 docs/lba-design.md 第 11 节）
// ---------------------------------------------------------------------------

const DAY = 86400000
const now = () => Date.now()
const ago = (ms) => now() - ms
const fmt = (ts) => {
  const d = new Date(ts)
  const p = (n) => String(n).padStart(2, '0')
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())} ${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}`
}

const APPS = [
  { id: 'app-finance', url: '/api/report/list', domain: 'app-finance.corp.example.com' },
  { id: 'app-oa', url: '/api/flow/approve', domain: 'app-oa.corp.example.com' },
  { id: 'app-crm', url: '/api/customer/detail', domain: 'app-crm.corp.example.com' },
  { id: 'app-wiki', url: '/pages/index', domain: 'app-wiki.corp.example.com' },
]

const DEVICES = {
  zhangsan: [
    { ua_class: 'pc', browser: 'chrome', browser_ver: '120', managed: 'unknown',
      ua_raw: 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/120.0.0.0 Safari/537.36' },
  ],
  lisi: [
    { ua_class: 'feishu', browser: 'feishu', browser_ver: '7.0', managed: 'managed',
      ua_raw: 'Mozilla/5.0 (Linux; Android 14) LvmiFeishu/7.0.10 Chrome/108.0.0.0' },
    { ua_class: 'pc', browser: 'edge', browser_ver: '119', managed: 'unknown',
      ua_raw: 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/119.0.0.0 Safari/537.36 Edg/119.0.0.0' },
  ],
  wangwu: [
    { ua_class: 'pc', browser: 'chrome', browser_ver: '121', managed: 'unknown',
      ua_raw: 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) Chrome/121.0.0.0 Safari/537.36' },
    { ua_class: 'mobile', browser: 'safari', browser_ver: '17', managed: 'unknown',
      ua_raw: 'Mozilla/5.0 (iPhone; CPU iPhone OS 17_1 like Mac OS X) AppleWebKit/605.1.15 Version/17.0 Mobile/15E148 Safari/604.1' },
    { ua_class: 'feishu', browser: 'feishu', browser_ver: '7.0', managed: 'managed',
      ua_raw: 'Mozilla/5.0 (iPhone; CPU iPhone OS 17_1 like Mac OS X) LvmiFeishu/7.0.10' },
  ],
  zhaoliu: [
    { ua_class: 'mobile', browser: 'chrome', browser_ver: '119', managed: 'unknown',
      ua_raw: 'Mozilla/5.0 (Linux; Android 13; M2102K1C) AppleWebKit/537.36 Chrome/119.0.0.0 Mobile Safari/537.36' },
  ],
}

const IPS = {
  zhangsan: [
    { ip: '61.144.101.23', country: '中国', city: '广东省·深圳市', isp: '电信' },
    { ip: '61.144.108.77', country: '中国', city: '广东省·深圳市', isp: '电信' },
    { ip: '113.98.55.10', country: '中国', city: '广东省·深圳市', isp: '联通' },
  ],
  lisi: [
    { ip: '112.10.33.201', country: '中国', city: '浙江省·杭州市', isp: '移动' },
    { ip: '183.129.244.16', country: '中国', city: '浙江省·杭州市', isp: '电信' },
    { ip: '45.125.33.100', country: '俄罗斯', city: '莫斯科', isp: 'MTS' },
    { ip: '185.220.101.5', country: '德国', city: '法兰克福', isp: 'Netcup' },
  ],
  wangwu: [
    { ip: '119.97.180.66', country: '中国', city: '湖北省·武汉市', isp: '电信' },
    { ip: '119.97.181.90', country: '中国', city: '湖北省·宜昌市', isp: '电信' },
  ],
  zhaoliu: [
    { ip: '219.136.77.41', country: '中国', city: '广东省·广州市', isp: '移动' },
    { ip: '219.136.78.88', country: '中国', city: '广东省·广州市', isp: '移动' },
  ],
}

const USERS = [
  { username: 'zhangsan', risk: 'low', fails: 0, risk_reasons: [], device_count: 1, device_types: ['pc'], ip_count_7d: 3, country_count_7d: 1, country: '中国', pending_events: 0, last_active: ago(5 * 60000) },
  { username: 'lisi', risk: 'high', fails: 14, risk_reasons: ['401/403 失败 14 次（阈值 10）', '跨 2 个国家/地区（阈值 2）'], device_count: 2, device_types: ['feishu', 'pc'], ip_count_7d: 4, country_count_7d: 2, country: '中国', pending_events: 3, last_active: ago(11 * 60000) },
  { username: 'wangwu', risk: 'medium', fails: 1, risk_reasons: ['公网客户端指纹 3 个（终端×浏览器，阈值 3）'], device_count: 3, device_types: ['pc', 'mobile', 'feishu'], ip_count_7d: 2, country_count_7d: 1, country: '中国', pending_events: 1, last_active: ago(38 * 60000) },
  { username: 'zhaoliu', risk: 'low', fails: 0, risk_reasons: [], device_count: 1, device_types: ['mobile'], ip_count_7d: 2, country_count_7d: 1, country: '中国', pending_events: 0, last_active: ago(2 * 3600000) },
  { username: 'chenyi', risk: 'high', fails: 12, risk_reasons: ['401/403 失败 12 次（阈值 10）', '跨 2 个国家/地区（阈值 2）'], device_count: 2, device_types: ['pc', 'mobile'], ip_count_7d: 5, country_count_7d: 2, country: '俄罗斯', pending_events: 2, last_active: ago(52 * 60000) },
  { username: 'sunqi', risk: 'medium', fails: 2, risk_reasons: ['公网客户端指纹 3 个（终端×浏览器，阈值 3）'], device_count: 3, device_types: ['mobile', 'feishu'], ip_count_7d: 3, country_count_7d: 1, country: '德国', pending_events: 1, last_active: ago(75 * 60000) },
]

function mockTimeline(username) {
  const dev = DEVICES[username] || DEVICES.zhangsan
  const ips = (IPS[username] || IPS.zhangsan).map((x) => x.ip)
  const count = username === 'lisi' ? 46 : 24
  const items = []
  for (let i = 0; i < count; i++) {
    const app = APPS[(i + count) % APPS.length]
    const device = dev[i % dev.length]
    let status = 200
    if (username === 'lisi' && i % 5 === 0) status = 401
    if (username === 'lisi' && i % 11 === 0) status = 403
    if (username === 'wangwu' && i % 9 === 0) status = 404
    items.push({
      ts: ago(Math.round((i * DAY) / count / 60000) * 60000),
      app_id: app.id,
      domain: app.domain,
      url: app.url,
      method: i % 4 === 0 ? 'POST' : 'GET',
      status_code: status,
      src_ip: ips[i % ips.length],
    })
  }
  return items.sort((a, b) => b.ts - a.ts)
}

// 终端平台（mock 用）：与后端 parse_ua 同序，iOS 先于 macOS、鸿蒙先于 Linux
function platformOfUa(uaRaw) {
  const ua = String(uaRaw || '').toLowerCase()
  if (ua.includes('ophone') || ua.includes('openharmony') || ua.includes('harmonyos') || ua.includes('arkweb')) return 'harmony'
  if (ua.includes('iphone') || ua.includes('ipad')) return 'ios'
  if (ua.includes('macintosh') || ua.includes('mac os')) return 'macos'
  if (ua.includes('android')) return 'android'
  if (ua.includes('linux')) return 'linux'
  if (ua.includes('windows')) return 'windows'
  return 'unknown'
}
const TERMINAL_OF_PLATFORM = {
  windows: 'pc', macos: 'pc', linux: 'pc',
  android: 'mobile', ios: 'mobile', harmony: 'mobile',
}

function mockDevices(username) {
  const dev = DEVICES[username] || DEVICES.zhangsan
  const allIps = IPS[username] || IPS.zhangsan
  const out = new Map()
  dev.forEach((d, di) => {
    const platform = platformOfUa(d.ua_raw)
    const terminal = TERMINAL_OF_PLATFORM[platform]
      || (String(d.ua_class || '').startsWith('feishu_m') || d.ua_class === 'mobile' ? 'mobile' : 'pc')
    const n = Math.max(1, Math.round(allIps.length / dev.length))
    const slice = allIps.slice(di * n, di * n + n).map((x, ii) => ({
      ...x,
      first_seen: fmt(ago((7 - ii) * DAY)),
      last_seen: fmt(ago(ii === 0 ? 15 * 60000 * (di + 1) : (ii + 1) * DAY)),
    }))
    const label = `${d.browser} ${d.browser_ver}`.trim()
    const cur = out.get(platform)
    if (!cur) {
      // 同平台合并成一台物理终端（与后端 device_key = 用户 × 平台一致）
      out.set(platform, {
        device_key: `mock-${username}-${platform}`,
        ua_class: d.ua_class, terminal_class: terminal, platform,
        channel: d.browser, browser: d.browser, browser_ver: d.browser_ver,
        managed: d.managed, ua_raw: d.ua_raw, browsers: [label],
        last_active: fmt(ago(15 * 60000 * (di + 1))), ips: slice,
      })
      return
    }
    if (label && !cur.browsers.includes(label)) cur.browsers.push(label)
    for (const x of slice) {
      if (!cur.ips.some((y) => y.ip === x.ip)) cur.ips.push(x)
    }
    cur.channel = d.browser || cur.channel
  })
  return [...out.values()]
}

function mockDetail(username, range = '7d') {
  const u = USERS.find((x) => x.username === username) || USERS[0]
  const history = { lisi: [
    { ts: ago(6 * DAY), from: 'low', to: 'medium', policy: '陌生 IP 短时间批量访问多个内部应用', reason: '1h 内访问 4 个应用，IP 来自 2 个国家' },
    { ts: ago(2 * DAY), from: 'medium', to: 'high', policy: '同一账号 1 分钟内连续 5 次 401', reason: '1min 内 401×7（app-finance）' },
  ], wangwu: [
    { ts: ago(3 * DAY), from: 'low', to: 'medium', policy: '异常终端访问核心应用', reason: '移动端 UA 访问 app-finance 导出接口' },
  ] }
  return {
    username: u.username,
    risk: u.risk,
    fails: u.fails || 0,
    risk_reasons: u.risk_reasons || [],
    range,
    requests: username === 'lisi' ? 128 : 34,
    ip_count_7d: u.ip_count_7d,
    country_count_7d: u.country_count_7d,
    device_count: u.device_count,
    timeline: mockTimeline(username),
    devices: mockDevices(username),
    risk_history: history[username] || [],
  }
}

// ---------------------------------------------------------------------------
// 对外接口（契约：docs/lba-api.md）
// ---------------------------------------------------------------------------

// LBA 时间范围：1h/24h/7d/30d 全部只读本地预聚合（不打 Graylog）
export const LBA_RANGES = ['1h', '24h', '7d', '30d']

export const lbaApi = {
  // refresh=true 跳过后端缓存重读本地——前端「更新」按钮专用
  loginOverview: (range = '24h', refresh = false) =>
    LBA_MOCK
      ? Promise.resolve({
          range,
          active_users: 2386,
          devices_total: 4820,
          device_scope: 'registry',
          pending_anomaly_users: 16,
          high_risk_users: 3,
          client_breakdown: USERS.reduce((acc, u) => {
            // 物理终端口径：飞书客户端并入 pc / mobile，mock 与后端保持一致
            const TERMINAL = {
              pc: 'pc', feishu: 'pc', feishu_pc: 'pc',
              mobile: 'mobile', feishu_mobile: 'mobile', tablet: 'mobile',
              other: 'other',
            }
            for (const t of (u.device_types || [])) {
              const k = TERMINAL[t] || 'unknown'
              acc[k] = (acc[k] || 0) + 1
            }
            return acc
          }, {}),
          // 三层设备构成（mock）：终端 → 平台 → 入口，与后端 device_tree 同结构
          device_tree: (() => {
            const tree = new Map()
            for (const u of USERS) {
              for (const d of mockDevices(u.username)) {
                const node = tree.get(d.terminal_class)
                  || { terminal: d.terminal_class, count: 0, platforms: new Map() }
                tree.set(d.terminal_class, node)
                node.count += 1
                const pf = node.platforms.get(d.platform)
                  || { platform: d.platform, count: 0, channels: {} }
                node.platforms.set(d.platform, pf)
                pf.count += 1
                pf.channels[d.channel || 'other'] = (pf.channels[d.channel || 'other'] || 0) + 1
              }
            }
            return [...tree.values()].map((t) => ({
              terminal: t.terminal, count: t.count,
              platforms: [...t.platforms.values()],
            }))
          })(),
          country_breakdown: USERS.reduce((acc, u) => {
            const c = u.country || '中国'
            acc[c] = (acc[c] || 0) + 1
            return acc
          }, {}),
          window_desc: { window: range },
        })
      // 首屏聚合需扫描本地预聚合桶；15s 默认超时偏紧，单独放宽到 60s
      : http.get('/lba/login/overview', { params: { range, refresh }, timeout: 60000 }),

  anomalyUsers: (params = {}) =>
    LBA_MOCK
      ? Promise.resolve((() => {
          const level = params.risk_level || ''
          const items = USERS.filter((u) => !level || u.risk === level).map((u) => ({
            ...u,
            last_active: fmt(u.last_active),
          }))
          return { items, total: items.length, page: params.page || 1, page_size: params.page_size || 20 }
        })())
      : http.get('/lba/login/anomaly-users', { params: { range: '24h', ...params }, timeout: 60000 }),

  userProfile: (username, range = '7d') =>
    LBA_MOCK
      ? Promise.resolve(mockDetail(username, range))
      : http.get(`/lba/profile/user/${encodeURIComponent(username)}`, { params: { range }, timeout: 60000 }),

  // 搜索用户：用户名/展示名模糊，或源 IP 精确匹配
  searchUsers: (q, limit = 20) =>
    LBA_MOCK
      ? Promise.resolve(USERS.filter((u) =>
          (u.username || '').includes(q) || (u.display_name || '').includes(q)
        ).slice(0, limit).map((u) => ({ username: u.username,
          display_name: u.display_name || '', last_active: fmt(u.last_active),
          match_type: 'text' })))
      : http.get('/lba/search', { params: { q, limit }, timeout: 60000 }),

  // ---------------------------------------------------------------- 加白规则
  whitelist: () =>
    LBA_MOCK ? Promise.resolve(mockRules.slice()) : http.get('/lba/whitelist'),
  whitelistCreate: (data) =>
    LBA_MOCK
      ? Promise.resolve(_mockAddRule(data))
      : http.post('/lba/whitelist', data),
  whitelistUpdate: (id, data) =>
    LBA_MOCK
      ? Promise.resolve(_mockUpdateRule(id, data))
      : http.put(`/lba/whitelist/${id}`, data),
  whitelistDelete: (id) =>
    LBA_MOCK
      ? Promise.resolve(_mockDeleteRule(id))
      : http.delete(`/lba/whitelist/${id}`),
  whitelistCheck: (ctx) =>
    LBA_MOCK
      ? Promise.resolve({ hit: false, rules: [] })
      : http.post('/lba/whitelist/check', ctx),
  presetFeishu: () =>
    LBA_MOCK
      ? Promise.resolve(_mockAddRule({ name: '飞书全系客户端（预设）', field: 'ua_class',
          operator: 'in', value: 'feishu,feishu_mobile,feishu_pc', scope: 'device',
          enabled: true, builtin: 1, remark: '飞书客户端全系豁免风险统计' }))
      : http.post('/lba/whitelist/preset/feishu'),
}

// mock 规则存在内存里，弹窗增删启停可交互；刷新页面即还原（开发态足够）
let mockRules = [{
  id: 1, name: '飞书全系客户端（预设）', field: 'ua_class', operator: 'in',
  value: 'feishu,feishu_mobile,feishu_pc', scope: 'device', enabled: false,
  builtin: 1, remark: '内置预设：默认关闭', created_by: 'system',
  created_at: '', updated_at: '',
}]
let mockRuleSeq = 2
const _mockAddRule = (data) => {
  if (data.builtin) {
    const row = mockRules.find((r) => r.builtin)
    if (row) { row.enabled = true; return { ...row } }
  }
  const row = { ...data, id: mockRuleSeq++, builtin: 0, created_by: 'demo' }
  mockRules.push(row)
  return { ...row }
}
const _mockUpdateRule = (id, data) => {
  const row = mockRules.find((r) => r.id === id)
  if (row) Object.assign(row, data)
  return row ? { ...row } : null
}
const _mockDeleteRule = (id) => {
  mockRules = mockRules.filter((r) => r.id !== id)
  return { deleted: id }
}
