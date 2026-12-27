/**
 * 巡检相关标签的统一口径：AI 研判风险 / 调用状态 / 处置判定。
 *
 * 「AI 巡检」页（本轮卡片、历史批次、详情抽屉）、PatrolAiResult 组件与
 * 「巡检报告」页共用这一份映射，避免各写一套后出现颜色或文案漂移。
 * 文案一律走 i18n，缺翻译时回退原值（后端新增枚举也不会显示成 key）。
 */

/** 取 `${namespace}.${value}` 的文案；缺翻译回退原值，空值回退占位符。 */
export function pickLabel(namespace, value, t, te, fallback = '-') {
  if (!value) return fallback
  const key = `${namespace}.${value}`
  return te(key) ? t(key) : value
}

/** AI 研判标签颜色：已完成按风险等级，失败/拦截标红，其余中性。 */
export function aiTagType(analysis) {
  if (!analysis) return 'info'
  if (analysis.status === 'ok') {
    if (analysis.risk_level === 'high') return 'danger'
    if (analysis.risk_level === 'suspicious') return 'warning'
    if (analysis.risk_level === 'normal') return 'success'
    return 'info'
  }
  return (analysis.status === 'failed' || analysis.status === 'blocked') ? 'danger' : 'info'
}

/** AI 研判标签文案：已完成按风险等级，未完成按调用状态。 */
export function aiRiskText(analysis, t, te) {
  if (!analysis) return pickLabel('patrol.ai.status', 'skipped', t, te)
  if (analysis.status === 'ok') {
    return pickLabel('patrol.ai.risk', analysis.risk_level || 'unknown', t, te)
  }
  return pickLabel('patrol.ai.status', analysis.status || 'skipped', t, te)
}

// 处置判定 → 标签颜色（与后端 services.patrol 写入的 decision 枚举对应）
const DECISION_TYPE = {
  would_block: 'danger',
  skipped_whitelist: 'info',
  skipped_existing: 'success',
  skipped_repeat: 'warning',
  ban_ineffective: 'danger',
}

export function decisionTagType(key) {
  return DECISION_TYPE[key] || 'info'
}

export function decisionLabel(key, t, te) {
  return pickLabel('patrol.decision', key, t, te)
}