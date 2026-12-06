/**
 * 时间显示统一入口（2026-12-06 时区修复）。
 *
 * 背景：后端数据库统一存 UTC（`utcnow()` 产生的 naive datetime），接口序列化后
 * 形如 `2026-12-06T12:23:00`——**不带时区标记**。浏览器遇到这种字符串有两种
 * 错误处理：直接截断显示（黑名单/自检报告原来的写法），或 `new Date()` 按本地
 * 时间解析（巡检页原来的写法）。两者都会把 UTC 钟面数字当成北京时间显示，
 * 结果固定早 8 小时，看起来就像"伦敦时间"。
 *
 * 这里的处理策略：
 *   1. 带 `Z` 或 `+08:00` 偏移 → 原样交给 Date，自动转本地；
 *   2. `YYYY-MM-DDTHH:mm:ss`（T 分隔、无时区）→ 视为后端 naive UTC，补 `Z`；
 *   3. `YYYY-MM-DD HH:mm:ss`（空格分隔、无时区）→ 视为已经是本地钟面时间
 *      （LBA 模块后端已用 `_to_display` 转成北京时间），只做格式转换，不补 Z；
 *   4. 数字 → 毫秒时间戳（LBA 的 `ts`）。
 *
 * 这样 LBA 那类"后端已转好北京时间"的字符串即使误用本工具也不会被多减 8 小时。
 */

const TZ_SUFFIX = /(?:[zZ]|[+-]\d{2}:?\d{2})$/
const ISO_T = /^\d{4}-\d{2}-\d{2}T/
const SPACE_DATE = /^\d{4}-\d{2}-\d{2} /

const pad = (n) => String(n).padStart(2, '0')

/** 把后端返回的时间值解析成 Date（无法解析返回 null）。 */
export function parseServerTime(value) {
  if (value === null || value === undefined || value === '') return null
  if (value instanceof Date) return Number.isNaN(value.getTime()) ? null : value
  if (typeof value === 'number') {
    const fromNumber = new Date(value)
    return Number.isNaN(fromNumber.getTime()) ? null : fromNumber
  }
  const text = String(value).trim()
  if (!text) return null

  let candidate = text
  if (TZ_SUFFIX.test(text)) {
    candidate = text
  } else if (ISO_T.test(text)) {
    candidate = `${text}Z`
  } else if (SPACE_DATE.test(text)) {
    candidate = text.replace(' ', 'T')
  }

  const parsed = new Date(candidate)
  return Number.isNaN(parsed.getTime()) ? null : parsed
}

/** `2026-12-06 20:23:05`（本地时区）；解析失败时回退原值。 */
export function fmtDateTime(value, fallback = '—') {
  if (value === null || value === undefined || value === '') return fallback
  const d = parseServerTime(value)
  if (!d) return String(value)
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} `
    + `${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`
}

/** `12-06 20:23`（用于窗口区间这类窄列）。 */
export function fmtShort(value, fallback = '—') {
  if (value === null || value === undefined || value === '') return fallback
  const d = parseServerTime(value)
  if (!d) return String(value)
  return `${pad(d.getMonth() + 1)}-${pad(d.getDate())} `
    + `${pad(d.getHours())}:${pad(d.getMinutes())}`
}

/** `2026-12-06`（日期列 / 文件名）。 */
export function fmtDate(value, fallback = '—') {
  if (value === null || value === undefined || value === '') return fallback
  const d = parseServerTime(value)
  if (!d) return String(value)
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}`
}

/** 今天的本地日期，专门给导出文件名用——不能用 toISOString，那是 UTC。 */
export function todayLocal() {
  return fmtDate(new Date())
}
