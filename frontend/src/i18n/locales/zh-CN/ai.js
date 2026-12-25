export default {
  title: 'AI 接入',
  desc: '这里不是"和 AI 聊天"，而是 AI 往外发了什么。每次调用模型都会记一行：发给了谁、发了哪几类字段、多少字符、脱敏几处。管理员可在本页「接入配置」修改接口地址、Key、模型与档位，保存即生效。',
  refresh: '刷新',

  config: {
    title: '接入配置',
    desc: '保存后立即生效，密钥加密存库、只回尾号。可先改输入框再点「测试连接」验证未保存的值，测通后再保存。',
    adminOnly: '仅管理员可修改接入配置（可在「系统 → 运行配置」→「AI 与回调凭据」中编辑）。',
    fullWarning: '全量档（含 C 档）：所有 AI 分析会原样外发内网 IP、账号原文、Cookie / 凭据、报文与错误原文，出口复检命中只记录不拦截。仅确认合规且模型可信时使用。',
    fullConfirmTitle: '确认切换到「全量」外发档？',
    fullConfirm: '切到全量档后，A / B / C 三档数据都会原样发送给模型，包括内网 IP、账号原文、Cookie / 凭据、报文原文与错误原文；出口复检命中只记录不拦截。仅确认合规且模型可信时使用，建议研判完尽快改回「仅摘要」或「摘要 + 脱敏特征」。',
    fullConfirmOk: '我确认，使用全量档',
  },

  card: {
    access: '接入状态',
    connected: '已接入',
    disconnected: '未接入',
    level: '当前档位',
    calls24h: '24h 调用',
    callsDetail: '成功 {ok} · 失败 {failed} · 拦截 {blocked}',
    chars: '24h 字符（入 / 出）',
    charsHint: '实际发出的量与模型返回量',
  },

  level: {
    none: '不外发',
    summary: '仅摘要',
    feature: '摘要 + 脱敏特征',
    full: '全量（含 C 档）',
  },
  levelHint: {
    none: '完全断网，只用规则模板',
    summary: '只发规则名、动作、计数',
    feature: '额外发脱敏后的 URL 与账号别名',
    full: 'A+B+C 档全部原样外发，含敏感原文，慎用',
  },

  scope: {
    title: '外发字段范围',
    desc: '白名单制：只有下面列出的字段可能出网，没登记的字段一律丢弃。判断依据是字段而不是日志类型——同一条 WAF 记录里规则名可以发，Cookie 和登录账号不能发。',
    safe: 'A 档 · 可直接发',
    masked: 'B 档 · 脱敏后发',
    forbidden: 'C 档 · 默认不外发（全量档慎用）',
    forbiddenText: '{n} 类字段不在前三档白名单里：内网 IP 与网段、被攻击目标 IP、Cookie / JWT、账号口令、报文原文、员工身份信息、设备指纹、配置原文、数据库连接串。非全量档出现即拒绝外发；全量档才会原样外发，并在审计里记录复检命中项。',
  },

  log: {
    title: '外发记录',
    desc: '只记字段的逻辑名，不记字段值——审计表本身不能变成第二个泄露点。「拦截」表示出口复检命中敏感内容、已拒发，需要回头修上游脱敏逻辑。',
    empty: '还没有任何外发记录。配置接口后跑一次「AI 巡检」（有候选的轮次会自动研判）或「平台健康体检」，这里会出现第一行。',
    limit: '最近 {n} 条',
    sensitive: '出口复检命中：{items}',
    sensitiveFull: '出口复检命中：{items}（全量档已放行）',
    hash: 'prompt {n}',
  },

  col: {
    time: '时间',
    purpose: '用途',
    status: '状态',
    model: '模型 / 提供方',
    fields: '发送字段',
    chars: '字符 入→出',
    redactions: '脱敏',
    duration: '耗时',
    detail: '说明',
  },

  status: {
    ok: '成功',
    blocked: '拦截',
    failed: '失败',
  },
}
