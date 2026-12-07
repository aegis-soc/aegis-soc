# AI 外发边界（哪些日志能交给大模型）

平台可以接任何 OpenAI 兼容接口（豆包/火山方舟、OpenAI、DeepSeek、本地
vLLM/Ollama 都行），但**能不能接**和**能发什么**是两件事。这份文档只解决
第二件：哪些字段可以出网、哪些永远不出、出网前后各有一道什么闸门。

一句话结论：**判断依据是字段，不是日志类型。** 「WAF 日志可以外发」这句话
是错的——同一条 WAF 记录里 `rule_name` 可以出，`Cookie`、登录账号、被攻击的
内网目标不能出。

## 为什么不能按日志类型分级

三流日志（IPS / WAF / 零信任）的字段构成完全不同：

| 流 | 天然敏感的字段 | 天然可外发的字段 |
|---|---|---|
| IPS | 内网目标 IP、受影响的资产 | 签名名、严重度、源国家 |
| WAF | Cookie、POST body、登录账号、后台路径 | 规则名、动作、URL 形状 |
| 零信任 | 员工身份、DeviceID、访问的内部系统 | 请求类型、结果、时段 |

按流分级会得出「零信任日志一律不能发」，但零信任里「某时段登录失败次数」
其实完全无害；反过来按流放行 WAF，就等于把 Cookie 放出去了。

## 三档字段

代码位置：`backend/app/services/ai/redact.py` 的 `SAFE_FIELDS` /
`MASKED_FIELDS` / `FORBIDDEN_FIELDS`。

### A 档 · 可直接外发（`summary` 档位就发这些）

| 字段 | 说明 |
|---|---|
| `stream` / `action` / `severity` | 哪条流、什么处置、多重 |
| `rule` / `request_type` | 签名名、请求类型 |
| `scan_categories` | 扫描器分类（后台探测/备份泄露…） |
| `country` / `asn` | 来源国家与 ASN |
| 计数 / 比率 / 分钟级时间桶 | 聚合结果，不含单条明细 |
| `url` 的**路径部分** | 扫描器判定全靠形状，路径本身是特征 |

外网攻击源 IP 单独说明：它属于**公开威胁情报**，不是企业隐私，所以放在
A 档；但可以用 `AI_ALLOW_SOURCE_IP=false` 关掉，关掉后只留国家。真正敏感的
是被攻击目标 IP 和内网 IP——那是资产清单，属 C 档。

### B 档 · 脱敏后可外发（仅 `feature` 档位）

| 字段 | 脱敏方式 | 例子 |
|---|---|---|
| `url` | query 值一律 `***`，路径实例段模板化 | `/admin/login.php?u=***&p=***`、`/user/{id}/order` |
| `username` | HMAC-SHA256 截 6 位，别名 `u_xxxxxx` | `zhangsan` → `u_7f3a1c` |
| `domain` | 只留可注册域，自有后缀压成「内部域名」 | `a.b.example.com` → `example.com`；`oa.corp.local` → `内部域名` |
| `ua_raw` | 只留平台 + 入口，原文丢弃 | `Windows · chrome`、`ios · feishu` |
| `ip` | 外网保留，关开关则替换为「外网地址」 | `8.8.8.8` / `外网地址` |

### C 档 · 绝不出网（不在任何白名单里）

内网 IP 与网段、被攻击目标 IP、内网域名、Cookie / Session / Authorization /
JWT、账号口令与 POST body、原始日志全文、员工姓名手机号身份证、aTrust
DeviceID 与设备指纹、`.env` / `web.config` 等配置原文、数据库连接串。

这份清单在代码里是 `FORBIDDEN_FIELDS`，作用不是"过滤"，而是**断言**：
一旦有字段出现在待发结构里就抛 `ValueError`，说明上游把原文塞进来了，
应当在开发阶段就炸掉，而不是悄悄发出去。

## 档位开关

| 值 | 行为 |
|---|---|
| `none` | 完全不外发，只用规则模板。**审计表也只在真正尝试发送时写**，所以这里一行不写 |
| `summary` | 只发 A 档（默认）。与改造前「巡检 AI 总结」的实际发送内容一致 |
| `feature` | A 档 + 脱敏后的 B 档，用于扫描器归类、告警聚类这类需要 URL 形状的分析 |

```bash
# 豆包（火山方舟）：OpenAI 兼容协议，改 base_url 与 model 即可
AI_LLM_BASE_URL=https://ark.cn-beijing.volces.com/api/v3
AI_LLM_API_KEY=<方舟 API Key>
AI_LLM_MODEL=doubao-seed-2-1-pro-260915    # 或推理接入点 ID（ep- 开头）
AI_EXTERNAL_LEVEL=summary
AI_REDACT_SALT=<随机 32 字节，用于账号别名>

# OpenAI
# AI_LLM_BASE_URL=https://api.openai.com/v1
# AI_LLM_MODEL=gpt-4o-mini

# 完全关闭
# AI_EXTERNAL_LEVEL=none
```

未配置 `AI_LLM_BASE_URL` 或 `AI_LLM_API_KEY` 时，所有 AI 调用直接跳过，
回退规则结果——「AI 挂了」永远不会变成「巡检挂了」。

## 出口的五道闸门

所有 AI 调用必须走 `services/ai/guard.send()`，业务代码不得自己拼 HTTP。
顺序固定，不能调换：

1. **档位闸门**：`none` 或未配置 → 返回 `skipped`；
2. **字段闸门**：`redact.redact_record()` 按白名单裁剪，未登记字段丢弃；
3. **文本清洗**：自由文本（巡检摘要、建议）过 `scrub_text()`，把内网网段、
   邮箱、手机号换成占位符。必要性来自实测：「白名单风险」项的摘要会带
   `192.168.0.0/16`，不过这一步会永久被拦；
4. **出网复检**：对最终报文跑 `scan_sensitive()`，命中**拒发**（fail-closed）。
   这里刻意**不做自动替换**——命中说明上游脱敏有漏洞，应该在源头修，
   在出口打补丁只会把漏洞掩盖掉；
5. **审计落库**：先写 `ai_call_log` 再返回。没有审计会话（`db=None`）时
   直接抛错拒绝外发，避免出现「发出去了但查不到」。

## 审计表 `ai_call_log`

| 字段 | 用途 |
|---|---|
| `purpose` | 用途，如 `inspection_summary` |
| `level` / `provider` / `model` | 用哪个档位、发给了谁 |
| `status` | `ok` / `blocked` / `failed` / `skipped` |
| `fields` | 发送字段的**逻辑名**（不记值） |
| `chars_in` / `chars_out` | 双向字符数 |
| `redactions` | 本次脱敏处数 |
| `sensitive` | `blocked` 时命中的模式名 |
| `duration_ms` / `prompt_hash` / `reply_hash` | 耗时与双向哈希，便于事后校对 |

字段清单只记逻辑名不记值——审计表本身不能变成第二个泄露点。

## 哪些分析值得做

| 场景 | 需要的数据 | 档位 | 结论 |
|---|---|---|---|
| 巡检总结 / 周报 | 指标 + 检查结论 | `summary` | **已实现** |
| 扫描器字典扩充 | URL 路径清单 | `feature` | 云端可做，收益最快 |
| 告警聚类命名 | 规则名 + 路径模板 + 计数 | `feature` | 云端可做 |
| 自然语言查询（NLQ → DSL） | 表结构 + 用户问题 | `summary` | 云端可做，但问题里可能带内网 IP，要过 `scrub_text` |
| 未知 payload 研判 | 报文原文 | — | **只能本地模型**，不出网 |
| 撞库 / 异常登录研判 | 账号 + 结果 | — | **只能本地模型**，不出网 |
| 封禁未生效根因 | 设备侧状态 | — | 不该给 AI（它看不到防火墙状态） |
| 自动决定封谁 | — | — | **不该给 AI**（不可逆动作） |

两条纪律比选模型重要：

1. **AI 只解释，不计算。** 计数、比率一律由 SQL / 规则产出，模型只负责归纳
   与措辞。让模型算「处置率 82%」它会编。
2. **AI 只建议，不执行。** 封禁是不可逆的外部动作，AI 的输出只能出现在
   `dry-run` 与 `assist` 两种模式下，`auto` 模式必须完全由规则逻辑决定。

## 扩展新字段的正确姿势

1. 判断它属于 A / B / C 哪档。拿不准就按 C 处理——不发不会有损失，误发不可撤回；
2. A 档加进 `SAFE_FIELDS`，B 档加进 `MASKED_FIELDS` **并同时写 mask 函数**（不能只登记不脱敏）；
3. 加一条测试到 `tests/test_ai_boundary.py`，断言脱敏后的样子；
4. 若字段来自自由文本而非结构化记录，改用 `scrub_text()` 路线，并在文档这里补一条规则。

## 已知边界

- **账号别名可穷举**：工号/邮箱空间只有几百到几万人，拿到 `AI_REDACT_SALT`
  就能反查。盐只存后端环境变量、不落库不下发前端，够用于「防止随手外泄」，
  不够对抗已拿到配置的攻击者。要求更高时把盐换成随机 32 字节并单独保管；
- **UA 只留平台与入口**：放弃浏览器小版本，因为 UA 里常带定制客户端标识与
  工号；这会让「同一平台不同版本」的对比做不了，需要时另走本地模型；
- **合规**：OpenAI 属境外调用，涉及数据出境评估；豆包在境内路径更短，但仍
  受《个人信息保护法》约束。所以 **C 档不分境内境外，一律不出网**；
- **审计不自动清理**：`ai_call_log` 每次分析约 1 行，量级很小，长期保留反而
  是等级保护测评要的材料。
