# 统一日志标准（ULS v1.0）

> 适用范围：IPS / WAF / 态势感知（全流量）/ 零信任网关，以及后续接入的 AD、云审计、EDR。
> 与其他文档的关系：本文定「**要什么语义**」；`log-source-spec.md` §3 定「**平台契约字段怎么写**」；
> `log-standard-align.md` 定「**集团标准 v1.1 里我们取哪些、放弃哪些**」（取舍与落地矩阵）；
> 页面上的「字段映射」是本文第 2 节机制的具体落地入口。

---

## 0. 一句话原则

**字段名可以各家不同，语义不能缺。**

平台不和设备争字段名——名字由三层映射吸收（§2）。真正决定「这条日志能不能被判定」的，是四个语义问题能不能回答：

| # | 问题 | 对应字段组 | 缺了会怎样 |
|---|---|---|---|
| 1 | **谁**干的 | `src_ip` / `username` / `session_id` | 无法归因，只能计数，不能处置 |
| 2 | 对**谁**干的 | `dst_ip` / `dst_domain` / `url` / `app_id` | 无法区分「打内网哪台」「打哪个接口」，横向/靶向规则全废 |
| 3 | **干了什么、结果如何** | `action` / `status_code` / `threat_type` / `rule_id` | 分不出「拦住了」和「打穿了」，误报和漏报同时上升 |
| 4 | **什么时候、多频繁** | `ts`（UTC 毫秒） | 频次/序列/跨窗规则全部失效，且**会静默错**（不报错，只是判定失真） |

四组缺任何一组，对应整类规则就写不出来。这不是「字段越多越好」，而是**四类判定能力的五个前提**。

---

## 1. 三条语义硬要求（比字段名重要）

这三条不属于任何厂商，属于「日志本身合不合格」。现场比对时先看这三条，再看字段清单。

### 1.1 时间必须可定时区

`ts` 允许设备给字符串、秒、毫秒，平台统一转 UTC 毫秒。但**必须能确定时区**：

- 设备带时区偏移（`2026-12-11T10:33:01+08:00`）→ 合格
- 设备只给本地时间且日志头声明了时区 → 合格（由 Graylog pipeline 补偏移）
- 设备只给本地时间、无任何时区声明 → **不合格**。平台会按 UTC 解析，结果是**整体偏移 8 小时**：跨窗规则（1h/24h 累计）算出来的窗口全错，但页面一切正常、不报任何错。

> 这是最危险的一类缺陷：不报错、不告警，只是判定结果悄悄变错。接新源时必须当场验一次「日志里的时间 vs 现在」差值。

### 1.2 主体 IP 必须单值

`src_ip` 必须是**单个 IP，不带端口、不带掩码、不带多值拼接**。

| 设备常见写法 | 处理 |
|---|---|
| `1.2.3.4:5678` | 平台剥端口，端口写入 `src_port`（不丢信息） |
| `1.2.3.4/32` | 平台剥掩码 |
| `1.2.3.4, 5.6.7.8` | **不合格**，服务端拒绝单字段多值，需要设备侧拆成多条日志 |
| `-` / `unknown` / `N/A` | 视为 `null`（缺失），不是字符串 |

### 1.3 去重主键必须全局唯一

`graylog_msg_id`（Graylog 原生 `_id`）是跨源去重的唯一依靠。设备自带的事件 ID（`event_id`）**不要求唯一**，经常重复或为空，不能当主键。

`event_id` 由平台消费时用 `uuid4` 生成，用于跨源串联溯源。

---

## 2. 归一机制：名字不同怎么吸收（四层）

```
L0 原始       设备给什么就是什么，永远不改、不删（Graylog 消息原文）
   ↓
L1 别名池      FIELD_ALIASES：同一语义的常见叫法，按优先级取第一个非空值
   ↓         例：ip ← src_ip / source_ip / client_ip / remote_addr / sip / ...
L2 契约        canonical 名（平台内部唯一名，代码只认它）
   ↓         例：src_ip、dst_port、status_code
L3 派生        能从已有字段算出来的，不要求设备给
              例：ua_family（从 ua_raw 算）、ip_verdict（从三层 IP 算）、device_key
```

再加一层**配置层**，专门兜「怪名字」：

| 层 | 兜什么 | 在哪改 | 要不要改代码 |
|---|---|---|---|
| 别名池 L1 | 行业常见叫法（`request_uri`、`dip`、`response_status`） | `backend/app/services/patrol.py` | 要（但只加列表项） |
| 数据源映射 | 某厂商独有叫法（`employee_id`、`r_url`、`ua_is_pc`） | **页面「编辑 → 字段映射」**，落库 | **不要** |
| 值映射 | 厂商枚举（动作 `1/3/6/8`、`已阻断`） | **页面「编辑 → 值映射」**，落库 | **不要** |
| 派生 L3 | 设备没有但能算的（UA 族、IP 真伪） | 平台代码 | 不要碰配置 |

**给现场的结论**：设备字段叫什么都行，只要**语义在**。把真实列名报给我，我在页面上配一条映射就通了，不需要改代码、不需要发版。

---

## 3. 字段清单

分三档。**P0 缺了这条日志不可用；P1 缺了某类规则写不出来；P2 有了能显著压误报。**

### 3.1 P0：归因前提（缺任意一项，该源基本不可用）

| canonical | 类型 | 语义硬要求 | 常见厂商叫法（仅供参考，以真机为准） |
|---|---|---|---|
| `ts` | long | 事件发生时间，UTC 毫秒；时区必须可确定（§1.1） | `timestamp` `event_time` `occur_time` `@timestamp` `time` `created_at` |
| `graylog_msg_id` | string | Graylog `_id`，全局唯一 | `_id` `message_id` |
| `source_code` | string | `ips` / `waf` / `nta` / `ztna` | 由流归属决定，设备不提供 |
| `vendor` / `product` | string | 厂商标识小写，多台同型号能区分 | 平台侧登记 |
| `schema_version` | string | 该源遵循的规范版本 | 平台侧登记 |
| `src_ip` | string | **单值、无端口无掩码**（§1.2），封禁主键 | `source_ip` `client_ip` `remote_addr` `srcaddr` `sip` `attacker_ip` `source_address` |
| `action` | string | 必须能二分「已阻断 / 未阻断」；**放行也要打日志** | `action` `disposition` `verdict` `result` `waf_action` `ips_action` |
| `severity` | string | `low/medium/high/critical`，设备 1–4 或 1–10 均可 | `severity` `priority` `level` `risk_level` `threat_level` |
| `rule` | string | 规则/签名/事件名，能定位「哪条规则报了」 | `rule_name` `signature` `event_name` `alert_name` `threat_name` `title` |
| 客体（按源） | string | WAF/零信任必给 `url`；IPS/态感必给 `dst_ip` 或 `dst_domain` 之一 | `url` `request_uri` `r_url` `cs_uri_stem` / `dst_ip` `dip` `destination_ip` |
| `status_code` | int | **访问类（零信任）必给**；告警类可选 | `status_code` `response_status` `http_status` `sc_status` |

### 3.2 P1：行为判定前提（缺了「频次/序列/横向/外联」四类规则写不出来）

| canonical | 类型 | 缺了会怎样（具体到哪类规则废掉） | 常见厂商叫法 |
|---|---|---|---|
| `dst_ip` | string | 无法判「横向移动」（一个源打多个内网目标）、无法做靶向资产统计 | `dst_ip` `dip` `destination_ip` `dest_ip` `server_ip` `target_ip` |
| `dst_port` | int | 暴力破解会混协议：分不出打 22 还是 80；无法判「同一端口大量连接」 | `dst_port` `dpt` `dport` `server_port` |
| `src_port` | int | 无法判「单源端口复用/大量短连接」；无法与 NAT 会话表关联 | `src_port` `spt` `sport` `source_port` |
| `proto` | string | ICMP/UDP 洪水与 TCP 混算，频次阈值失真 | `proto` `protocol` `ip_proto` |
| `method` | string | 无法自己判 SQLi/命令注入的「危险方法 + 危险参数」组合，只能信设备规则名 | `request_method` `http_method` `cs_method` `req_method` |
| `url_query` | string | 参数级攻击（注入、越权 ID 遍历）判不了，只剩路径字符串可看 | `uri_query` `query_string` `cs_uri_query` `request_query` |
| `req_bytes` | long | 判不了「大包上传」（webshell/勒索投递）；判不了「小请求大响应」（数据外带） | `request_body_size` `cs_bytes` `bytes_in` `req_body_size` |
| `resp_bytes` | long | 同上，外带方向唯一依据之一 | `response_body_size` `sc_bytes` `bytes_out` `resp_body_size`（代码内旧名 `out_bytes`，语义相同） |
| `content_type` | string | 判不了「伪装成图片的可执行体」、判不了响应类型异常 | `content_type` `mime_type` `cs_content_type` |
| `username` | string | 访问类日志不可归因到人；账号侧处置（禁用/二次认证）全部无法自动化 | `username` `user_name` `employee_id` `account` `userid` |
| `direction` | string | **外联（C2 回连）判不了**：分不清「外面打进来」和「里面连出去」。IPS/WAF 常无此字段，可由 `dst_ip` 是否内网反推，但跨 NAT 会错 | `direction` `traffic_direction` `flow_dir` |

> `direction` 的诚实边界：靠 `dst_ip` 是否私网反推，准确率取决于 NAT 拓扑。态感/防火墙有原生方向字段时优先用原生。

### 3.3 P2：压误报（有了才敢把阈值调低）

| canonical | 类型 | 用途 | 现实情况 |
|---|---|---|---|
| `session_id` / `trace_id` | string | **跨设备串同一条攻击链**的唯一手段（IPS 报的和 WAF 拦的是不是同一次请求） | 设备普遍没有；零信任网关偶尔有。有就赚 |
| `tls_fp`（JA3/JA4） | string | 识别换了 IP、换了 UA 但 TLS 指纹不变的同一工具 | IPS/态感可能有；WAF 因 TLS 终结多数拿不到 |
| `tls_sni` | string | 加密流量里的域名，判「连了哪个站」 | 同上 |
| `app_id` / `app_name` | string | 零信任侧「打了哪个应用」，比 URL 稳 | 零信任必给 |
| `req_body_hash` / `file_hash` | string | webshell 上传、同一样本反复投递 | 少数设备有 |
| `referer` | string | 判「跳转链异常」「绕过前端直打接口」 | WAF/零信任常有 |
| `duration_ms` | int | 判「慢速攻击」「长连接驻留」 | 部分有 |
| `xff_raw` | string | 代理链溯源、伪造检测（§3.3.2 已消费） | WAF 常有 |

---

## 4. 受控词表

值也必须归一，否则同为「阻断」会出现 `block/blocked/deny/拦截/已阻断/1` 六种写法。

| 词表 | 取值 | 说明 |
|---|---|---|
| `action` | `observe` `audit` `block` `ban` `pass` `reject` `unknown` | 平台只按「已阻断 / 未阻断」二分 |
| `severity` | `low` `medium` `high` `critical` | 设备 1–4 直接映射；1–10 由 Graylog 折算 |
| `direction` | `in` `out` `internal` | 缺失即 `null`，不猜 |
| `threat_type` | `webshell` `sqli` `xss` `bruteforce` `c2` `scan` `exploit` `other` | 未覆盖归 `other`，不新增值 |
| `ua_family` | `browser` `curl` `python` `go` `sdk` `scanner` `headless` `other` | 平台从 `ua_raw` 现算，设备给了也不覆盖 |

厂商枚举差异走**值映射**（页面配置），不在代码里写厂商语义。没有配置时走关键词启发兜底，宁可落到 `unknown` 也不瞎猜。

---

## 5. 四源最低要求矩阵

`✅ 必须` / `○ 建议` / `— 不适用`

| 字段 | IPS | WAF | 态感 NTA | 零信任 ZTNA |
|---|---|---|---|---|
| `ts` | ✅ | ✅ | ✅ | ✅ |
| `src_ip` | ✅ | ✅ | ✅ | ✅ |
| `action` | ✅ | ✅ | ○ | ✅ |
| `severity` | ✅ | ✅ | ✅ | ○ |
| `rule` | ✅ | ✅ | ✅ | — |
| `url` | — | ✅ | — | ✅ |
| `dst_ip` | ✅ | ○ | ✅ | ○ |
| `dst_port` | ○ | ○ | ✅ | ○ |
| `src_port` | ○ | — | ✅ | — |
| `proto` | ✅ | — | ✅ | — |
| `method` | ○ | ○ | — | ✅ |
| `url_query` | — | ✅ | — | ○ |
| `status_code` | — | ○ | — | ✅ |
| `req_bytes` / `resp_bytes` | ○ | ○ | ✅ | ○ |
| `content_type` | — | ○ | — | ○ |
| `username` | — | — | — | ✅ |
| `direction` | ○ | — | ✅ | — |
| `xff_raw` | — | ○ | — | ○ |

零信任的 `username` 允许是 `null`（匿名访问），但**必须能区分「匿名」和「字段丢了」**：匿名是 `null`，字段丢失是列不存在。这两者在判定上完全不同（匿名访问本身是风险信号）。

---

## 6. 现场比对方法（接新源 / 补字段时怎么干）

不靠猜，靠设备的真实列清单：

1. 登录平台 → 日志源 → 选源 → **试取数据**（`minutes=60, limit=5`）。
2. 弹窗里看两块：
   - 「**本流真实出现的列**」= Graylog 这条流里实际存在的字段名（映射前）
   - 「**复核字段填充情况**」= 平台关心的字段里，哪些取到了值
3. 拿第 3 节的 canonical 表逐行打勾：

| 判断 | 处理 |
|---|---|
| 能取到值 | 在「字段映射」里配 `canonical → 设备列名`（同名则不必配） |
| 列存在但全空 | 设备有这个字段但没填 → 报给设备侧，通常是没开日志级别 |
| 列根本不存在 | 该字段此源没有 → 记为缺口，对应规则本轮不写 |

> 缺口不是「平台不支持」，而是「设备没给，判定条件不成立」。**没有字段就不写规则**——靠猜列名写出来的规则，跑起来是绿的，判的是错的。

命令行版（等价于点一次试取）：

```bash
curl -s -X POST "http://127.0.0.1:8080/api/v1/log-sources/ips/probe?minutes=60&limit=5" \
  -H "Authorization: Bearer $TOKEN" \
| python3 -c 'import sys,json;d=json.load(sys.stdin)["data"];
print("cols:", sorted(d.get("fields_present") or []));
print("filled:", d.get("optional_present"));
print("error:", d.get("error"))'
```

---

## 7. 版本与变更

| 项 | 规则 |
|---|---|
| 版本 | 本文 `v1.0`，与数据源 `schema_version` 对应 |
| 加字段 | 只增不改：新增行标 `新增`，旧行永不删除（设备侧列名会变，映射要留历史） |
| 改名 | **禁止**。canonical 名一旦发布即冻结，语义升级用新字段（如 `bytes` → `req_bytes` 并存） |
| 降级 | 字段长期取不到可降档（P1→P2→不再抽取），但要在本文留记录与原因 |

### 待办（等真机填充率）

- `direction` / `session_id` / `tls_fp` 三项先只抽取、不判定——填充率不知道时写规则就是拍阈值。
- 缺口清单（哪台设备缺哪些 P0/P1）由现场按 §6 回填后写进 `log-source-spec.md` §5 厂商映射表。
