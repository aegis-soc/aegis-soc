SET NAMES utf8mb4;

-- =============================================================================
-- 宙斯盾 AegisSoc · MySQL 8 初始化建表脚本
-- 对应《通用安全运营自动化平台需求说明书与架构方案 V1.0》附录 A（20 张表）
--
-- 约定：
--   1. 采用「逻辑外键 + 显式索引」，不建物理 FOREIGN KEY，便于后续分库、
--      数据归档与设备表迁移；关联完整性由应用层和幂等唯一键保证。
--   2. 所有涉及设备凭据的字段仅存 credential_ref（环境变量名），不存明文。
--   3. 时间统一 DATETIME(3)，字符集 utf8mb4 / utf8mb4_unicode_ci。
--   4. 本文件由 docker-entrypoint-initdb.d 在首次初始化时执行；业务表结构与
--      ORM 定义（backend/app/models.py）保持一致。
-- =============================================================================

CREATE DATABASE IF NOT EXISTS `aegis_soc`
  DEFAULT CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
USE `aegis_soc`;

-- ---------------------------------------------------------------------------
-- A.1 权限与用户
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS `system_role` (
  `id`            BIGINT NOT NULL AUTO_INCREMENT,
  `role_code`     VARCHAR(32)  NOT NULL COMMENT 'admin / operator / auditor',
  `role_name`     VARCHAR(64)  NOT NULL,
  `permission_json` JSON      NULL COMMENT '接口级权限清单，如 ["*"] 或 ["ioc:read","task:retry"]',
  `description`   VARCHAR(255) NULL,
  `created_at`    DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  `updated_at`    DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3) ON UPDATE CURRENT_TIMESTAMP(3),
  PRIMARY KEY (`id`),
  UNIQUE KEY `uk_role_code` (`role_code`)
) ENGINE=InnoDB COMMENT='系统角色';

CREATE TABLE IF NOT EXISTS `system_user` (
  `id`                  BIGINT NOT NULL AUTO_INCREMENT,
  `username`            VARCHAR(64)  NOT NULL,
  `password_hash`       VARCHAR(255) NOT NULL COMMENT 'bcrypt',
  `nickname`            VARCHAR(64)  NULL,
  `role_code`           VARCHAR(32)  NOT NULL DEFAULT 'auditor',
  `status`              TINYINT      NOT NULL DEFAULT 1 COMMENT '1 启用 / 0 禁用',
  `must_change_password` TINYINT     NOT NULL DEFAULT 0 COMMENT '首次登录强制改密',
  `last_login_at`       DATETIME(3)  NULL,
  `created_at`          DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  `updated_at`          DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3) ON UPDATE CURRENT_TIMESTAMP(3),
  PRIMARY KEY (`id`),
  UNIQUE KEY `uk_username` (`username`),
  KEY `idx_role` (`role_code`)
) ENGINE=InnoDB COMMENT='系统用户';

-- ---------------------------------------------------------------------------
-- A.2 标准化事件与告警
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS `security_event` (
  `id`               BIGINT NOT NULL AUTO_INCREMENT,
  `source_system`    VARCHAR(64)  NOT NULL COMMENT 'graylog / generic / waf / ips',
  `source_event_id`  VARCHAR(128) NOT NULL COMMENT '来源侧原始事件 ID',
  `event_type`       VARCHAR(64)  NULL,
  `severity`         VARCHAR(16)  NULL COMMENT 'critical / high / medium / low / info',
  `raw_payload`      LONGTEXT     NULL COMMENT '原始事件报文，仅用于追溯，检索仍在 Graylog',
  `occurred_at`      DATETIME(3)  NULL,
  `created_at`       DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  PRIMARY KEY (`id`),
  UNIQUE KEY `uk_source_event` (`source_system`, `source_event_id`),
  KEY `idx_event_time` (`created_at`)
) ENGINE=InnoDB COMMENT='标准化安全事件';

CREATE TABLE IF NOT EXISTS `alert_event` (
  `id`               BIGINT NOT NULL AUTO_INCREMENT,
  `alert_id`         VARCHAR(128) NOT NULL COMMENT '全局唯一告警 ID，用于幂等去重',
  `source_system`    VARCHAR(64)  NOT NULL DEFAULT 'graylog',
  `source_event_id`  VARCHAR(128) NULL,
  `title`            VARCHAR(255) NULL,
  `severity`         VARCHAR(16)  NULL,
  `risk_level`       VARCHAR(16)  NULL COMMENT 'critical / high / medium / low',
  `confidence`       DECIMAL(5,2) NULL COMMENT '0.00 - 100.00',
  `src_ips`          JSON         NULL,
  `ioc_candidates`   JSON         NULL COMMENT '[{type,value,confidence}]',
  `raw_payload`      LONGTEXT     NULL,
  `status`           VARCHAR(24)  NOT NULL DEFAULT 'pending'
                     COMMENT 'pending / processed / whitelisted / ignored / failed',
  `dedupe_key`       VARCHAR(128) NULL,
  `process_msg`      VARCHAR(500) NULL,
  `received_at`      DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  `created_at`       DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  PRIMARY KEY (`id`),
  UNIQUE KEY `uk_alert_id` (`alert_id`),
  KEY `idx_dedupe_key` (`dedupe_key`),
  KEY `idx_alert_status` (`status`),
  KEY `idx_alert_received` (`received_at`),
  KEY `idx_alert_created` (`created_at`),
  KEY `idx_alert_status_created` (`status`, `created_at`)
) ENGINE=InnoDB COMMENT='告警事件（去重与处置追踪）';

-- ---------------------------------------------------------------------------
-- A.3 IOC 威胁指标
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS `ioc_indicator` (
  `id`                BIGINT NOT NULL AUTO_INCREMENT,
  `ioc_type`          VARCHAR(16)  NOT NULL COMMENT 'IP / DOMAIN / URL / HASH',
  `ioc_value`         VARCHAR(512) NOT NULL COMMENT '原始值',
  `normalized_value`  VARCHAR(512) NOT NULL COMMENT '归一化值（IP 压缩、域名小写去尾点）',
  `status`            VARCHAR(16)  NOT NULL DEFAULT 'active' COMMENT 'active / rejected / whitelisted / expired / disabled',
  `confidence`        DECIMAL(5,2) NULL,
  `risk_level`        VARCHAR(16)  NULL,
  `expire_at`         DATETIME(3)  NULL COMMENT 'NULL = 永久；到期由 Celery Beat 生成解封任务',
  `tags`              JSON         NULL,
  `remark`            VARCHAR(500) NULL,
  `source_type`       VARCHAR(24)  NOT NULL DEFAULT 'UNKNOWN' COMMENT 'IPS / WAF / ZTNA / TI / AV / FW / NTA / GRAYLOG / MANUAL / API',
  `source_detail`     VARCHAR(128) NULL COMMENT '来源原始标识：设备名 / stream / vendor',
  `alert_id`          VARCHAR(128) NULL COMMENT '关联告警 ID',
  `reject_reason`     VARCHAR(255) NULL COMMENT '被拦截或豁免的原因',
  `geo_country`       VARCHAR(64)  NULL COMMENT '归属国家（写入时快照，中文）',
  `geo_province`      VARCHAR(64)  NULL COMMENT '归属省份',
  `geo_city`          VARCHAR(64)  NULL COMMENT '归属城市',
  `geo_isp`           VARCHAR(64)  NULL COMMENT '运营商',
  `source_count`      INT          NOT NULL DEFAULT 0,
  `created_by`        VARCHAR(64)  NULL,
  `created_at`        DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  `updated_at`        DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3) ON UPDATE CURRENT_TIMESTAMP(3),
  PRIMARY KEY (`id`),
  KEY `idx_ioc_value` (`ioc_type`, `normalized_value`),
  KEY `idx_ioc_status` (`status`),
  KEY `idx_ioc_expire` (`expire_at`),
  KEY `idx_ioc_type` (`ioc_type`),
  KEY `idx_ioc_type_created` (`ioc_type`, `created_at`),
  KEY `idx_ioc_source` (`source_type`),
  KEY `idx_ioc_geo` (`geo_country`)
) ENGINE=InnoDB COMMENT='IOC 主表（黑名单流水，同值不合并）';

CREATE TABLE IF NOT EXISTS `ioc_ip_detail` (
  `id`             BIGINT NOT NULL AUTO_INCREMENT,
  `ioc_id`         BIGINT NOT NULL,
  `ip_bin`         VARBINARY(16) NOT NULL COMMENT 'IPv4/IPv6 定长二进制，支持网段包含比对',
  `prefix_len`     SMALLINT      NOT NULL DEFAULT 32 COMMENT 'IPv4 默认 32，IPv6 默认 128',
  `address_family` TINYINT       NOT NULL DEFAULT 4 COMMENT '4 / 6',
  `cidr`           VARCHAR(64)   NULL,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uk_ioc_ip` (`ioc_id`),
  KEY `idx_ip_bin` (`ip_bin`)
) ENGINE=InnoDB COMMENT='IP 型 IOC 明细';

CREATE TABLE IF NOT EXISTS `ioc_domain_detail` (
  `id`           BIGINT NOT NULL AUTO_INCREMENT,
  `ioc_id`       BIGINT NOT NULL,
  `match_mode`   VARCHAR(16) NOT NULL DEFAULT 'exact' COMMENT 'exact / subdomain / wildcard',
  `root_domain`  VARCHAR(255) NULL,
  `is_wildcard`  TINYINT NOT NULL DEFAULT 0,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uk_ioc_domain` (`ioc_id`),
  KEY `idx_root_domain` (`root_domain`)
) ENGINE=InnoDB COMMENT='域名型 IOC 明细';

CREATE TABLE IF NOT EXISTS `ioc_source` (
  `id`               BIGINT NOT NULL AUTO_INCREMENT,
  `ioc_id`           BIGINT NOT NULL,
  `source_system`    VARCHAR(64)  NOT NULL,
  `source_event_id`  VARCHAR(128) NULL,
  `first_seen_at`    DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  `last_seen_at`     DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  `hit_count`        INT         NOT NULL DEFAULT 1,
  `raw_ref`          VARCHAR(255) NULL,
  `created_at`       DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  PRIMARY KEY (`id`),
  UNIQUE KEY `uk_ioc_source` (`ioc_id`, `source_system`, `source_event_id`),
  KEY `idx_ioc_source_ref` (`source_event_id`)
) ENGINE=InnoDB COMMENT='IOC 多来源记录（禁止单来源失效误删封禁依据）';

CREATE TABLE IF NOT EXISTS `ioc_device_binding` (
  `id`                BIGINT NOT NULL AUTO_INCREMENT,
  `ioc_id`            BIGINT NOT NULL,
  `device_id`         BIGINT NOT NULL,
  `last_operation`    VARCHAR(16) NULL COMMENT 'BLOCK / UNBLOCK',
  `last_task_status`  VARCHAR(24) NULL,
  `last_task_id`      BIGINT      NULL,
  `last_sync_at`      DATETIME(3) NULL,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uk_ioc_device` (`ioc_id`, `device_id`),
  KEY `idx_binding_device` (`device_id`)
) ENGINE=InnoDB COMMENT='IOC 与设备绑定关系（每设备独立执行状态）';

CREATE TABLE IF NOT EXISTS `ip_whitelist` (
  `id`           BIGINT NOT NULL AUTO_INCREMENT,
  `ip_value`     VARCHAR(64)   NOT NULL COMMENT '单 IP 或 CIDR 的网络地址',
  `cidr`         VARCHAR(64)   NULL COMMENT '原始 CIDR 文本',
  `ip_bin`       VARBINARY(16) NOT NULL,
  `prefix_len`   SMALLINT      NOT NULL DEFAULT 32,
  `cidr_flag`    TINYINT       NOT NULL DEFAULT 0 COMMENT '1=CIDR 段',
  `remark`       VARCHAR(500)  NULL,
  `status`       TINYINT       NOT NULL DEFAULT 1,
  `created_by`   VARCHAR(64)   NULL,
  `created_at`   DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  `updated_at`   DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3) ON UPDATE CURRENT_TIMESTAMP(3),
  PRIMARY KEY (`id`),
  UNIQUE KEY `uk_whitelist` (`ip_value`, `prefix_len`),
  KEY `idx_wl_ip_bin` (`ip_bin`)
) ENGINE=InnoDB COMMENT='IP 白名单（独立存储，禁止被自动封禁）';

-- ---------------------------------------------------------------------------
-- A.4 设备与插件
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS `security_device` (
  `id`             BIGINT NOT NULL AUTO_INCREMENT,
  `device_code`    VARCHAR(64)  NOT NULL,
  `name`           VARCHAR(128) NOT NULL,
  `vendor`         VARCHAR(64)  NULL,
  `model`          VARCHAR(64)  NULL,
  `region`         VARCHAR(64)  NULL,
  `plugin_code`    VARCHAR(64)  NOT NULL,
  `config_json`    JSON         NULL COMMENT '插件配置；敏感项用 credential_ref 引用环境变量',
  `credential_ref` VARCHAR(128) NULL COMMENT '环境变量名，禁止存明文凭据',
  `capabilities`   JSON         NULL COMMENT '[{ioc_type,capability}]',
  `status`         VARCHAR(16)  NOT NULL DEFAULT 'unknown' COMMENT 'online / offline / unknown / disabled',
  `auto_dispatch`  TINYINT      NOT NULL DEFAULT 1 COMMENT '是否允许自动下发',
  `last_check_at`  DATETIME(3)  NULL,
  `created_at`     DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  `updated_at`     DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3) ON UPDATE CURRENT_TIMESTAMP(3),
  PRIMARY KEY (`id`),
  UNIQUE KEY `uk_device_code` (`device_code`),
  KEY `idx_device_plugin` (`plugin_code`),
  KEY `idx_device_status` (`status`)
) ENGINE=InnoDB COMMENT='安全设备资产';

CREATE TABLE IF NOT EXISTS `device_plugin` (
  `id`           BIGINT NOT NULL AUTO_INCREMENT,
  `plugin_code`  VARCHAR(64)  NOT NULL,
  `plugin_name`  VARCHAR(128) NOT NULL,
  `version`      VARCHAR(32)  NULL,
  `manifest`     JSON         NULL COMMENT '能力声明：ioc_types / capabilities / config_schema',
  `enabled`      TINYINT      NOT NULL DEFAULT 1,
  `builtin`      TINYINT      NOT NULL DEFAULT 1,
  `description`  VARCHAR(500) NULL,
  `created_at`   DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  `updated_at`   DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3) ON UPDATE CURRENT_TIMESTAMP(3),
  PRIMARY KEY (`id`),
  UNIQUE KEY `uk_plugin_code` (`plugin_code`)
) ENGINE=InnoDB COMMENT='设备插件注册表';

CREATE TABLE IF NOT EXISTS `device_capability` (
  `id`           BIGINT NOT NULL AUTO_INCREMENT,
  `device_id`    BIGINT NOT NULL,
  `plugin_code`  VARCHAR(64) NOT NULL,
  `ioc_type`     VARCHAR(16) NOT NULL COMMENT 'IP / DOMAIN',
  `capability`   VARCHAR(16) NOT NULL COMMENT 'BLOCK / UNBLOCK / QUERY',
  `enabled`      TINYINT NOT NULL DEFAULT 1,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uk_capability` (`device_id`, `ioc_type`, `capability`),
  KEY `idx_cap_plugin` (`plugin_code`)
) ENGINE=InnoDB COMMENT='设备能力矩阵（IOC 类型隔离）';

-- ---------------------------------------------------------------------------
-- A.5 策略与编排
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS `automation_policy` (
  `id`               BIGINT NOT NULL AUTO_INCREMENT,
  `policy_code`      VARCHAR(64)  NOT NULL,
  `name`             VARCHAR(128) NOT NULL,
  `description`      VARCHAR(500) NULL,
  `enabled`          TINYINT      NOT NULL DEFAULT 1,
  `priority`         INT          NOT NULL DEFAULT 100 COMMENT '数值越小优先级越高',
  `conditions`       JSON         NULL COMMENT '告警字段匹配条件',
  `threshold_count`  INT          NOT NULL DEFAULT 1 COMMENT '时间窗内命中次数阈值',
  `window_minutes`   INT          NOT NULL DEFAULT 10,
  `min_confidence`   DECIMAL(5,2) NOT NULL DEFAULT 0.00,
  `risk_levels`      JSON         NULL,
  `target_plugins`   JSON         NULL COMMENT '限定插件，空=全部可用',
  `block_duration`   INT          NOT NULL DEFAULT 7200 COMMENT '封禁时长（秒），0=永久',
  `require_approval` TINYINT      NOT NULL DEFAULT 0,
  `auto_dispatch`    TINYINT      NOT NULL DEFAULT 1,
  `created_at`       DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  `updated_at`       DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3) ON UPDATE CURRENT_TIMESTAMP(3),
  PRIMARY KEY (`id`),
  UNIQUE KEY `uk_policy_code` (`policy_code`),
  KEY `idx_policy_priority` (`priority`)
) ENGINE=InnoDB COMMENT='自动化封禁策略';

CREATE TABLE IF NOT EXISTS `policy_device_rel` (
  `id`         BIGINT NOT NULL AUTO_INCREMENT,
  `policy_id`  BIGINT NOT NULL,
  `device_id`  BIGINT NOT NULL,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uk_policy_device` (`policy_id`, `device_id`)
) ENGINE=InnoDB COMMENT='策略目标设备（空=按能力自动匹配全部可用设备）';

CREATE TABLE IF NOT EXISTS `workflow_definition` (
  `id`             BIGINT NOT NULL AUTO_INCREMENT,
  `workflow_code`  VARCHAR(64) NOT NULL,
  `name`           VARCHAR(128) NOT NULL,
  `dag_json`       JSON        NULL COMMENT 'v1.1 可视化 DAG 编排定义',
  `enabled`        TINYINT     NOT NULL DEFAULT 0,
  `version`        INT         NOT NULL DEFAULT 1,
  `created_at`     DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  PRIMARY KEY (`id`),
  UNIQUE KEY `uk_workflow_code` (`workflow_code`)
) ENGINE=InnoDB COMMENT='工作流定义（v1.0 建表占位，v1.1 实现引擎）';

-- ---------------------------------------------------------------------------
-- A.6 任务、日志与审批
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS `device_task` (
  `id`            BIGINT NOT NULL AUTO_INCREMENT,
  `task_no`       VARCHAR(64)  NOT NULL,
  `ioc_id`        BIGINT       NULL,
  `ioc_type`      VARCHAR(16)  NOT NULL DEFAULT 'IP',
  `ioc_value`     VARCHAR(512) NOT NULL,
  `device_id`     BIGINT       NOT NULL,
  `plugin_code`   VARCHAR(64)  NOT NULL,
  `operation`     VARCHAR(16)  NOT NULL COMMENT 'BLOCK / UNBLOCK / QUERY',
  `task_status`   VARCHAR(24)  NOT NULL DEFAULT 'PENDING'
                  COMMENT 'PENDING / RUNNING / SUCCESS / FAILED / RETRY / CANCELED / APPROVING / REJECTED',
  `retry_count`   INT          NOT NULL DEFAULT 0,
  `max_retry`     INT          NOT NULL DEFAULT 3,
  `next_retry_at` DATETIME(3)  NULL,
  `priority`      INT          NOT NULL DEFAULT 5,
  `request_id`    VARCHAR(64)  NOT NULL COMMENT '同一次告警处置的幂等批次',
  `result_msg`    VARCHAR(1000) NULL,
  `expire_at`     DATETIME(3)  NULL,
  `created_at`    DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  `started_at`    DATETIME(3)  NULL,
  `finished_at`   DATETIME(3)  NULL,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uk_task_no` (`task_no`),
  UNIQUE KEY `uk_task_idempotent` (`ioc_id`, `device_id`, `operation`, `request_id`),
  KEY `idx_task_status` (`task_status`),
  KEY `idx_task_next_retry` (`next_retry_at`),
  KEY `idx_task_expire` (`expire_at`),
  KEY `idx_task_ioc` (`ioc_id`),
  KEY `idx_task_created` (`created_at`)
) ENGINE=InnoDB COMMENT='设备下发任务（幂等 + 重试 + 到期解封）';

CREATE TABLE IF NOT EXISTS `device_task_log` (
  `id`              BIGINT NOT NULL AUTO_INCREMENT,
  `task_id`         BIGINT NOT NULL,
  `attempt`         INT    NOT NULL DEFAULT 1,
  `request_payload` LONGTEXT NULL COMMENT '脱敏后的请求报文',
  `response_payload` LONGTEXT NULL COMMENT '设备返回原始报文',
  `http_status`     INT    NULL,
  `cost_ms`         INT    NULL,
  `success`         TINYINT NOT NULL DEFAULT 0,
  `error_msg`       VARCHAR(1000) NULL,
  `created_at`      DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  PRIMARY KEY (`id`),
  KEY `idx_tasklog_task` (`task_id`)
) ENGINE=InnoDB COMMENT='任务执行日志（等保审计追溯）';

CREATE TABLE IF NOT EXISTS `approval_record` (
  `id`          BIGINT NOT NULL AUTO_INCREMENT,
  `task_id`     BIGINT NULL,
  `ioc_id`      BIGINT NULL,
  `applicant`   VARCHAR(64) NULL,
  `approver`    VARCHAR(64) NULL,
  `status`      VARCHAR(16) NOT NULL DEFAULT 'PENDING' COMMENT 'PENDING / APPROVED / REJECTED',
  `reason`      VARCHAR(500) NULL,
  `created_at`  DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  `decided_at`  DATETIME(3) NULL,
  PRIMARY KEY (`id`),
  KEY `idx_approval_status` (`status`)
) ENGINE=InnoDB COMMENT='高危封禁审批记录（v1.0 最简两态）';

-- ---------------------------------------------------------------------------
-- A.7 审计
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS `operation_audit` (
  `id`           BIGINT NOT NULL AUTO_INCREMENT,
  `operator`     VARCHAR(64)  NOT NULL DEFAULT 'system',
  `role_code`    VARCHAR(32)  NULL,
  `op_type`      VARCHAR(64)  NOT NULL COMMENT 'ALERT_RECEIVE / IOC_CREATE / WHITELIST_HIT / TASK_DISPATCH ...',
  `target_type`  VARCHAR(32)  NULL,
  `target_id`    VARCHAR(64)  NULL,
  `content`      TEXT         NULL,
  `client_ip`    VARCHAR(64)  NULL,
  `created_at`   DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  PRIMARY KEY (`id`),
  KEY `idx_audit_operator` (`operator`),
  KEY `idx_audit_type` (`op_type`),
  KEY `idx_audit_time` (`created_at`)
) ENGINE=InnoDB COMMENT='全链路操作审计';

-- =============================================================================
-- AI 巡检报告（v1.1 新增）
-- =============================================================================
CREATE TABLE IF NOT EXISTS `inspection_report` (
  `id`           BIGINT NOT NULL AUTO_INCREMENT,
  `score`        INT          NOT NULL DEFAULT 0 COMMENT '0-100 加权健康分（安全效果层权重更高）',
  `overall`      VARCHAR(16)  NOT NULL DEFAULT 'ok' COMMENT 'ok / warn / fail',
  `trigger`      VARCHAR(16)  NOT NULL DEFAULT 'manual' COMMENT 'manual / cron',
  `duration_ms`  INT          NOT NULL DEFAULT 0,
  `checks`       JSON         NULL COMMENT '各检查项结果数组：key/name/status/score/summary/data/advice',
  `metrics`      JSON         NULL COMMENT '核心 KPI 快照：处置率/缺口/持续攻击/来源覆盖/环比分数',
  `summary`      TEXT         NULL COMMENT '总结（配置 LLM 后为 AI 生成，否则规则生成）',
  `ai_enhanced`  TINYINT      NOT NULL DEFAULT 0 COMMENT '1 = 总结由大模型生成',
  `created_by`   VARCHAR(64)  NULL,
  `created_at`   DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  PRIMARY KEY (`id`),
  KEY `idx_inspect_time` (`created_at`)
) ENGINE=InnoDB COMMENT='AI 巡检报告';

-- =============================================================================
-- 日志巡检（P0）：通过 MCP 只读 Graylog 三流日志，找 Graylog 规则漏掉的攻击源
-- =============================================================================
CREATE TABLE IF NOT EXISTS `patrol_run` (
  `id`              BIGINT NOT NULL AUTO_INCREMENT,
  `trigger`         VARCHAR(16)  NOT NULL DEFAULT 'cron' COMMENT 'cron / manual',
  `mode`            VARCHAR(16)  NOT NULL DEFAULT 'dry-run' COMMENT 'dry-run / assist / auto',
  `status`          VARCHAR(16)  NOT NULL DEFAULT 'ok' COMMENT 'ok / degraded / failed / skipped / running',
  `window_start`    DATETIME(3) NOT NULL COMMENT '本轮日志窗口起点（UTC）',
  `window_end`      DATETIME(3) NOT NULL COMMENT '本轮日志窗口终点（UTC）',
  `duration_ms`     INT          NOT NULL DEFAULT 0,
  `fetched`         INT          NOT NULL DEFAULT 0 COMMENT '拉取的日志条数',
  `candidate_count` INT          NOT NULL DEFAULT 0 COMMENT '候选 IP 数',
  `would_block`     INT          NOT NULL DEFAULT 0 COMMENT '通过闸门的 IP 数',
  `blocked`         INT          NOT NULL DEFAULT 0 COMMENT '实际下发数（P0 恒为 0）',
  `summary`         JSON         NULL COMMENT '流状态/规则命中/处置分布/Top IP',
  `steps`           JSON         NULL COMMENT '执行流水：每步做了什么、扫了多少条',
  `ai_analysis`     JSON         NULL COMMENT 'AI 异常研判：状态/风险等级/结论/发现/建议',
  `credential_ai`   JSON         NULL COMMENT '凭据盗用专属 AI 复核：逐候选结论/依据/置信度/建议（只标注不处置）',
  `error`           TEXT         NULL,
  `created_by`      VARCHAR(64)  NULL,
  `created_at`      DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  PRIMARY KEY (`id`),
  KEY `idx_patrol_time` (`created_at`)
) ENGINE=InnoDB COMMENT='日志巡检批次';

CREATE TABLE IF NOT EXISTS `patrol_candidate` (
  `id`              BIGINT NOT NULL AUTO_INCREMENT,
  `run_id`          BIGINT       NOT NULL,
  `ip_value`        VARCHAR(64)  NOT NULL,
  `streams`         VARCHAR(64)  NULL COMMENT '命中流，逗号分隔',
  `hits`            INT          NOT NULL DEFAULT 0,
  `severity`        TINYINT      NOT NULL DEFAULT 0 COMMENT '1-5',
  `rules`           JSON         NULL COMMENT '[{key,name,count,weight,desc,threshold,evidence}]',
  `samples`         JSON         NULL COMMENT '证据样本：路径 / 账号数 / 载荷片段',
  `evidence`        JSON         NULL COMMENT '{规则key: [证据…]}',
  `credential_samples` JSON      NULL COMMENT '凭据盗用报文样本（≤3，采集即脱敏，无凭据原文）',
  `decision`        VARCHAR(24)  NOT NULL DEFAULT 'would_block' COMMENT 'would_block / skipped_*',
  `decision_reason` VARCHAR(255) NULL,
  `first_seen`      DATETIME(3) NULL,
  `last_seen`       DATETIME(3) NULL,
  `banned_at`       DATETIME(3) NULL COMMENT '判定未生效时的封禁下发时间',
  `banned_source`   VARCHAR(32)  NULL COMMENT '封禁来源（判定当时）',
  `after_ban_hits`  INT          NULL COMMENT '封后仍命中条数（仅统计严格晚于 banned_at 的日志）',
  `after_ban_first_seen` DATETIME(3) NULL COMMENT '封后首次出现',
  `after_ban_last_seen`  DATETIME(3) NULL COMMENT '封后最近一次出现',
  `history`         JSON         NULL COMMENT '跨窗统计快照 {hits_1h,hits_24h,rounds_24h,persist_ratio}',
  `created_at`      DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  PRIMARY KEY (`id`),
  KEY `idx_patrol_run` (`run_id`),
  KEY `idx_patrol_ip` (`ip_value`),
  KEY `idx_patrol_decision_created` (`decision`, `created_at`)
) ENGINE=InnoDB COMMENT='日志巡检候选 IP';

-- 巡检留痕：每轮每个 IP 一行计数快照。规则阈值之前就写，慢速攻击才有原料可累计；
-- agg_start/agg_end 是「新增区间」，相邻两轮不重叠，跨窗 SUM 不虚增。只留 48 小时。
CREATE TABLE IF NOT EXISTS `patrol_ip_round` (
  `id`            BIGINT      NOT NULL AUTO_INCREMENT,
  `run_id`        BIGINT      NOT NULL,
  `ip_value`      VARCHAR(64) NOT NULL,
  `agg_start`     DATETIME(3) NOT NULL COMMENT '新增区间起点（上一轮终点）',
  `agg_end`       DATETIME(3) NOT NULL COMMENT '本轮终点，跨窗查询按它裁剪',
  `hits`          INT         NOT NULL DEFAULT 0 COMMENT '告警类日志条数',
  `waf_rejects`   INT         NOT NULL DEFAULT 0 COMMENT 'WAF REJECT 计数',
  `brute_logins`  INT         NOT NULL DEFAULT 0 COMMENT '登录页 REJECT 计数',
  `streams`       VARCHAR(64) NULL COMMENT '命中流，逗号分隔',
  `severity`      TINYINT     NOT NULL DEFAULT 0 COMMENT '1-5',
  `first_seen`    DATETIME(3) NULL,
  `last_seen`     DATETIME(3) NULL,
  `created_at`    DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  PRIMARY KEY (`id`),
  UNIQUE KEY `uk_patrol_ip_round` (`ip_value`, `run_id`),
  KEY `idx_patrol_ip_round_ip` (`ip_value`, `agg_end`),
  KEY `idx_patrol_ip_round_end` (`agg_end`)
) ENGINE=InnoDB COMMENT='日志巡检 IP 跨窗留痕（每轮快照）';

-- 日志巡检配置（单行 id=1）：页面可改，环境变量只做首次默认值
CREATE TABLE IF NOT EXISTS `patrol_setting` (
  `id`               TINYINT      NOT NULL DEFAULT 1,
  `enabled`          TINYINT      NOT NULL DEFAULT 0 COMMENT '1=启用定时巡检',
  `mcp_url`          VARCHAR(255) NULL COMMENT 'Graylog MCP 端点，如 https://graylog/api/mcp',
  `mcp_token`        VARCHAR(255) NULL COMMENT 'Graylog API Token（接口只回掩码）',
  `mcp_auth`         VARCHAR(16)  NOT NULL DEFAULT 'token' COMMENT 'token / bearer / basic / none / raw',
  `mcp_tool`         VARCHAR(64)  NOT NULL DEFAULT 'search_messages',
  `mcp_stream_tool`  VARCHAR(64)  NOT NULL DEFAULT 'list_streams',
  `mcp_args`         TEXT         NULL COMMENT '参数模板，留空=按工具 inputSchema 自动映射',
  `streams`          JSON         NULL COMMENT '[{name,label,stream_id,query}]',
  `interval_seconds` INT          NOT NULL DEFAULT 300,
  `overlap_seconds`  INT          NOT NULL DEFAULT 60,
  `max_records`      INT          NOT NULL DEFAULT 2000,
  `timeout_seconds`  INT          NOT NULL DEFAULT 30,
  `repeat_hours`     INT          NOT NULL DEFAULT 24,
  `ineffective_hits` INT          NOT NULL DEFAULT 3 COMMENT '已封 IP 窗口内仍命中 ≥N 次判定封禁未生效',
  `mode`             VARCHAR(16)  NOT NULL DEFAULT 'dry-run',
  `notify`           JSON         NULL COMMENT '通知：{enabled,feishu_url,min_would_block,max_items}',
  `thresholds`       JSON         NULL COMMENT '形状阈值：{ips_observed:{targets,ports,domains,hits},waf_observed:{...}}',
  `updated_by`       VARCHAR(64)  NULL,
  `updated_at`       DATETIME(3)  NOT NULL DEFAULT CURRENT_TIMESTAMP(3) ON UPDATE CURRENT_TIMESTAMP(3),
  PRIMARY KEY (`id`)
) ENGINE=InnoDB COMMENT='日志巡检配置（单行）';

-- 巡检「规则 → IP」白名单：针对某条规则加白的 IP 不再因此规则候选（其它规则照常）
CREATE TABLE IF NOT EXISTS `patrol_rule_whitelist` (
  `id`         BIGINT      NOT NULL AUTO_INCREMENT,
  `rule_key`   VARCHAR(64) NOT NULL COMMENT 'IP 规则 key，如 auth_redirect_scan',
  `ip_value`   VARCHAR(64) NOT NULL,
  `remark`     VARCHAR(255) NULL,
  `created_by` VARCHAR(64) NULL,
  `created_at` DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  PRIMARY KEY (`id`),
  UNIQUE KEY `uk_patrol_rule_wl` (`rule_key`, `ip_value`),
  KEY `idx_patrol_rule_wl_ip` (`ip_value`)
) ENGINE=InnoDB COMMENT='巡检规则级 IP 白名单';

-- 巡检日报 / 周报 / 月报：按周期聚合巡检统计并附 AI 总结；只保留一个月左右
-- （日报 30 天、周报 4 份、月报 2 份），每日清理任务删除过期行，不做长期归档
CREATE TABLE IF NOT EXISTS `patrol_report` (
  `id`           BIGINT      NOT NULL AUTO_INCREMENT,
  `report_type`  VARCHAR(16) NOT NULL COMMENT 'daily / weekly / monthly',
  `period_key`   VARCHAR(16) NOT NULL COMMENT '2026-12-26 / 2026-W52 / 2026-12',
  `period_start` DATETIME(3) NOT NULL COMMENT '统计区间起点（UTC，左闭）',
  `period_end`   DATETIME(3) NOT NULL COMMENT '统计区间终点（UTC，右开）',
  `status`       VARCHAR(16) NOT NULL DEFAULT 'ok' COMMENT 'ok / empty',
  `stats`        JSON        NULL COMMENT '聚合统计：轮次/候选/判定分布/规则 Top/重点 IP',
  `ai_analysis`  JSON        NULL COMMENT 'AI 总结：状态/风险等级/总结/要点/建议',
  `generated_by` VARCHAR(64) NULL,
  `generated_at` DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  PRIMARY KEY (`id`),
  UNIQUE KEY `uk_patrol_report_period` (`report_type`, `period_key`),
  KEY `idx_patrol_report_type_end` (`report_type`, `period_end`)
) ENGINE=InnoDB COMMENT='巡检日报/周报/月报';

-- 人机对话（自然语言查询）：会话 + 消息。payload 存渲染块，dsl 存解析结果
CREATE TABLE IF NOT EXISTS `chat_session` (
  `id`            BIGINT      NOT NULL AUTO_INCREMENT,
  `username`      VARCHAR(64) NOT NULL,
  `title`         VARCHAR(120) NOT NULL DEFAULT '新对话' COMMENT '首问截断',
  `message_count` INT         NOT NULL DEFAULT 0,
  `created_at`    DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  `updated_at`    DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3) ON UPDATE CURRENT_TIMESTAMP(3),
  PRIMARY KEY (`id`),
  KEY `idx_chat_session_user` (`username`)
) ENGINE=InnoDB COMMENT='人机对话会话';

CREATE TABLE IF NOT EXISTS `chat_message` (
  `id`         BIGINT      NOT NULL AUTO_INCREMENT,
  `session_id` BIGINT      NOT NULL,
  `role`       VARCHAR(16) NOT NULL COMMENT 'user / assistant',
  `content`    TEXT        NOT NULL COMMENT '问题原文或结论正文',
  `blocks`     JSON        NULL COMMENT '渲染块：[{type,title,...}]',
  `route`      VARCHAR(16) NULL COMMENT 'db / log / clarify',
  `dsl`        JSON        NULL COMMENT '当次解析出的 DSL，复盘用',
  `trace`      JSON        NULL COMMENT '编译后的 SQL / MCP 检索说明',
  `elapsed_ms` INT         NOT NULL DEFAULT 0,
  `created_at` DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  PRIMARY KEY (`id`),
  KEY `idx_chat_msg_session` (`session_id`)
) ENGINE=InnoDB COMMENT='人机对话消息';

-- 系统运行期配置（key/value）：告警接口来源 IP 白名单等，页面保存即生效
CREATE TABLE IF NOT EXISTS `system_setting` (
  `id`         BIGINT      NOT NULL AUTO_INCREMENT,
  `skey`       VARCHAR(64) NOT NULL COMMENT '配置键，如 alert_ip_allowlist',
  `svalue`     TEXT        NOT NULL COMMENT '配置值；列表类用换行分隔',
  `updated_by` VARCHAR(64) NULL,
  `updated_at` DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3) ON UPDATE CURRENT_TIMESTAMP(3),
  PRIMARY KEY (`id`),
  UNIQUE KEY `uk_setting_key` (`skey`)
) ENGINE=InnoDB COMMENT='系统运行期配置';

-- LBA 登录行为分析：用户 × 小时预聚合（lba-collector 每 5 分钟增量合并）
CREATE TABLE IF NOT EXISTS `lba_user_hourly` (
  `id`           BIGINT       NOT NULL AUTO_INCREMENT,
  `username`     VARCHAR(64)  NOT NULL COMMENT '账号（匿名词不落库）',
  `display_name` VARCHAR(64)  NULL,
  `bucket`       DATETIME     NOT NULL COMMENT '小时起点（UTC）',
  `requests`     INT          NOT NULL DEFAULT 0 COMMENT '窗口内请求数（增量去重）',
  `fails`        INT          NOT NULL DEFAULT 0 COMMENT '401/403 计数',
  `ips`          TEXT         NULL COMMENT 'JSON {ip: {first,last,internal,country,city,isp}}',
  `devices`      TEXT         NULL COMMENT 'JSON {device_key: {ua_class,browser,...}}',
  `domains`      TEXT         NULL COMMENT 'JSON {dst_domain: count}',
  `events`       TEXT         NULL COMMENT 'JSON 时间线快照，封顶 200',
  `event_keys`   TEXT         NULL COMMENT 'JSON 事件去重键，封顶 1000',
  `last_active`  DATETIME     NOT NULL,
  `created_at`   DATETIME(3)  NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  `updated_at`   DATETIME(3)  NOT NULL DEFAULT CURRENT_TIMESTAMP(3) ON UPDATE CURRENT_TIMESTAMP(3),
  PRIMARY KEY (`id`),
  UNIQUE KEY `uk_lba_user_hour` (`username`, `bucket`),
  KEY `idx_lba_user_hour_bucket` (`bucket`),
  KEY `idx_lba_user_hour_last_active` (`last_active`),
  KEY `idx_lba_user_hour_scan` (`bucket`, `username`, `requests`, `fails`, `last_active`)
) ENGINE=InnoDB COMMENT='LBA 用户小时聚合';

-- LBA 设备台账：一台物理终端一行（user × terminal_class）
-- 台账让「识别设备数量」成为一条 COUNT，不再解析 lba_user_hourly.devices JSON；
-- device_key = sha1(username|terminal_class)，不含浏览器与版本（2026-12-06）。
CREATE TABLE IF NOT EXISTS `lba_device_registry` (
  `id`             BIGINT       NOT NULL AUTO_INCREMENT,
  `username`       VARCHAR(64)  NOT NULL COMMENT '账号',
  `device_key`     VARCHAR(64)  NOT NULL COMMENT 'sha1(username|platform)',
  `terminal_class` VARCHAR(16)  NOT NULL DEFAULT 'unknown' COMMENT '一级：pc/mobile/other/unknown',
  `platform`       VARCHAR(16)  NULL COMMENT '二级：windows/macos/linux/android/ios/harmony',
  `channel`        VARCHAR(16)  NULL COMMENT '三级：最近入口 feishu/chrome/edge/safari',
  `ua_class`       VARCHAR(24)  NULL COMMENT '细分客户端类型（展示用）',
  `browser`        VARCHAR(32)  NULL,
  `browser_ver`    VARCHAR(16)  NULL,
  `ua_raw`         VARCHAR(512) NULL,
  `browsers`       TEXT         NULL COMMENT 'JSON 该终端用过的浏览器集合',
  `managed`        VARCHAR(16)  NOT NULL DEFAULT 'unknown',
  `first_seen`     DATETIME     NOT NULL COMMENT '首次活跃（UTC）',
  `last_seen`      DATETIME     NOT NULL COMMENT '最后活跃（UTC），窗口统计走此列',
  `created_at`     DATETIME(3)  NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  `updated_at`     DATETIME(3)  NOT NULL DEFAULT CURRENT_TIMESTAMP(3) ON UPDATE CURRENT_TIMESTAMP(3),
  PRIMARY KEY (`id`),
  UNIQUE KEY `uk_lba_device` (`username`, `device_key`),
  KEY `idx_lba_device_last_seen` (`last_seen`),
  KEY `idx_lba_device_terminal` (`terminal_class`),
  KEY `idx_lba_device_platform` (`platform`)
) ENGINE=InnoDB COMMENT='LBA 设备台账（物理终端）';

-- LBA 加白规则（读时匹配，命中不参与风险统计；缓存键带规则指纹，改规则立即生效）
CREATE TABLE IF NOT EXISTS `lba_whitelist_rule` (
  `id`          BIGINT      NOT NULL AUTO_INCREMENT,
  `name`        VARCHAR(64)  NOT NULL COMMENT '规则名称',
  `field`       VARCHAR(32)  NOT NULL COMMENT '匹配字段 ua_class/ua_raw/browser/username/src_ip/country/dst_domain/app_id/url',
  `operator`    VARCHAR(16)  NOT NULL COMMENT '匹配方式 eq/in/contains/prefix/regex/cidr',
  `value`       VARCHAR(255) NOT NULL COMMENT '匹配值，in 逗号分隔',
  `scope`       VARCHAR(16)  NOT NULL DEFAULT 'device' COMMENT '作用层级 device/ip/event',
  `enabled`     SMALLINT     NOT NULL DEFAULT 1 COMMENT '1 启用 0 停用',
  `builtin`     SMALLINT     NOT NULL DEFAULT 0 COMMENT '1 内置预设（可停用不可删）',
  `remark`      VARCHAR(255) NULL,
  `created_by`  VARCHAR(64)  NULL,
  `created_at`  DATETIME(3)  NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  `updated_at`  DATETIME(3)  NOT NULL DEFAULT CURRENT_TIMESTAMP(3) ON UPDATE CURRENT_TIMESTAMP(3),
  PRIMARY KEY (`id`),
  KEY `idx_lba_wl_enabled` (`enabled`)
) ENGINE=InnoDB COMMENT='LBA 加白规则';

-- LBA 采集器状态（按源一行）：增量水位 + 最近一轮结果
CREATE TABLE IF NOT EXISTS `lba_collect_state` (
  `id`            BIGINT      NOT NULL AUTO_INCREMENT,
  `source_code`   VARCHAR(32) NOT NULL COMMENT 'ztna',
  `watermark`     DATETIME    NULL COMMENT '已合并记录的最大 seen_at',
  `last_run_at`   DATETIME    NULL,
  `last_status`   VARCHAR(16) NULL COMMENT 'ok / error / skipped',
  `last_message`  VARCHAR(255) NULL,
  `last_fetched`  BIGINT      NOT NULL DEFAULT 0 COMMENT '最近一轮上游取回条数（区分上游空/解析丢）',
  `last_users`    BIGINT      NOT NULL DEFAULT 0 COMMENT '最近一轮入表用户数',
  `last_anonymous` BIGINT     NOT NULL DEFAULT 0 COMMENT '最近一轮无身份字段（匿名）条数',
  `fetched_total` BIGINT      NOT NULL DEFAULT 0,
  `created_at`    DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  `updated_at`    DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3) ON UPDATE CURRENT_TIMESTAMP(3),
  PRIMARY KEY (`id`),
  UNIQUE KEY `uk_lba_collect_source` (`source_code`)
) ENGINE=InnoDB COMMENT='LBA 采集器状态';

-- 边界安全产品（IPS/WAF/NTA）源 × 小时预聚合（edge-collector 落库，页面只读本地）
CREATE TABLE IF NOT EXISTS `edge_event_hourly` (
  `id`           BIGINT       NOT NULL AUTO_INCREMENT,
  `source_code`  VARCHAR(32)  NOT NULL COMMENT 'ips / waf / nta',
  `bucket`       DATETIME     NOT NULL COMMENT '小时起点（UTC）',
  `requests`     INT          NOT NULL DEFAULT 0 COMMENT '窗口内事件数（事件键去重）',
  `src_ips`      TEXT         NULL COMMENT 'JSON {攻击IP: count}——真实攻击源',
  `proxy_ips`    TEXT         NULL COMMENT 'JSON {代理IP: count}——未配可信代理白名单时单列，不进攻击榜',
  `actions`      TEXT         NULL COMMENT 'JSON {action 原值: count}',
  `severities`   TEXT         NULL COMMENT 'JSON {severity 原值: count}',
  `ip_detail`    TEXT         NULL COMMENT 'JSON {IP: {d:目标IP, a:动作桶, c:攻击类别, r:规则名}}——Top IP 明细',
  `event_keys`   TEXT         NULL COMMENT 'JSON 事件去重键，封顶 1000',
  `last_active`  DATETIME     NOT NULL,
  `created_at`   DATETIME(3)  NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  `updated_at`   DATETIME(3)  NOT NULL DEFAULT CURRENT_TIMESTAMP(3) ON UPDATE CURRENT_TIMESTAMP(3),
  PRIMARY KEY (`id`),
  UNIQUE KEY `uk_edge_source_hour` (`source_code`, `bucket`),
  KEY `idx_edge_hour_bucket` (`bucket`),
  KEY `idx_edge_hour_source` (`source_code`, `bucket`)
) ENGINE=InnoDB COMMENT='边界安全产品事件小时预聚合';

-- 边界采集器状态（按源一行）：增量水位 + 最近一轮结果
CREATE TABLE IF NOT EXISTS `edge_collect_state` (
  `id`            BIGINT      NOT NULL AUTO_INCREMENT,
  `source_code`   VARCHAR(32) NOT NULL COMMENT 'ips / waf / nta',
  `watermark`     DATETIME    NULL COMMENT '已合并记录的最大 seen_at',
  `last_run_at`   DATETIME    NULL,
  `last_status`   VARCHAR(16) NULL COMMENT 'ok / error / skipped',
  `last_message`  VARCHAR(255) NULL,
  `fetched_total` BIGINT      NOT NULL DEFAULT 0,
  `created_at`    DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  `updated_at`    DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3) ON UPDATE CURRENT_TIMESTAMP(3),
  PRIMARY KEY (`id`),
  UNIQUE KEY `uk_edge_collect_source` (`source_code`)
) ENGINE=InnoDB COMMENT='边界采集器状态';

-- AI 外发审计：每次真正发出模型的调用一行，回答「发给了谁、发了哪几类字段、
-- 发出去多少字符」。字段清单只记逻辑名不记值，避免审计表变成第二个泄露点。
CREATE TABLE IF NOT EXISTS `ai_call_log` (
  `id`          BIGINT       NOT NULL AUTO_INCREMENT,
  `purpose`     VARCHAR(64)  NOT NULL COMMENT '用途，如 inspection_summary',
  `level`       VARCHAR(16)  NOT NULL COMMENT 'summary / feature',
  `provider`    VARCHAR(32)  NOT NULL COMMENT 'ark / openai / compatible',
  `model`       VARCHAR(64)  NOT NULL,
  `status`      VARCHAR(16)  NOT NULL COMMENT 'ok / blocked / failed / skipped',
  `fields`      JSON         NULL COMMENT '发送字段的逻辑名',
  `chars_in`    INT          NOT NULL DEFAULT 0,
  `chars_out`   INT          NOT NULL DEFAULT 0,
  `redactions`  INT          NOT NULL DEFAULT 0 COMMENT '脱敏处数',
  `sensitive`   JSON         NULL COMMENT '出口复检命中的模式名',
  `duration_ms` INT          NOT NULL DEFAULT 0,
  `prompt_hash` VARCHAR(64)  NULL,
  `reply_hash`  VARCHAR(64)  NULL,
  `error`       VARCHAR(255) NULL,
  `created_at`  DATETIME(3)  NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  PRIMARY KEY (`id`),
  KEY `idx_ai_call_created` (`created_at`),
  KEY `idx_ai_call_purpose` (`purpose`, `created_at`)
) ENGINE=InnoDB COMMENT='AI 外发审计';

-- 恶意域名台账（微步 IPS 出向 DNS 威胁等）：只备查、不封禁，按域名去重累计
CREATE TABLE IF NOT EXISTS `threat_domain` (
  `id`           BIGINT       NOT NULL AUTO_INCREMENT,
  `domain`       VARCHAR(255) NOT NULL COMMENT '归一后的域名（onesig_object）',
  `threat_names` VARCHAR(255) NULL COMMENT '威胁分类（onesig_threat_name，多值逗号拼接）',
  `app_name`     VARCHAR(32)  NULL COMMENT '威胁类型（onesig_app_name，如 dns）',
  `hit_count`    INT          NOT NULL DEFAULT 0,
  `first_seen`   DATETIME     NULL,
  `last_seen`    DATETIME     NULL,
  `last_src_ip`  VARCHAR(64)  NULL COMMENT '出向日志里的客户端来源 IP',
  `source_label` VARCHAR(128) NULL COMMENT '来源展示名，如 微步 IPS · 出向',
  `sample`       JSON         NULL COMMENT '最近一次命中的原始字段摘录（证据）',
  `created_at`   DATETIME(3)  NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  `updated_at`   DATETIME(3)  NOT NULL DEFAULT CURRENT_TIMESTAMP(3) ON UPDATE CURRENT_TIMESTAMP(3),
  PRIMARY KEY (`id`),
  UNIQUE KEY `uk_threat_domain` (`domain`),
  KEY `idx_threat_domain_last_seen` (`last_seen`)
) ENGINE=InnoDB COMMENT='恶意域名台账（只备查不封禁）';

-- 恶意域名采集配置 + 增量水位（单行）：复用已有数据源的 stream_id，用自己的 query/列名
CREATE TABLE IF NOT EXISTS `threat_domain_setting` (
  `id`               TINYINT      NOT NULL DEFAULT 1,
  `enabled`          TINYINT      NOT NULL DEFAULT 1,
  `source_code`      VARCHAR(16)  NOT NULL DEFAULT 'ips',
  `stream_id`        VARCHAR(64)  NOT NULL DEFAULT '' COMMENT '留空=取 source_code 对应数据源的 stream_id',
  `query`            VARCHAR(255) NOT NULL DEFAULT 'onesig_app_name:dns',
  `domain_field`     VARCHAR(64)  NOT NULL DEFAULT 'onesig_object',
  `threat_field`     VARCHAR(64)  NOT NULL DEFAULT 'onesig_threat_name',
  `app_field`        VARCHAR(64)  NOT NULL DEFAULT 'onesig_app_name',
  `src_ip_field`     VARCHAR(64)  NOT NULL DEFAULT '' COMMENT '留空=按常见来源 IP 列自动取',
  `source_label`     VARCHAR(128) NOT NULL DEFAULT '' COMMENT '清单「来源」展示名，留空=数据源 label',
  `interval_seconds` INT          NOT NULL DEFAULT 300,
  `backfill_days`    INT          NOT NULL DEFAULT 7,
  `record_src_ip`    TINYINT      NOT NULL DEFAULT 1,
  `cursor_end`       DATETIME     NULL COMMENT '已处理到的窗口终点（增量水位）',
  `last_run_at`      DATETIME     NULL,
  `last_status`      VARCHAR(16)  NULL COMMENT 'ok / error / skipped',
  `last_message`     VARCHAR(255) NULL,
  `last_fetched`     INT          NOT NULL DEFAULT 0,
  `last_new`         INT          NOT NULL DEFAULT 0,
  `last_changed`     INT          NOT NULL DEFAULT 0,
  `updated_by`       VARCHAR(64)  NULL,
  `updated_at`       DATETIME(3)  NOT NULL DEFAULT CURRENT_TIMESTAMP(3) ON UPDATE CURRENT_TIMESTAMP(3),
  PRIMARY KEY (`id`)
) ENGINE=InnoDB COMMENT='恶意域名采集配置与增量水位';

-- 配置备份快照：导入前自动留底与手动保存，供一键回滚（不含任何密钥）
CREATE TABLE IF NOT EXISTS `config_snapshot` (
  `id`         BIGINT       NOT NULL AUTO_INCREMENT,
  `source`     VARCHAR(24)  NOT NULL DEFAULT 'manual' COMMENT 'manual / auto_before_import',
  `label`      VARCHAR(128) NULL COMMENT '备注/来源说明',
  `payload`    JSON         NULL COMMENT '配置备份 payload（流配置/巡检策略/规则白名单）',
  `summary`    JSON         NULL COMMENT '摘要：分组计数与校验和',
  `created_by` VARCHAR(64)  NULL,
  `created_at` DATETIME(3)  NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  PRIMARY KEY (`id`),
  KEY `idx_config_snapshot_time` (`created_at`)
) ENGINE=InnoDB COMMENT='配置备份快照（导入留底/手动快照）';
