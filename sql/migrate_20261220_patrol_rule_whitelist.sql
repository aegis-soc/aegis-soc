-- ---------------------------------------------------------------------------
-- 迁移：巡检「规则 → IP」白名单（2026-12-20）
--
-- 背景：
--   历史候选 IP 行提供「加白」按钮：针对命中的规则（如 auth_redirect_scan）
--   把 IP 加白，后续巡检该规则不再把它列为候选；同一 IP 命中的其它规则照常
--   判定。独立表而不是 patrol_setting 的 JSON：需要唯一键防重、按 IP 反查与
--   创建人/备注留痕。
--
-- 执行方式（生产库，先备份；deploy.sh 会自动跑 sql/migrate_*.sql）：
--   mysql -u aegis -p aegis_soc < sql/migrate_20261220_patrol_rule_whitelist.sql
-- 可重复执行：CREATE TABLE IF NOT EXISTS；bootstrap 也会为老库自动补建该表。
-- ---------------------------------------------------------------------------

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
