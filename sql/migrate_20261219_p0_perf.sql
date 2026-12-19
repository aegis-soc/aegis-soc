-- ---------------------------------------------------------------------------
-- 迁移：P0 容量/性能索引（2026-12-19）
--
-- 背景：
--   1) alert_event 缺 created_at 索引：处置率趋势、封禁缺口归因、首页今日告警
--      以及 AI 巡检都按 created_at / status+created_at 过滤；告警表到几十万后
--      每次都全表扫（巡检同步接口易超时）。
--   2) lba_user_hourly 只有 bucket / last_active / (username,bucket) 索引：
--      _candidate_usernames 与 _store_global_stats 需要对 bucket 范围做
--      COUNT(DISTINCT username)/SUM(requests)/SUM(fails)/MAX(last_active)，
--      没有覆盖索引就要回表把 ips/devices/events 这些大 TEXT 读出来。
--
-- 执行方式（生产库，先备份；deploy.sh 会自动跑 sql/migrate_*.sql）：
--   mysql -u aegis -p aegis_soc < sql/migrate_20261219_p0_perf.sql
-- 可重复执行：每一步先查 information_schema 判断索引是否已存在。
-- 大表加索引会占用 IO，建议低峰执行；老代码在索引建好前仍可运行（只是慢）。
-- ---------------------------------------------------------------------------

SET @sql = (SELECT IF(
  (SELECT COUNT(*) FROM information_schema.STATISTICS
    WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'alert_event'
      AND INDEX_NAME = 'idx_alert_created') = 0,
  'ALTER TABLE `alert_event` ADD KEY `idx_alert_created` (`created_at`)',
  'SELECT 1'));
PREPARE stmt FROM @sql; EXECUTE stmt; DEALLOCATE PREPARE stmt;

SET @sql = (SELECT IF(
  (SELECT COUNT(*) FROM information_schema.STATISTICS
    WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'alert_event'
      AND INDEX_NAME = 'idx_alert_status_created') = 0,
  'ALTER TABLE `alert_event` ADD KEY `idx_alert_status_created` (`status`, `created_at`)',
  'SELECT 1'));
PREPARE stmt FROM @sql; EXECUTE stmt; DEALLOCATE PREPARE stmt;

SET @sql = (SELECT IF(
  (SELECT COUNT(*) FROM information_schema.STATISTICS
    WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'lba_user_hourly'
      AND INDEX_NAME = 'idx_lba_user_hour_scan') = 0,
  'ALTER TABLE `lba_user_hourly` ADD KEY `idx_lba_user_hour_scan` (`bucket`, `username`, `requests`, `fails`, `last_active`)',
  'SELECT 1'));
PREPARE stmt FROM @sql; EXECUTE stmt; DEALLOCATE PREPARE stmt;
