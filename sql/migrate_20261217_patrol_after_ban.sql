-- ---------------------------------------------------------------------------
-- 迁移：巡检候选落库「封禁未生效」的封后命中证据（2026-12-17）
--
-- 背景：
--   原先按钮取整轮日志 first_seen/last_seen 与封禁时间比较，且阈值用的是窗口
--   总命中数：封前记录（告警先到、封禁后到）也被算进「仍命中」，显示成
--   「封后首次出现 14:39:34 / 封前 2 分钟」的负间隔并误报未生效。
--   改为逐条日志按封禁下发时间切分，只统计严格晚于封禁时间的封后命中，并把
--   判定当时的封禁时间/来源/封后命中数与首末时间落库，避免后续重封漂移。
--
-- 执行方式（生产库，先备份）：
--   mysql -u aegis -p aegis_soc < sql/migrate_20261217_patrol_after_ban.sql
-- 本脚本可重复执行：每一步都先判断列是否存在。
-- ---------------------------------------------------------------------------

SET @sql = (SELECT IF(
  (SELECT COUNT(*) FROM information_schema.COLUMNS
    WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'patrol_candidate' AND COLUMN_NAME = 'banned_at') = 0,
  'ALTER TABLE `patrol_candidate` ADD COLUMN `banned_at` DATETIME(3) NULL COMMENT ''判定未生效时的封禁下发时间'' AFTER `last_seen`',
  'SELECT 1'));
PREPARE stmt FROM @sql; EXECUTE stmt; DEALLOCATE PREPARE stmt;

SET @sql = (SELECT IF(
  (SELECT COUNT(*) FROM information_schema.COLUMNS
    WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'patrol_candidate' AND COLUMN_NAME = 'banned_source') = 0,
  'ALTER TABLE `patrol_candidate` ADD COLUMN `banned_source` VARCHAR(32) NULL COMMENT ''封禁来源（判定当时）'' AFTER `banned_at`',
  'SELECT 1'));
PREPARE stmt FROM @sql; EXECUTE stmt; DEALLOCATE PREPARE stmt;

SET @sql = (SELECT IF(
  (SELECT COUNT(*) FROM information_schema.COLUMNS
    WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'patrol_candidate' AND COLUMN_NAME = 'after_ban_hits') = 0,
  'ALTER TABLE `patrol_candidate` ADD COLUMN `after_ban_hits` INT NULL COMMENT ''封后仍命中条数（仅严格晚于 banned_at 的日志）'' AFTER `banned_source`',
  'SELECT 1'));
PREPARE stmt FROM @sql; EXECUTE stmt; DEALLOCATE PREPARE stmt;

SET @sql = (SELECT IF(
  (SELECT COUNT(*) FROM information_schema.COLUMNS
    WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'patrol_candidate' AND COLUMN_NAME = 'after_ban_first_seen') = 0,
  'ALTER TABLE `patrol_candidate` ADD COLUMN `after_ban_first_seen` DATETIME(3) NULL COMMENT ''封后首次出现'' AFTER `after_ban_hits`',
  'SELECT 1'));
PREPARE stmt FROM @sql; EXECUTE stmt; DEALLOCATE PREPARE stmt;

SET @sql = (SELECT IF(
  (SELECT COUNT(*) FROM information_schema.COLUMNS
    WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'patrol_candidate' AND COLUMN_NAME = 'after_ban_last_seen') = 0,
  'ALTER TABLE `patrol_candidate` ADD COLUMN `after_ban_last_seen` DATETIME(3) NULL COMMENT ''封后最近一次出现'' AFTER `after_ban_first_seen`',
  'SELECT 1'));
PREPARE stmt FROM @sql; EXECUTE stmt; DEALLOCATE PREPARE stmt;
