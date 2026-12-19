-- ---------------------------------------------------------------------------
-- 迁移：巡检页/首页历史查询性能索引（2026-12-19）
--
-- 背景：
--   日志巡检每 5 分钟一轮，patrol_candidate 每轮最多 200 行，长期累积到
--   几十万/百万行后：
--   1) 封禁分层统计（GET /ioc/stats/ban-layers，巡检页与首页都会调）按
--      decision + created_at 过滤/分组，但表上没有对应索引，每次都全表扫；
--   2) ioc_indicator 按 ioc_type + created_at 统计第一/二层封禁量，同样缺
--      (ioc_type, created_at) 复合索引（只有单列 idx_ioc_type）。
--   随之补充复合索引，让上述查询走索引范围扫描而不是全表扫描。
--
-- 执行方式（生产库，先备份；deploy.sh 会自动跑 sql/migrate_*.sql）：
--   mysql -u aegis -p aegis_soc < sql/migrate_20261219_patrol_perf.sql
-- 本脚本可重复执行：每一步都先判断索引是否已存在。
-- 大表加索引会锁元数据并占用 IO，建议在低峰执行；索引建好前老代码仍可运行
-- （只是巡检页/首页继续慢）。
-- ---------------------------------------------------------------------------

SET @sql = (SELECT IF(
  (SELECT COUNT(*) FROM information_schema.STATISTICS
    WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'patrol_candidate'
      AND INDEX_NAME = 'idx_patrol_decision_created') = 0,
  'ALTER TABLE `patrol_candidate` ADD KEY `idx_patrol_decision_created` (`decision`, `created_at`)',
  'SELECT 1'));
PREPARE stmt FROM @sql; EXECUTE stmt; DEALLOCATE PREPARE stmt;

SET @sql = (SELECT IF(
  (SELECT COUNT(*) FROM information_schema.STATISTICS
    WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'ioc_indicator'
      AND INDEX_NAME = 'idx_ioc_type_created') = 0,
  'ALTER TABLE `ioc_indicator` ADD KEY `idx_ioc_type_created` (`ioc_type`, `created_at`)',
  'SELECT 1'));
PREPARE stmt FROM @sql; EXECUTE stmt; DEALLOCATE PREPARE stmt;
