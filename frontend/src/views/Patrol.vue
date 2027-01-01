<template>
  <div class="page">
    <div class="page-header">
      <div>
        <h2 class="page-title">{{ t('patrol.title') }}</h2>
        <p class="page-desc">{{ t('patrol.desc') }}</p>
      </div>
      <div style="display: flex; gap: 8px">
        <el-button :icon="Tickets" @click="router.push('/patrol-reports')">{{ t('patrol.reports.entry') }}</el-button>
        <el-button :icon="Lock" @click="openGlobalWhitelist">{{ t('patrol.whitelist.globalButton') }}</el-button>
        <el-button :icon="Setting" @click="openConfig">{{ t('patrol.config') }}</el-button>
        <el-button :icon="Connection" :loading="mcpLoading" @click="testMcp">{{ t('patrol.connectivity') }}</el-button>
        <el-button type="primary" :icon="VideoPlay" :loading="running" @click="doRun">{{ t('patrol.runNow') }}</el-button>
      </div>
    </div>

    <el-alert
      v-if="!run" type="info" show-icon :closable="false"
      :title="t('patrol.empty.title')"
      :description="t('patrol.empty.desc')"
      style="margin-bottom: 16px"
    />
    <!-- running 是本轮正在跑（手动或定时）：不能当成错误刷红条，
         只提示「进行中 + 停在哪一步」，进度明细在下方执行日志里 -->
    <el-alert
      v-else-if="isRunning" type="info" show-icon :closable="false"
      :title="t('patrol.exec.runningTitle')"
      :description="lastStepMsg || t('patrol.exec.runningDesc')"
      style="margin-bottom: 16px"
    />
    <el-alert
      v-else-if="run.status !== 'ok'" :type="run.status === 'skipped' ? 'warning' : 'error'"
      show-icon :closable="false" :title="statusText(run.status)"
      :description="run.error || t('patrol.partial')" style="margin-bottom: 16px"
    />

    <el-alert
      v-if="(summary.ineffective || []).length"
      type="warning" show-icon :closable="false"
      :title="t('patrol.ineffective.banner', { n: summary.ineffective.length })"
      :description="t('patrol.ineffective.bannerDesc')" style="margin-bottom: 16px"
    />

    <el-alert
      v-if="coverage.status === 'partial'"
      type="warning" show-icon :closable="false"
      :title="t('patrol.coverage.banner')"
      :description="coverageDetail" style="margin-bottom: 16px"
    />

    <template v-if="run">
      <div class="stat-grid">
        <div class="stat-card">
          <div class="stat-label">{{ t('patrol.stat.window') }}</div>
          <div class="stat-value" style="font-size: 15px">{{ fmtShort(run.window_start) }} → {{ fmtShort(run.window_end) }}</div>
          <div class="stat-hint">{{ t('patrol.stat.overlapHint', { n: summary.window?.overlap_seconds ?? 0 }) }}</div>
        </div>
        <div class="stat-card">
          <div class="stat-label">{{ t('patrol.stat.fetched') }}</div>
          <div class="stat-value">{{ run.fetched }}</div>
          <div class="stat-hint">{{ t('patrol.stat.streamsHint', { n: configuredStreams, ms: run.duration_ms }) }}</div>
        </div>
        <div class="stat-card">
          <div class="stat-label">{{ t('patrol.stat.candidates') }}</div>
          <div class="stat-value">{{ run.candidate_count }}</div>
          <div class="stat-hint">
            {{ t('patrol.stat.proxyHint', { n: summary.proxy_unresolved?.count ?? 0 }) }}
            <template v-if="summary.history?.candidates_added > 0">
              · {{ t('patrol.stat.historyHint', { n: summary.history.candidates_added }) }}
            </template>
            <template v-if="(summary.ignored_non_public ?? 0) > 0">
              · {{ t('patrol.stat.invalidHint', { n: summary.ignored_non_public }) }}
            </template>
          </div>
        </div>
        <div class="stat-card">
          <div class="stat-label">{{ t('patrol.stat.wouldBlock') }}</div>
          <div class="stat-value" :style="{ color: run.would_block ? 'var(--el-color-danger)' : undefined }">{{ run.would_block }}</div>
          <div class="stat-hint">{{ t('patrol.stat.wouldBlockHint') }}</div>
        </div>
        <div class="stat-card">
          <div class="stat-label">{{ t('patrol.stat.blocked') }}</div>
          <div class="stat-value">0</div>
          <div class="stat-hint">{{ t('patrol.stat.blockedHint') }}</div>
        </div>
      </div>

      <!-- AI 异常研判：把本轮脱敏后的告警摘要交给模型，从边界安全产品与访问行为
           视角判断异常。AI 只解释/建议，不改候选与封禁判定；结果随轮次落库。 -->
      <div v-if="run && aiHasInput" class="table-card ai-card" style="margin-bottom: 16px">
        <div class="card-title ai-head">
          <span class="ai-head-left">
            <span>{{ t('patrol.ai.title') }}</span>
            <el-tag v-if="aiAnalysis" size="small" :type="aiStatusTagType" effect="plain">
              {{ aiStatusText }}
            </el-tag>
            <span v-if="aiAnalysis?.status === 'ok' && aiMeta" class="ai-meta">{{ aiMeta }}</span>
          </span>
          <el-button v-if="canRun" size="small" :loading="aiLoading" :disabled="isRunning" @click="rerunAi">
            {{ t('patrol.ai.rerun') }}
          </el-button>
        </div>
        <div class="text-muted ai-hint">{{ t('patrol.ai.hint') }}</div>
        <PatrolAiResult :analysis="aiAnalysis" />
      </div>

      <!-- 凭据盗用专属 AI 复核：把采集阶段已脱敏的原始报文交给模型，逐候选判
           「真盗凭据攻击 / 访问控制误拦 / 存疑」。结论只标注不处置，封不封由人决定；
           开关在「AI 接入」页（ai_credential_review，默认关）。 -->
      <div v-if="run && credAiHasInput" class="table-card ai-card" style="margin-bottom: 16px">
        <div class="card-title ai-head">
          <span class="ai-head-left">
            <span>{{ t('patrol.credAi.title') }}</span>
            <el-tag v-if="credentialAi" size="small" :type="aiTagType(credentialAi)" effect="plain">
              {{ aiRiskText(credentialAi, t, te) }}
            </el-tag>
            <span v-if="credentialAi?.status === 'ok'" class="ai-meta">{{ credAiMeta(credentialAi) }}</span>
          </span>
          <el-button v-if="canRun" size="small" :loading="credAiLoading" :disabled="isRunning" @click="rerunCredAi">
            {{ t('patrol.credAi.rerun') }}
          </el-button>
        </div>
        <div class="text-muted ai-hint">{{ t('patrol.credAi.hint') }}</div>
        <PatrolCredentialAiResult :analysis="credentialAi" />
      </div>

      <!-- 执行日志：默认收起，点标题才展开。巡检是个黑盒——页面上只有「候选 8」时，
           没人回答得了「19 条规则跑没跑」「URL 规则扫了几条」；「候选 0」到底是日志
           干净还是压根没扫到，也只能靠这张表解释。 -->
      <div class="table-card exec-card" style="margin-bottom: 16px">
        <el-collapse v-model="execOpen" class="exec-collapse">
          <el-collapse-item name="exec">
            <template #title>
              <span class="exec-title">{{ t('patrol.exec.title') }}</span>
              <span class="exec-sum">{{ execSummary }}</span>
              <el-tag v-if="isRunning" size="small" type="warning" effect="plain"
                      style="margin-left: 8px">{{ t('patrol.status.running') }}</el-tag>
            </template>
            <div class="exec-meta">
              <span v-for="chip in scanChips" :key="chip" class="exec-chip">{{ chip }}</span>
            </div>
            <div class="exec-sub">{{ t('patrol.exec.rulesHint') }}</div>
            <el-table :data="ruleScan" size="small" max-height="320" class="exec-rules"
                      :row-class-name="ruleRowClass">
              <el-table-column :label="t('patrol.exec.ruleName')" min-width="220">
                <template #default="{ row }">
                  <span>{{ row.name }}</span>
                  <el-tag v-if="row.kind === 'account'" size="small" type="warning"
                          effect="plain" style="margin-left: 6px">{{ t('patrol.exec.accountTag') }}</el-tag>
                </template>
              </el-table-column>
              <el-table-column prop="scope" :label="t('patrol.exec.scope')" width="150" />
              <el-table-column :label="t('patrol.exec.scanned')" width="168" align="right">
                <template #default="{ row }">
                  <span v-if="row.scanned" class="mono">{{ row.scanned.toLocaleString() }} {{ row.unit }}</span>
                  <!-- 扫描量为 0 就直接写「0 条」：写成「未扫到」会让人往
                       「字段没配好」上想，而绝大多数时候是这一类原料本轮真的没有 -->
                  <el-tooltip v-else effect="dark" placement="top"
                              :content="t('patrol.exec.zeroScannedTip')">
                    <span class="exec-zero">0 {{ row.unit }}</span>
                  </el-tooltip>
                  <!-- 打满单轮上限的流：条数只覆盖窗口一部分，不能让「1,638 条」
                       被当成完整量，也不该让「命中 0」显得可疑 -->
                  <el-tooltip v-if="row.truncated" effect="dark" placement="top"
                              :content="t('patrol.exec.truncatedTip', { n: perStreamLimit.toLocaleString() })">
                    <el-tag size="small" type="info" effect="plain"
                            style="margin-left: 6px">{{ t('patrol.exec.truncated') }}</el-tag>
                  </el-tooltip>
                </template>
              </el-table-column>
              <el-table-column :label="t('patrol.exec.hits')" width="132" align="right">
                <template #default="{ row }">
                  <el-tooltip v-if="row.disabled" effect="dark" placement="top"
                              :content="t('patrol.exec.disabledTip')">
                    <el-tag size="small" type="info" effect="plain">{{ t('patrol.exec.disabled') }}</el-tag>
                  </el-tooltip>
                  <template v-else>
                    <!-- 命中 0 有两种：扫到了但原料不够门槛（算术必然），和日志真的干净。
                         不标出来，「高频访问 4 条 / 命中 0」会被当成「没有高频攻击」。 -->
                    <span :class="{ 'exec-hit': row.hits }">{{ row.hits || '—' }}</span>
                    <el-tooltip v-if="row.short" effect="dark" placement="top"
                                :content="t('patrol.exec.starvedTip', {
                                  have: row.scanned.toLocaleString(), unit: row.unit,
                                  floor: row.floor, text: row.floor_text })">
                      <el-tag size="small" type="warning" effect="plain"
                              style="margin-left: 6px">{{ t('patrol.exec.starved') }}</el-tag>
                    </el-tooltip>
                  </template>
                </template>
              </el-table-column>
              <el-table-column prop="weight" :label="t('patrol.exec.weight')" width="72" align="right" />
            </el-table>
            <div class="exec-sub" style="margin-top: 14px">{{ t('patrol.exec.traceHint') }}</div>
            <div ref="execLogRef" class="exec-log">
              <div v-for="s in steps" :key="s.i" class="exec-line" :class="'lv-' + s.level">
                <span class="exec-ms">+{{ (s.ms / 1000).toFixed(2) }}s</span>
                <span class="exec-msg">{{ s.msg }}</span>
              </div>
              <div v-if="!steps.length" class="exec-none">{{ t('patrol.exec.empty') }}</div>
            </div>
          </el-collapse-item>
        </el-collapse>
      </div>

      <div class="table-card" style="margin-bottom: 16px">
        <div class="card-title" style="display: flex; align-items: center; gap: 8px">
          <span>{{ t('patrol.layers.title') }}</span>
          <el-select v-model="layerDays" size="small" style="width: 104px" @change="loadLayers">
            <el-option :label="t('patrol.layers.days7')" :value="7" />
            <el-option :label="t('patrol.layers.days30')" :value="30" />
          </el-select>
          <el-tooltip :content="t('patrol.layers.note')" placement="top">
            <el-icon style="cursor: help; color: var(--el-text-color-secondary)"><InfoFilled /></el-icon>
          </el-tooltip>
        </div>
        <div v-if="layers" class="stat-grid" style="margin-bottom: 0">
          <div class="stat-card">
            <div class="stat-label">{{ t('patrol.layers.first') }}</div>
            <div class="stat-value">{{ layers.first_layer.ips }}</div>
            <div class="stat-hint">{{ t('patrol.layers.firstHint', { n: layers.first_layer.records }) }}</div>
          </div>
          <div class="stat-card">
            <div class="stat-label">{{ t('patrol.layers.second') }}</div>
            <div class="stat-value">{{ layers.second_layer.ips }}</div>
            <div class="stat-hint">{{ t('patrol.layers.secondHint', { n: layers.second_layer.records }) }}</div>
          </div>
          <div class="stat-card">
            <div class="stat-label">{{ t('patrol.layers.overlap') }}</div>
            <div class="stat-value">{{ layers.overlap_ips }}</div>
            <div class="stat-hint">{{ t('patrol.layers.overlapHint') }}</div>
          </div>
          <div class="stat-card">
            <div class="stat-label">{{ t('patrol.layers.unique') }}</div>
            <div class="stat-value" :style="{ color: layers.second_layer_unique_ips ? 'var(--el-color-success)' : undefined }">{{ layers.second_layer_unique_ips }}</div>
            <div class="stat-hint">{{ t('patrol.layers.uniqueHint', { p: Math.round((layers.second_layer_increment_share || 0) * 100) }) }}</div>
          </div>
          <div class="stat-card clickable" @click="openIneffective">
            <div class="stat-label">{{ t('patrol.layers.ineffective') }}</div>
            <div class="stat-value" :style="{ color: layers.ineffective_ip_count ? 'var(--el-color-danger)' : undefined }">{{ layers.ineffective_ip_count || 0 }}</div>
            <div class="stat-hint">{{ t('patrol.layers.ineffectiveHint', { n: layers.ineffective_count || 0 }) }}</div>
          </div>
        </div>
        <div v-else class="text-muted" style="font-size: 12px">{{ t('patrol.layers.empty') }}</div>
      </div>

      <div class="table-card" style="margin-bottom: 16px">
        <div class="card-title" style="display: flex; align-items: center; gap: 8px">
          <span>{{ t('patrol.streams.title') }}</span>
          <el-button link type="primary" size="small" @click="openRules">
            {{ t('patrol.rule.open') }}
          </el-button>
          <el-tooltip :content="t('patrol.rule.openHint')" placement="top">
            <el-icon style="cursor: help; color: var(--el-text-color-secondary)"><InfoFilled /></el-icon>
          </el-tooltip>
        </div>
        <div class="stream-row">
          <div v-for="s in summary.streams || []" :key="s.name" class="stream-chip" :class="{ 'stream-bad': s.error }">
            <span class="stream-name">{{ s.name }}</span>
            <span class="stream-meta">{{ s.error ? t('patrol.streams.readFailed') : s.skipped ? s.skipped : (s.truncated ? t('patrol.streams.truncated', { n: s.fetched }) : t('patrol.streams.count', { n: s.fetched })) }}</span>
            <el-tag v-if="s.log_nature === 'access'" size="small" type="info" effect="plain" style="margin-left: 6px">
              {{ t('patrol.streams.access') }}
            </el-tag>
            <el-tooltip v-if="s.log_nature === 'access'" :content="t('patrol.streams.accessHint')" placement="top">
              <el-icon class="stream-err" style="cursor: help"><InfoFilled /></el-icon>
            </el-tooltip>
            <el-tooltip v-if="s.error" :content="s.error" placement="top">
              <el-icon class="stream-err"><Warning /></el-icon>
            </el-tooltip>
          </div>
          <span v-if="!(summary.streams || []).length" class="text-muted">{{ t('patrol.streams.none') }}</span>
        </div>
        <div v-if="(summary.rules || []).length" class="rule-row">
          <span class="text-muted" style="font-size: 12px">{{ t('patrol.streams.hitRules') }}</span>
          <el-tooltip v-for="r in summary.rules" :key="r.key" :content="ruleTip(r)" placement="top">
            <el-tag size="small" :type="ruleType(r.key)" effect="plain">
              {{ r.name }} × {{ r.count }}
            </el-tag>
          </el-tooltip>
        </div>
        <div v-if="summary.notify?.enabled" class="notify-line">
          <span class="notify-dot" :class="summary.notify.written ? 'ok' : 'skip'"></span>
          <span>{{ notifyText }}</span>
        </div>
      </div>

      <div class="table-card">
        <div class="card-title">{{ t('patrol.candidates.title') }}</div>
        <div class="text-muted" style="font-size: 12px; margin-bottom: 8px">{{ t('patrol.candidates.scope') }}</div>
        <!-- 形状规则（IPS 未阻断 / WAF 放行）的诊断：候选为 0 时要能分清
             「本轮真没攻击」和「有告警但没铺开」。悬停看未达标 IP 的明细。 -->
        <div v-if="shapeNotes.length" class="shape-note" style="margin-bottom: 8px">
          <el-tooltip v-for="note in shapeNotes" :key="note.key" placement="top">
            <template #content>
              <div style="margin-bottom: 4px">{{ t('patrol.shape.hint') }}</div>
              <div v-for="line in note.details" :key="line">{{ line }}</div>
            </template>
            <span class="shape-chip">{{ note.text }}</span>
          </el-tooltip>
        </div>
        <el-table :data="run.candidates" v-loading="loading || candLoading" size="small" :empty-text="t('patrol.candidates.empty')">
          <el-table-column type="expand" width="36">
            <template #default="{ row }">
              <RuleEvidence :rules="row.rules || []" :type-map="RULE_TYPE" />
            </template>
          </el-table-column>
          <el-table-column prop="ip_value" :label="t('patrol.col.ip')" width="176">
            <template #default="{ row }">
              <span class="mono ip-link" :title="t('patrol.ipHistory.tip')"
                    @click.stop="openIpHistory(row.ip_value)">{{ row.ip_value }}</span>
              <el-tag v-if="row.history?.from_history" size="small" type="warning" effect="plain" style="margin-left: 6px">
                {{ t('patrol.col.sourceHistory') }}
              </el-tag>
              <el-tag v-if="credVerdictOf(row.ip_value)" size="small"
                      :type="credVerdictType(credVerdictOf(row.ip_value))" effect="plain"
                      style="margin-left: 6px" :title="t('patrol.credAi.tagTip')">
                {{ credVerdictText(credVerdictOf(row.ip_value)) }}
              </el-tag>
            </template>
          </el-table-column>
          <el-table-column prop="streams" :label="t('patrol.col.streams')" width="120">
            <template #default="{ row }">
              <el-tag v-for="s in (row.streams || '').split(',').filter(Boolean)" :key="s" size="small" style="margin-right: 4px">{{ s }}</el-tag>
            </template>
          </el-table-column>
          <el-table-column prop="hits" :label="t('patrol.col.hits')" width="80" align="right" />
          <el-table-column :label="t('patrol.col.history')" width="140" align="right">
            <template #default="{ row }">
              <template v-if="row.history">
                <span class="mono">{{ row.history.hits_24h }}</span>
                <div class="text-muted" style="font-size: 11px">
                  {{ t('patrol.col.rounds', { n: row.history.rounds_24h, p: Math.round((row.history.persist_ratio || 0) * 100) }) }}
                </div>
              </template>
              <span v-else class="text-muted">—</span>
            </template>
          </el-table-column>
          <el-table-column :label="t('patrol.col.severity')" width="100">
            <template #default="{ row }">
              <el-rate :model-value="row.severity" disabled :max="5" size="small" />
            </template>
          </el-table-column>
          <el-table-column :label="t('patrol.col.reason')" min-width="240">
            <template #default="{ row }">
              <el-tooltip v-for="r in row.rules || []" :key="r.key" :content="ruleTip(r)" placement="top">
                <el-tag size="small" :type="ruleType(r.key)" style="margin: 2px 4px 2px 0">
                  {{ r.name }}<span v-if="r.count > 1"> ×{{ r.count }}</span>
                </el-tag>
              </el-tooltip>
            </template>
          </el-table-column>
          <el-table-column :label="t('patrol.col.decision')" width="160">
            <template #default="{ row }">
              <el-tooltip :content="row.decision_reason || ''" placement="top">
                <el-tag size="small" :type="decisionType(row.decision)">{{ decisionText(row.decision) }}</el-tag>
              </el-tooltip>
            </template>
          </el-table-column>
          <el-table-column :label="t('patrol.col.oper')" width="176">
            <template #default="{ row }">
              <div class="oper-cell">
                <el-button v-if="canManualBan(row.decision) && !isBanned(row.ip_value)"
                           link type="danger" size="small"
                           @click="openBan(row.ip_value, run.id)">{{ t('patrol.ban.button') }}</el-button>
                <el-tag v-else-if="isBanned(row.ip_value)" size="small" type="danger" effect="plain">
                  {{ t('patrol.ban.banned') }}
                </el-tag>
                <!-- 巡检页只回答「这轮命中过谁」；跨黑名单/边界/告警/威胁域名的完整轨迹
                     在全局搜索页，新标签页打开不打断巡检页的筛选和展开状态 -->
                <el-tooltip :content="globalSearchTip('24h')" placement="top">
                  <el-button link type="primary" size="small" :icon="Search"
                             @click="openGlobalSearch(row.ip_value, '24h')">
                    {{ t('patrol.globalSearch.button') }}
                  </el-button>
                </el-tooltip>
              </div>
            </template>
          </el-table-column>
          <el-table-column :label="t('patrol.col.lastSeen')" width="160">
            <template #default="{ row }"><span class="mono text-muted">{{ fmtTime(row.last_seen) }}</span></template>
          </el-table-column>
        </el-table>
      </div>

      <div v-if="(summary.accounts || []).length" class="table-card" style="margin-top: 16px">
        <div class="card-title">
          {{ t('patrol.accounts.title') }}
          <span class="text-muted" style="font-size: 12px; font-weight: 400; margin-left: 6px">
            {{ t('patrol.accounts.total', { n: summary.account_total || (summary.accounts || []).length }) }}
          </span>
        </div>
        <el-alert type="info" :closable="false" show-icon
                  :title="t('patrol.accounts.tip')" style="margin-bottom: 12px" />
        <el-table :data="summary.accounts" size="small">
          <el-table-column type="expand" width="36">
            <template #default="{ row }">
              <RuleEvidence :rules="row.rules || []" />
            </template>
          </el-table-column>
          <el-table-column :label="t('patrol.accounts.account')" width="190">
            <template #default="{ row }">
              <span class="mono">{{ row.account }}</span>
              <div v-if="row.display_name" class="text-muted" style="font-size: 11px">{{ row.display_name }}</div>
            </template>
          </el-table-column>
          <el-table-column :label="t('patrol.accounts.ips')" width="110" align="right">
            <template #default="{ row }">
              <el-tooltip placement="top">
                <template #content>
                  <div v-for="i in row.top_ips || []" :key="i.ip">{{ i.ip }} × {{ i.hits }}</div>
                </template>
                <span>{{ row.ip_count }}</span>
              </el-tooltip>
            </template>
          </el-table-column>
          <el-table-column prop="ua_count" :label="t('patrol.accounts.ua')" width="100" align="right" />
          <el-table-column prop="domain_count" :label="t('patrol.accounts.domains')" width="100" align="right" />
          <el-table-column prop="auth_count" :label="t('patrol.accounts.auth')" width="100" align="right" />
          <el-table-column :label="t('patrol.col.reason')" min-width="240">
            <template #default="{ row }">
              <el-tooltip v-for="r in row.rules || []" :key="r.key" :content="ruleTip(r)" placement="top">
                <el-tag size="small" type="warning" effect="plain" style="margin: 2px 4px 2px 0">
                  {{ r.name }}<span v-if="r.count > 1"> ×{{ r.count }}</span>
                </el-tag>
              </el-tooltip>
            </template>
          </el-table-column>
          <el-table-column :label="t('patrol.accounts.action')" width="220">
            <template #default="{ row }">
              <span class="text-muted" style="font-size: 12px">{{ row.action }}</span>
            </template>
          </el-table-column>
        </el-table>
      </div>

      <div v-if="(summary.ineffective || []).length" class="table-card" style="margin-top: 16px">
        <div class="card-title">{{ t('patrol.ineffective.title') }}</div>
        <el-alert type="warning" :closable="false" show-icon
                  :title="t('patrol.ineffective.tip')" style="margin-bottom: 12px" />
        <el-table :data="summary.ineffective" size="small">
          <el-table-column label="IP" width="140">
            <template #default="{ row }"><span class="mono">{{ row.ip }}</span></template>
          </el-table-column>
          <el-table-column :label="t('patrol.ineffectiveDetail.bannedAt')" width="180">
            <template #default="{ row }">
              <span class="mono">{{ fmtTime(row.banned_at) }}</span>
              <div v-if="row.banned_source_label || row.ban_records" class="text-muted" style="font-size: 11px">
                {{ row.banned_source_label }}<span v-if="row.ban_records"> · {{ t('patrol.ineffectiveDetail.banRecords', { n: row.ban_records }) }}</span>
              </div>
            </template>
          </el-table-column>
          <el-table-column :label="t('patrol.ineffectiveDetail.firstSeen')" width="150">
            <template #default="{ row }"><span class="mono">{{ fmtTime(row.first_seen) }}</span></template>
          </el-table-column>
          <el-table-column :label="t('patrol.ineffectiveDetail.lastSeen')" width="150">
            <template #default="{ row }"><span class="mono">{{ fmtTime(row.last_seen) }}</span></template>
          </el-table-column>
          <el-table-column :label="t('patrol.ineffectiveDetail.gap')" width="130">
            <template #default="{ row }">
            <el-tag size="small" :type="gapOf(row).type">{{ gapOf(row).text }}</el-tag>
            </template>
          </el-table-column>
          <el-table-column prop="hits" :label="t('patrol.col.hits')" width="80" align="right" />
          <el-table-column :label="t('patrol.col.history')" width="90" align="right">
            <template #default="{ row }">
              <span v-if="row.history" class="mono">{{ row.history.hits_24h }}</span>
              <span v-else class="text-muted">—</span>
            </template>
          </el-table-column>
          <el-table-column :label="t('patrol.col.streams')" width="140">
            <template #default="{ row }">
              <el-tag v-for="s in (row.streams || [])" :key="s" size="small" style="margin-right: 4px">{{ s }}</el-tag>
            </template>
          </el-table-column>
          <el-table-column :label="t('patrol.col.decision')" min-width="280">
            <template #default="{ row }"><span class="text-muted">{{ row.reason }}</span></template>
          </el-table-column>
        </el-table>
      </div>
    </template>

    <el-drawer v-model="ineffectiveVisible" :title="t('patrol.ineffectiveDetail.title', { n: layerDays })" size="1080px">
      <el-alert type="warning" :closable="false" show-icon
                :title="t('patrol.ineffectiveDetail.tip')" style="margin-bottom: 12px" />
      <div class="text-muted" style="font-size: 12px; margin-bottom: 12px">
        {{ t('patrol.ineffectiveDetail.desc') }}
      </div>
      <el-table :data="layers?.ineffective_ips || []" size="small" :empty-text="t('patrol.ineffectiveDetail.empty')">
        <el-table-column label="IP" width="140">
          <template #default="{ row }"><span class="mono">{{ row.ip }}</span></template>
        </el-table-column>
        <el-table-column :label="t('patrol.ineffectiveDetail.bannedAt')" width="200">
          <template #default="{ row }">
            <span class="mono">{{ fmtTime(row.ban_at) }}</span>
            <div v-if="row.ban_source_label || row.ban_records" class="text-muted" style="font-size: 11px">
              {{ row.ban_source_label }}<span v-if="row.ban_records"> · {{ t('patrol.ineffectiveDetail.banRecords', { n: row.ban_records }) }}</span>
            </div>
          </template>
        </el-table-column>
        <el-table-column :label="t('patrol.ineffectiveDetail.firstSeen')" width="160">
          <template #default="{ row }"><span class="mono">{{ fmtTime(row.first_seen) }}</span></template>
        </el-table-column>
        <el-table-column :label="t('patrol.ineffectiveDetail.lastSeen')" width="160">
          <template #default="{ row }"><span class="mono">{{ fmtTime(row.last_seen) }}</span></template>
        </el-table-column>
        <el-table-column :label="t('patrol.ineffectiveDetail.gap')" width="140">
          <template #default="{ row }">
            <el-tag size="small" :type="gapOf(row).type">{{ gapOf(row).text }}</el-tag>
          </template>
        </el-table-column>
        <el-table-column :label="t('patrol.ineffectiveDetail.hits')" width="120" align="right">
          <template #default="{ row }">
            <span class="mono">{{ row.hits_total }}</span>
            <span class="text-muted" style="font-size: 11px"> / {{ t('patrol.ineffectiveDetail.rounds', { n: row.rounds }) }}</span>
          </template>
        </el-table-column>
        <el-table-column :label="t('patrol.col.decision')" min-width="240">
          <template #default="{ row }"><span class="text-muted">{{ row.reason }}</span></template>
        </el-table-column>
      </el-table>
    </el-drawer>

    <div class="table-card" style="margin-top: 16px">
      <div class="card-title" style="display: flex; align-items: center; gap: 10px; flex-wrap: wrap">
        <span>{{ t('patrol.recent.title', { n: recent.total || recent.items?.length || 0 }) }}</span>
        <el-radio-group v-model="recentHours" size="small" @change="loadRecent">
          <el-radio-button v-for="opt in RECENT_RANGES" :key="opt.hours" :value="opt.hours">
            {{ opt.label }}
          </el-radio-button>
        </el-radio-group>
        <el-button link type="primary" size="small" :loading="recentLoading" @click="loadRecent">
          {{ t('patrol.recent.refresh') }}
        </el-button>
        <span class="text-muted" style="font-size: 12px; font-weight: 400">
          {{ t('patrol.recent.scope', { rounds: recent.runs_in_window || 0 }) }}
        </span>
      </div>
      <!-- 历史批次一轮一行、绝大多数是 0 候选：想找「这两天有没有 IP 命中过」
           逐页翻根本查不到，所以上面单独按 IP 反向聚合一张表。 -->
      <div class="text-muted" style="font-size: 12px; margin-bottom: 8px">{{ t('patrol.recent.tip') }}</div>
      <el-alert v-if="recent.truncated" type="warning" :closable="false" show-icon style="margin-bottom: 8px"
                :title="t('patrol.recent.truncated', { n: recent.scanned || 0 })" />
      <el-table :data="recent.items || []" v-loading="recentLoading" size="small"
                :empty-text="recentEmptyText">
        <el-table-column type="expand" width="36">
          <template #default="{ row }">
            <RuleEvidence :rules="row.rules || []" :type-map="RULE_TYPE" />
          </template>
        </el-table-column>
        <el-table-column :label="t('patrol.col.ip')" width="176">
          <template #default="{ row }">
            <span class="mono ip-link" :title="t('patrol.ipHistory.tip')"
                  @click.stop="openIpHistory(row.ip_value)">{{ row.ip_value }}</span>
          </template>
        </el-table-column>
        <el-table-column :label="t('patrol.col.streams')" width="120">
          <template #default="{ row }">
            <el-tag v-for="s in row.streams || []" :key="s" size="small" style="margin-right: 4px">{{ s }}</el-tag>
          </template>
        </el-table-column>
        <el-table-column :label="t('patrol.recent.colHits')" width="120" align="right">
          <template #default="{ row }">
            <span class="mono">{{ row.hits_total }}</span>
            <div class="text-muted" style="font-size: 11px">
              {{ t('patrol.recent.colRounds', { n: row.rounds, last: row.hits }) }}
            </div>
          </template>
        </el-table-column>
        <el-table-column :label="t('patrol.col.severity')" width="100">
          <template #default="{ row }">
            <el-rate :model-value="row.severity" disabled :max="5" size="small" />
          </template>
        </el-table-column>
        <el-table-column :label="t('patrol.col.reason')" min-width="240">
          <template #default="{ row }">
            <el-tooltip v-for="r in row.rules || []" :key="r.key" :content="ruleTip(r)" placement="top">
              <el-tag size="small" :type="ruleType(r.key)"
                      :effect="isRuleWhitelisted(r.key, row.ip_value) ? 'plain' : 'light'"
                      style="margin: 2px 4px 2px 0">
                {{ r.name }}<span v-if="r.count > 1"> ×{{ r.count }}</span>
                <span v-if="isRuleWhitelisted(r.key, row.ip_value)"> · {{ t('patrol.whitelist.tag') }}</span>
              </el-tag>
            </el-tooltip>
          </template>
        </el-table-column>
        <el-table-column :label="t('patrol.col.decision')" width="150">
          <template #default="{ row }">
            <el-tooltip :content="row.decision_reason || ''" placement="top">
              <el-tag size="small" :type="decisionType(row.decision)">{{ decisionText(row.decision) }}</el-tag>
            </el-tooltip>
          </template>
        </el-table-column>
        <el-table-column :label="t('patrol.col.oper')" width="200">
          <template #default="{ row }">
            <div class="oper-cell">
              <el-button v-if="canManualBan(row.decision) && !isBanned(row.ip_value)"
                         link type="danger" size="small"
                         @click="openBan(row.ip_value, row.last_run_id)">{{ t('patrol.ban.button') }}</el-button>
              <el-tag v-else-if="isBanned(row.ip_value)" size="small" type="danger" effect="plain">
                {{ t('patrol.ban.banned') }}
              </el-tag>
              <!-- 加白只给「已在黑名单」的 IP：仅在历史轮被标记（24h 内已标记）的 IP
                   并未进黑名单，主动作是封禁；其余误报加白走右上「规则白名单」弹窗 -->
              <el-button v-if="(row.rules || []).length
                               && (isBanned(row.ip_value) || isBlacklistedDecision(row.decision))"
                         link type="warning" size="small"
                         @click="openWhitelist(row)">
                {{ (row.rules || []).some((r) => isRuleWhitelisted(r.key, row.ip_value))
                  ? t('patrol.whitelist.manage') : t('patrol.whitelist.button') }}
              </el-button>
              <!-- 时间范围跟随上方 24h/3d/7d 选项：全局搜索只支持 1h/24h/7d/30d/all，
                   3d 向上取 7d 以覆盖 72h 窗口（见 recentSearchRange） -->
              <el-tooltip :content="globalSearchTip(recentSearchRange())" placement="top">
                <el-button link type="primary" size="small" :icon="Search"
                           @click="openGlobalSearch(row.ip_value, recentSearchRange())">
                  {{ t('patrol.globalSearch.button') }}
                </el-button>
              </el-tooltip>
            </div>
          </template>
        </el-table-column>
        <el-table-column :label="t('patrol.col.lastSeen')" width="160">
          <template #default="{ row }"><span class="mono text-muted">{{ fmtTime(row.last_seen) }}</span></template>
        </el-table-column>
        <el-table-column :label="t('patrol.recent.colBatch')" width="170">
          <template #default="{ row }">
            <span class="mono text-muted">{{ fmtTime(row.last_run_at) }}</span>
            <el-button link type="primary" size="small" @click="openDetail({ id: row.last_run_id })">
              {{ t('patrol.recent.colBatchView') }}
            </el-button>
          </template>
        </el-table-column>
      </el-table>
    </div>

    <div class="table-card" style="margin-top: 16px">
      <div class="card-title">{{ t('patrol.history.title') }}</div>
      <el-table :data="runs" v-loading="loading" size="small" :empty-text="t('patrol.history.empty')">
        <el-table-column type="expand" width="36">
          <template #default="{ row }">
            <div class="hist-ai">
              <div class="hist-ai-head">
                <span class="detail-label" style="margin: 0">{{ t('patrol.ai.title') }}</span>
                <el-tag v-if="row.ai_analysis" size="small" :type="aiTagTypeOf(row.ai_analysis)" effect="plain">
                  {{ aiTextOf(row.ai_analysis) }}
                </el-tag>
                <span v-if="row.ai_analysis?.status === 'ok'" class="ai-meta">{{ aiMetaOf(row.ai_analysis) }}</span>
                <el-button v-if="canRun && row.ai_analysis" link type="primary" size="small"
                           :loading="aiRerunId === row.id" @click="rerunHistoryAi(row)">
                  {{ t('patrol.ai.rerun') }}
                </el-button>
                <el-button link type="primary" size="small" @click="openDetail(row)">
                  {{ t('patrol.detail.title') }}
                </el-button>
              </div>
              <PatrolAiResult :analysis="row.ai_analysis" :empty-text="t('patrol.ai.notTriggered')" />
            </div>
          </template>
        </el-table-column>
        <el-table-column :label="t('patrol.col.time')" width="170">
          <template #default="{ row }"><span class="mono">{{ fmtTime(row.created_at) }}</span></template>
        </el-table-column>
        <el-table-column :label="t('patrol.col.status')" width="120">
          <template #default="{ row }">
            <el-tag size="small" :type="row.status === 'ok' ? 'success' : row.status === 'skipped' ? 'info' : row.status === 'degraded' ? 'warning' : 'danger'">
              {{ statusText(row.status) }}
            </el-tag>
          </template>
        </el-table-column>
        <el-table-column :label="t('patrol.history.colAi')" width="120">
          <template #default="{ row }">
            <el-tag v-if="row.ai_analysis" size="small" :type="aiTagTypeOf(row.ai_analysis)" effect="plain">
              {{ aiTextOf(row.ai_analysis) }}
            </el-tag>
            <span v-else class="text-muted">—</span>
          </template>
        </el-table-column>
        <el-table-column :label="t('patrol.col.window')" min-width="180">
          <template #default="{ row }"><span class="mono text-muted">{{ fmtShort(row.window_start) }} → {{ fmtShort(row.window_end) }}</span></template>
        </el-table-column>
        <el-table-column prop="fetched" :label="t('patrol.col.logs')" width="90" align="right" />
        <el-table-column prop="candidate_count" :label="t('patrol.col.candidateCount')" width="100" align="right" />
        <el-table-column prop="would_block" :label="t('patrol.col.wouldBlock')" width="90" align="right" />
        <el-table-column prop="duration_ms" :label="t('patrol.col.duration')" width="110" align="right" />
        <el-table-column :label="t('patrol.col.actions')" width="90">
          <template #default="{ row }">
            <el-button link type="primary" @click="openDetail(row)">{{ t('patrol.history.view') }}</el-button>
          </template>
        </el-table-column>
      </el-table>
      <div class="pager">
        <el-pagination layout="total, prev, pager, next" :total="total" :page-size="10"
                       :current-page="page" @current-change="(p) => { page = p; loadRuns() }" />
      </div>
    </div>

    <el-dialog v-model="rulesVisible" :title="t('patrol.rule.title')" width="860px">
      <el-alert type="info" :closable="false" show-icon :title="t('patrol.rule.tip')"
                style="margin-bottom: 12px" />
      <el-alert v-if="rulesError" type="error" :closable="false" show-icon
                :title="rulesError" style="margin-bottom: 12px">
        <template #default>
          <el-button link type="primary" size="small" @click="loadRules">
            {{ t('patrol.rule.retry') }}
          </el-button>
        </template>
      </el-alert>
      <el-tabs v-model="ruleTab">
        <el-tab-pane :label="`${t('patrol.rule.ip')} · ${ruleCatalog.ip?.length || 0}`" name="ip">
          <el-table :data="ruleCatalog.ip || []" size="small" max-height="440"
                    v-loading="rulesLoading" :empty-text="t('patrol.rule.empty')">
            <el-table-column :label="t('patrol.rule.name')" min-width="160">
              <template #default="{ row }">
                <el-tag size="small" :type="ruleType(row.key)" effect="plain">{{ row.name }}</el-tag>
              </template>
            </el-table-column>
            <el-table-column :label="t('patrol.rule.status')" width="88">
              <template #default="{ row }">
                <el-tag size="small" :type="row.enabled === false ? 'info' : 'success'"
                        effect="plain">
                  {{ row.enabled === false ? t('patrol.rule.disabled') : t('patrol.rule.enabled') }}
                </el-tag>
              </template>
            </el-table-column>
            <el-table-column prop="scope" :label="t('patrol.rule.scope')" width="130" />
            <el-table-column prop="threshold" :label="t('patrol.rule.threshold')" width="210" />
            <el-table-column prop="weight" :label="t('patrol.rule.weight')" width="70" align="right" />
            <el-table-column prop="desc" :label="t('patrol.rule.desc')" min-width="280" />
          </el-table>
        </el-tab-pane>
        <el-tab-pane :label="`${t('patrol.rule.account')} · ${ruleCatalog.account?.length || 0}`" name="account">
          <el-table :data="ruleCatalog.account || []" size="small" max-height="440"
                    v-loading="rulesLoading" :empty-text="t('patrol.rule.empty')">
            <el-table-column :label="t('patrol.rule.name')" min-width="160">
              <template #default="{ row }"><el-tag size="small" effect="plain">{{ row.name }}</el-tag></template>
            </el-table-column>
            <el-table-column :label="t('patrol.rule.status')" width="88">
              <template #default="{ row }">
                <el-tag size="small" :type="row.enabled === false ? 'info' : 'success'"
                        effect="plain">
                  {{ row.enabled === false ? t('patrol.rule.disabled') : t('patrol.rule.enabled') }}
                </el-tag>
              </template>
            </el-table-column>
            <el-table-column prop="scope" :label="t('patrol.rule.scope')" width="130" />
            <el-table-column prop="threshold" :label="t('patrol.rule.threshold')" width="210" />
            <el-table-column prop="weight" :label="t('patrol.rule.weight')" width="70" align="right" />
            <el-table-column prop="desc" :label="t('patrol.rule.desc')" min-width="280" />
          </el-table>
        </el-tab-pane>
      </el-tabs>
      <template #footer>
        <el-button @click="rulesVisible = false">{{ t('common.action.close') }}</el-button>
      </template>
    </el-dialog>

    <el-dialog v-model="mcpVisible" :title="t('patrol.mcp.title')" width="720px">
      <template v-if="mcpInfo">
        <el-descriptions :column="2" border size="small">
          <el-descriptions-item :label="t('patrol.mcp.server')">{{ mcpInfo.server?.name || '—' }} <span class="text-muted">{{ mcpInfo.server?.version || '' }}</span></el-descriptions-item>
          <el-descriptions-item :label="t('patrol.mcp.protocol')">{{ mcpInfo.protocol_version || '—' }}</el-descriptions-item>
          <el-descriptions-item :label="t('patrol.mcp.transport')">
            <el-tag size="small" :type="mcpInfo.transport === 'sse' ? 'warning' : 'success'">{{ mcpInfo.transport || '—' }}</el-tag>
          </el-descriptions-item>
          <el-descriptions-item :label="t('patrol.mcp.auth')">
            <el-tag size="small" type="info">{{ mcpInfo.auth || '—' }}</el-tag>
            <span class="mono text-muted" style="margin-left: 6px">{{ mcpInfo.token_hint || t('patrol.mcp.noToken') }}</span>
          </el-descriptions-item>
          <el-descriptions-item :label="t('patrol.mcp.url')" :span="2"><span class="mono">{{ mcpInfo.url }}</span></el-descriptions-item>
        </el-descriptions>

        <div class="detail-block">
          <div class="detail-label">{{ t('patrol.mcp.tools', { n: (mcpInfo.tools || []).length }) }}</div>
          <div class="stream-row">
            <el-tag v-for="tool in mcpInfo.tools" :key="tool.name" size="small" effect="plain">{{ tool.name }}</el-tag>
          </div>
        </div>

        <div class="detail-block">
          <div class="detail-label">{{ t('patrol.mcp.streamList') }}</div>
          <el-table :data="mcpInfo.streams || []" size="small" max-height="240">
            <el-table-column :label="t('patrol.mcp.streamId')" width="300">
              <template #default="{ row }">
                <span class="mono clickable" :title="t('patrol.mcp.copyHint')" @click="copyStream(row.id)">{{ row.id }}</span>
              </template>
            </el-table-column>
            <el-table-column prop="title" :label="t('patrol.mcp.streamTitle')" />
            <el-table-column :label="t('patrol.mcp.suggested')" width="120">
              <template #default="{ row }">
                <el-tag v-if="row.suggested" size="small" type="success">{{ row.suggested }}</el-tag>
                <span v-else class="text-muted">—</span>
              </template>
            </el-table-column>
          </el-table>
          <div v-if="(mcpInfo.streams || []).length === 0" class="text-muted" style="font-size: 12px">
            {{ t('patrol.mcp.noStreamList') }}
          </div>
        </div>

        <div class="detail-block">
          <div class="detail-label">{{ t('patrol.mcp.current') }}</div>
          <div class="stream-row">
            <div v-for="c in mcpInfo.configured_streams || []" :key="c.name" class="stream-chip"
                 :class="{ 'stream-bad': c.exists === false }">
              <span class="stream-name">{{ c.name }}</span>
              <span class="mono text-muted">{{ c.stream_id || t('patrol.mcp.unset') }}</span>
              <el-tag v-if="c.exists === false" size="small" type="danger">{{ t('patrol.mcp.missingStream') }}</el-tag>
            </div>
          </div>
        </div>
      </template>
      <template #footer><el-button @click="mcpVisible = false">{{ t('patrol.mcp.close') }}</el-button></template>
    </el-dialog>

    <el-drawer v-model="cfgVisible" :title="t('patrol.cfg.title')" size="800px" :close-on-click-modal="false">
      <el-form v-loading="cfgLoading" :model="form" label-width="140px" label-position="right">
        <el-form-item :label="t('patrol.cfg.enabled')">
          <el-switch v-model="form.enabled" />
          <span class="form-hint" style="margin-left: 10px">{{ t('patrol.cfg.enabledHint') }}</span>
        </el-form-item>

        <el-form-item :label="t('patrol.cfg.url')" required>
          <el-input v-model="form.mcp_url" clearable placeholder="https://graylog.example.com/api/mcp" />
          <div class="form-hint">{{ t('patrol.cfg.urlHint') }}</div>
        </el-form-item>

        <el-form-item :label="t('patrol.cfg.token')">
          <el-input v-model="form.mcp_token" type="password" show-password clearable
                    :placeholder="cfgTokenSet ? t('patrol.cfg.tokenSet', { hint: cfgTokenHint }) : t('patrol.cfg.tokenPlaceholder')" />
          <el-checkbox v-if="cfgTokenSet" v-model="form.clear_token" style="margin-top: 4px">{{ t('patrol.cfg.clearToken') }}</el-checkbox>
          <div class="form-hint">{{ t('patrol.cfg.tokenHint') }}</div>
        </el-form-item>

        <el-form-item :label="t('patrol.cfg.auth')">
          <el-select v-model="form.mcp_auth" style="width: 340px">
            <el-option value="token" :label="t('patrol.cfg.authToken')" />
            <el-option value="bearer" :label="t('patrol.cfg.authBearer')" />
            <el-option value="basic" :label="t('patrol.cfg.authBasic')" />
            <el-option value="raw" :label="t('patrol.cfg.authRaw')" />
            <el-option value="none" :label="t('patrol.cfg.authNone')" />
          </el-select>
        </el-form-item>

        <el-divider content-position="left">{{ t('patrol.cfg.mapping') }}</el-divider>
        <div style="display: flex; align-items: center; gap: 10px; margin-bottom: 8px">
          <el-button size="small" :loading="streamLoading" @click="fetchStreams">{{ t('patrol.cfg.fetch') }}</el-button>
          <span class="form-hint" style="margin: 0">{{ t('patrol.cfg.fetchHint') }}</span>
        </div>
        <el-table :data="form.streams" size="small" border>
          <el-table-column :label="t('patrol.cfg.role')" width="100">
            <template #default="{ row }"><el-tag size="small" effect="plain">{{ row.name }}</el-tag></template>
          </el-table-column>
          <el-table-column :label="t('patrol.cfg.streamId')" width="340">
            <template #default="{ row }">
              <el-select v-model="row.stream_id" filterable allow-create clearable size="small"
                         :placeholder="t('patrol.cfg.selectStream')" style="width: 100%">
                <el-option v-for="opt in streamOptions" :key="opt.id" :value="opt.id"
                           :label="`${opt.title} (${opt.id})`" />
              </el-select>
              <div v-if="streamTitle(row.stream_id)" class="stream-title">{{ streamTitle(row.stream_id) }}</div>
              <div v-else-if="row.stream_id" class="stream-title warn">{{ t('patrol.cfg.notInList') }}</div>
            </template>
          </el-table-column>
          <el-table-column :label="t('patrol.cfg.query')">
            <template #default="{ row }">
              <el-input v-model="row.query" size="small" :placeholder="t('patrol.cfg.queryPlaceholder')" />
            </template>
          </el-table-column>
        </el-table>

        <el-divider content-position="left">{{ t('patrol.cfg.cadence') }}</el-divider>
        <el-row :gutter="12">
          <el-col :span="12">
            <el-form-item :label="t('patrol.cfg.interval')">
              <el-input-number v-model="form.interval_seconds" :min="60" :max="3600" :step="60" controls-position="right" />
              <span class="unit">{{ t('patrol.cfg.second') }}</span>
            </el-form-item>
          </el-col>
          <el-col :span="12">
            <el-form-item :label="t('patrol.cfg.overlap')">
              <el-input-number v-model="form.overlap_seconds" :min="0" :max="600" :step="10" controls-position="right" />
              <span class="unit">{{ t('patrol.cfg.second') }}</span>
            </el-form-item>
          </el-col>
          <el-col :span="12">
            <el-form-item :label="t('patrol.cfg.repeat')">
              <el-input-number v-model="form.repeat_hours" :min="1" :max="720" controls-position="right" />
              <span class="unit">{{ t('patrol.cfg.hour') }}</span>
            </el-form-item>
          </el-col>
          <el-col :span="12">
            <el-form-item :label="t('patrol.cfg.ineffectiveHits')">
              <el-input-number v-model="form.ineffective_hits" :min="1" :max="1000" controls-position="right" />
              <span class="unit">{{ t('patrol.cfg.times') }}</span>
            </el-form-item>
          </el-col>
          <el-col :span="12">
            <el-form-item :label="t('patrol.cfg.maxRecords')">
              <el-input-number v-model="form.max_records" :min="100" :max="10000" :step="100" controls-position="right" />
              <span class="unit">{{ t('patrol.cfg.record') }}</span>
            </el-form-item>
          </el-col>
        </el-row>

        <el-divider content-position="left">{{ t('patrol.cfg.policy.title') }}</el-divider>
        <div class="form-hint" style="margin: -4px 0 10px">{{ t('patrol.cfg.policy.hint') }}</div>
        <!-- 每条规则独立开关 + 可调阈值：关掉的规则不参与判定，也不参与跨窗补建。
             规则名取 /patrols/rules（后端唯一来源），不在前端复制一份中文名。 -->
        <div v-for="group in ['ip', 'account']" :key="group" class="policy-group">
          <div class="policy-group-title">
            {{ group === 'ip' ? t('patrol.cfg.policy.groupIp') : t('patrol.cfg.policy.groupAccount') }}
          </div>
          <div v-for="item in policyByGroup(group)" :key="item.key"
               class="policy-row" :class="{ off: !form.thresholds[item.key]?.enabled }">
            <div class="policy-head">
              <el-switch v-model="form.thresholds[item.key].enabled"
                         :active-value="1" :inactive-value="0" size="small" />
              <span class="policy-name">{{ ruleDisplayName(item.key) }}</span>
              <el-tag v-if="!form.thresholds[item.key]?.enabled" size="small" type="info"
                      effect="plain">{{ t('patrol.cfg.policy.disabled') }}</el-tag>
              <el-tooltip v-if="!item.dims.length" :content="t('patrol.cfg.policy.noThreshold')"
                          placement="top">
                <el-icon class="policy-info"><InfoFilled /></el-icon>
              </el-tooltip>
            </div>
            <div v-if="item.dims.length" class="policy-dims">
              <label v-for="dim in item.dims" :key="dim.key" class="policy-dim">
                <span class="policy-dim-label">{{ dimLabel(item.key, dim.key) }}</span>
                <el-input-number v-model="form.thresholds[item.key][dim.key]"
                                 :min="dim.min" :max="dim.max" size="small"
                                 controls-position="right" />
              </label>
            </div>
            <!-- 排除条件：按告警性质/策略/目标做日志级过滤（当前仅凭据盗用）。
                 字段/匹配选项取后端 ruleCatalog 的 exclusion_options，不在前端复制字典。 -->
            <div v-if="item.exclusions" class="policy-exclusions">
              <div class="policy-exclusions-head">
                <span class="policy-dim-label">{{ t('patrol.cfg.policy.excl.title') }}</span>
                <el-button size="small" link type="primary"
                           :disabled="(form.thresholds[item.key].exclusions || []).length >= exclMax"
                           @click="addExclusion(item.key)">{{ t('patrol.cfg.policy.excl.add') }}</el-button>
              </div>
              <div class="form-hint" style="margin: 2px 0 6px">{{ t('patrol.cfg.policy.excl.hint') }}</div>
              <div v-for="(row, i) in form.thresholds[item.key].exclusions" :key="i" class="excl-row">
                <el-select v-model="row.field" size="small" style="width: 140px"
                           @change="onExclFieldChange(row)">
                  <el-option v-for="f in exclFields" :key="f"
                             :label="t('patrol.cfg.policy.excl.field.' + f)" :value="f" />
                </el-select>
                <el-select v-model="row.match" size="small" style="width: 120px">
                  <el-option v-for="m in exclMatches(row.field)" :key="m"
                             :label="t('patrol.cfg.policy.excl.match.' + m)" :value="m" />
                </el-select>
                <el-input v-model="row.value" size="small" style="width: 220px"
                          :placeholder="t('patrol.cfg.policy.excl.valuePh')" />
                <el-button link type="danger" size="small"
                           @click="form.thresholds[item.key].exclusions.splice(i, 1)">
                  {{ t('patrol.cfg.policy.excl.remove') }}
                </el-button>
              </div>
            </div>
          </div>
        </div>

        <el-divider content-position="left">{{ t('patrol.cfg.notify') }}</el-divider>
        <el-form-item :label="t('patrol.cfg.notifyEnabled')">
          <el-switch v-model="form.notify.enabled" />
          <span class="form-hint" style="margin-left: 10px">{{ t('patrol.cfg.notifyEnabledHint') }}</span>
        </el-form-item>
        <el-form-item :label="t('patrol.cfg.feishu')">
          <el-input v-model="form.notify.feishu_url" clearable
                    :placeholder="notifySet ? t('patrol.cfg.feishuSet', { hint: notifyHint }) : 'https://open.feishu.cn/open-apis/bot/v2/hook/...'" />
          <el-checkbox v-if="notifySet" v-model="form.clear_feishu" style="margin-top: 4px">
            {{ t('patrol.cfg.clearFeishu') }}
          </el-checkbox>
          <div class="form-hint">{{ t('patrol.cfg.feishuHint') }}</div>
        </el-form-item>
        <el-row :gutter="12">
          <el-col :span="12">
            <el-form-item :label="t('patrol.cfg.minWouldBlock')">
              <el-input-number v-model="form.notify.min_would_block" :min="0" :max="200" controls-position="right" />
            </el-form-item>
          </el-col>
          <el-col :span="12">
            <el-form-item :label="t('patrol.cfg.maxItems')">
              <el-input-number v-model="form.notify.max_items" :min="1" :max="50" controls-position="right" />
            </el-form-item>
          </el-col>
        </el-row>
        <el-form-item :label="t('patrol.cfg.notifyTest')">
          <el-button size="small" :loading="notifyTesting" @click="testNotify">{{ t('patrol.cfg.notifyTestBtn') }}</el-button>
          <span class="form-hint" style="margin-left: 10px">{{ t('patrol.cfg.notifyTestHint') }}</span>
        </el-form-item>

        <el-collapse style="margin-top: 4px">
          <el-collapse-item :title="t('patrol.cfg.advanced')" name="adv">
            <el-form-item :label="t('patrol.cfg.searchTool')">
              <el-input v-model="form.mcp_tool" placeholder="search_messages" />
            </el-form-item>
            <el-form-item :label="t('patrol.cfg.streamTool')">
              <el-input v-model="form.mcp_stream_tool" placeholder="list_streams" />
            </el-form-item>
            <el-form-item :label="t('patrol.cfg.args')">
              <el-input v-model="form.mcp_args" type="textarea" :rows="2"
                        placeholder='{"query":"${query}","stream_id":"${stream_id}","from":"${from}","to":"${to}","limit":${limit}}' />
              <div class="form-hint">{{ t('patrol.cfg.argsHint') }}</div>
            </el-form-item>
            <el-form-item :label="t('patrol.cfg.timeout')">
              <el-input-number v-model="form.timeout_seconds" :min="5" :max="120" controls-position="right" />
              <span class="unit">{{ t('patrol.cfg.second') }}</span>
            </el-form-item>
          </el-collapse-item>
        </el-collapse>

        <div v-if="cfgSource === 'env'" class="form-hint" style="margin-top: 12px">
          {{ t('patrol.cfg.fromEnv') }}
        </div>
        <div v-else-if="cfgUpdatedBy" class="form-hint" style="margin-top: 12px">
          {{ t('patrol.cfg.lastModified', { by: cfgUpdatedBy }) }}<span v-if="cfgUpdatedAt"> · {{ fmtTime(cfgUpdatedAt) }}</span>
        </div>
      </el-form>

      <template #footer>
        <el-button :loading="cfgProbing" @click="probe">{{ t('patrol.cfg.test') }}</el-button>
        <el-button @click="cfgVisible = false">{{ t('common.action.cancel') }}</el-button>
        <el-button type="primary" :loading="cfgSaving" @click="saveConfig">{{ t('patrol.cfg.save') }}</el-button>
      </template>
    </el-drawer>

    <el-drawer v-model="detailVisible" :title="t('patrol.detail.title')" size="620px">
      <template v-if="detail">
        <div class="detail-head">
          <el-tag size="small" :type="detail.status === 'ok' ? 'success' : 'warning'">{{ statusText(detail.status) }}</el-tag>
          <span class="mono text-muted">#{{ detail.id }}</span>
          <span class="text-muted">{{ fmtTime(detail.created_at) }}</span>
        </div>
        <div class="detail-block">
          <div class="detail-label">{{ t('patrol.detail.window') }}</div>
          <div class="mono">{{ fmtTime(detail.window_start) }} → {{ fmtTime(detail.window_end) }}</div>
        </div>
        <div class="detail-block">
          <div class="detail-label">{{ t('patrol.detail.conclusion') }}</div>
          <div>{{ t('patrol.detail.conclusionText', { fetched: detail.fetched, candidates: detail.candidate_count, would: detail.would_block, blocked: detail.blocked }) }}</div>
          <div v-if="detail.error" class="detail-error">{{ detail.error }}</div>
        </div>
        <div class="detail-block">
          <div class="detail-label">{{ t('patrol.detail.candidates') }}</div>
          <el-table :data="detail.candidates || []" size="small" :empty-text="t('patrol.detail.none')">
            <el-table-column type="expand" width="36">
              <template #default="{ row }">
                <RuleEvidence :rules="row.rules || []" :type-map="RULE_TYPE" />
              </template>
            </el-table-column>
            <el-table-column prop="ip_value" :label="t('patrol.col.ip')" width="130">
              <template #default="{ row }">
                <span class="mono ip-link" :title="t('patrol.ipHistory.tip')"
                      @click.stop="openIpHistory(row.ip_value)">{{ row.ip_value }}</span>
                <el-tag v-if="credVerdictOf(row.ip_value, detail.credential_ai)" size="small"
                        :type="credVerdictType(credVerdictOf(row.ip_value, detail.credential_ai))"
                        effect="plain" style="margin-left: 6px" :title="t('patrol.credAi.tagTip')">
                  {{ credVerdictText(credVerdictOf(row.ip_value, detail.credential_ai)) }}
                </el-tag>
              </template>
            </el-table-column>
            <el-table-column prop="hits" :label="t('patrol.col.hits')" width="80" align="right" />
            <el-table-column :label="t('patrol.detail.reason')" min-width="160">
              <template #default="{ row }">
                <span style="font-size: 12px">{{ (row.rules || []).map((r) => r.name).join(' / ') || '—' }}</span>
              </template>
            </el-table-column>
            <el-table-column :label="t('patrol.detail.verdict')" width="120">
              <template #default="{ row }">
                <el-tag size="small" :type="decisionType(row.decision)">{{ decisionText(row.decision) }}</el-tag>
              </template>
            </el-table-column>
            <el-table-column :label="t('patrol.col.oper')" width="80">
              <template #default="{ row }">
                <el-button v-if="canManualBan(row.decision) && !isBanned(row.ip_value)"
                           link type="danger" size="small"
                           @click="openBan(row.ip_value, detail.id)">{{ t('patrol.ban.button') }}</el-button>
                <el-tag v-else-if="isBanned(row.ip_value)" size="small" type="danger" effect="plain">
                  {{ t('patrol.ban.banned') }}
                </el-tag>
                <span v-else class="text-muted">—</span>
              </template>
            </el-table-column>
          </el-table>
        </div>
        <div class="detail-block">
          <div class="detail-label">{{ t('patrol.ai.title') }}</div>
          <PatrolAiResult :analysis="detail.ai_analysis" :empty-text="t('patrol.ai.notTriggered')" />
        </div>
        <div v-if="detail.credential_ai || (detail.candidates || []).some((c) => c.credential_samples?.length)"
             class="detail-block">
          <div class="detail-label">{{ t('patrol.credAi.title') }}</div>
          <PatrolCredentialAiResult :analysis="detail.credential_ai" />
        </div>
        <div class="detail-block">
          <div class="detail-label">{{ t('patrol.detail.summary') }}</div>
          <pre class="detail-json">{{ JSON.stringify(detail.summary, null, 2) }}</pre>
        </div>
      </template>
    </el-drawer>

    <!-- 该 IP 历史：候选是每轮独立落库的，同一 IP 24h 内有几十到近三百行。
         逐轮翻历史批次看不出「连续 20 轮都判已封」这种模式，按 IP 反向聚合才能
         回答「为什么上轮没封」——是被白名单挡住、24h 内标过，还是压根没跑到。 -->
    <el-drawer v-model="ipVisible" :title="t('patrol.ipHistory.title')" size="940px">
      <div v-loading="ipLoading" class="ip-hist">
        <template v-if="ipData">
          <div class="ip-hist-head">
            <span class="mono ip-hist-ip">{{ ipData.ip }}</span>
            <el-tag v-if="ipData.whitelisted" size="small" type="info" effect="plain">
              {{ t('patrol.ipHistory.whitelistTag', { match: ipData.whitelist_match || '—' }) }}
            </el-tag>
            <el-tag v-if="ipData.currently_blocked" size="small" type="danger" effect="plain">
              {{ t('patrol.ipHistory.blockingTag') }}
            </el-tag>
            <span class="text-muted" style="font-size: 12px">
              {{ t('patrol.ipHistory.window', { h: ipData.hours, since: fmtTime(ipData.since) }) }}
            </span>
          </div>

          <el-alert v-if="ipVerdict.text" :type="ipVerdict.type" :closable="false" show-icon
                    :title="ipVerdict.text" style="margin-bottom: 12px" />

          <div class="ip-hist-chips">
            <span class="ip-chip">{{ t('patrol.ipHistory.rounds', { n: ipData.rounds, runs: ipData.runs_in_window }) }}</span>
            <span class="ip-chip">{{ t('patrol.ipHistory.hitsTotal', { n: ipData.hits_total }) }}</span>
            <span v-if="ipData.last_seen" class="ip-chip">
              {{ t('patrol.ipHistory.seen', { first: fmtTime(ipData.first_seen), last: fmtTime(ipData.last_seen) }) }}
            </span>
            <span v-if="ipData.bans.length" class="ip-chip">
              {{ t('patrol.ipHistory.banCount', { n: ipData.bans.length }) }}
            </span>
          </div>

          <div class="ip-hist-block">
            <div class="detail-label">{{ t('patrol.ipHistory.distribution') }}</div>
            <div v-if="ipData.decisions.length">
              <el-tooltip v-for="d in ipData.decisions" :key="d.decision" placement="top"
                          :content="t('patrol.ipHistory.filterHint')">
                <el-tag size="small" :effect="ipFilter === d.decision ? 'dark' : 'plain'"
                        :type="decisionType(d.decision)"
                        style="margin: 0 6px 6px 0" class="ip-hist-dec"
                        @click="ipFilter = ipFilter === d.decision ? '' : d.decision">
                  {{ decisionText(d.decision) }} × {{ d.count }}
                </el-tag>
              </el-tooltip>
            </div>
            <span v-else class="text-muted" style="font-size: 12px">{{ t('patrol.ipHistory.noRounds') }}</span>
          </div>

          <div class="ip-hist-block">
            <div class="detail-label">
              {{ t('patrol.ipHistory.timeline') }}
              <el-select v-model="ipFilter" size="small" clearable
                         :placeholder="t('patrol.ipHistory.allDecisions')" style="width: 170px; margin-left: 8px">
                <el-option v-for="d in ipData.decisions" :key="d.decision"
                           :label="`${decisionText(d.decision)} (${d.count})`" :value="d.decision" />
              </el-select>
            </div>
            <el-table :data="ipTimeline" size="small" max-height="420" :empty-text="t('patrol.ipHistory.empty')">
              <el-table-column :label="t('patrol.ipHistory.colTime')" width="150">
                <template #default="{ row }"><span class="mono">{{ fmtTime(row.created_at) }}</span></template>
              </el-table-column>
              <el-table-column :label="t('patrol.ipHistory.colRun')" width="96">
                <template #default="{ row }">
                  <el-tooltip placement="top"
                              :content="t('patrol.ipHistory.runTip', { trigger: row.trigger, mode: row.mode, status: row.status })">
                    <span class="mono text-muted">#{{ row.run_id }}</span>
                  </el-tooltip>
                </template>
              </el-table-column>
              <el-table-column :label="t('patrol.ipHistory.colDecision')" width="130">
                <template #default="{ row }">
                  <el-tag size="small" :type="decisionType(row.decision)">{{ decisionText(row.decision) }}</el-tag>
                </template>
              </el-table-column>
              <el-table-column :label="t('patrol.ipHistory.colWhy')" min-width="220">
                <template #default="{ row }">
                  <span style="font-size: 12px">{{ row.decision_reason || '—' }}</span>
                </template>
              </el-table-column>
              <el-table-column :label="t('patrol.col.hits')" width="76" align="right">
                <template #default="{ row }"><span class="mono">{{ row.hits }}</span></template>
              </el-table-column>
              <el-table-column :label="t('patrol.ipHistory.colRules')" min-width="200">
                <template #default="{ row }">
                  <template v-if="(row.rules || []).length">
                    <el-tag v-for="r in row.rules" :key="r.key" size="small" :type="ruleType(r.key)"
                            style="margin: 2px 4px 2px 0">
                      {{ r.name }}<span v-if="r.count > 1"> ×{{ r.count }}</span>
                    </el-tag>
                  </template>
                  <span v-else class="text-muted">—</span>
                </template>
              </el-table-column>
            </el-table>
            <div v-if="ipData.truncated" class="text-muted" style="font-size: 12px; margin-top: 6px">
              {{ t('patrol.ipHistory.truncated', { n: ipData.rounds_returned, total: ipData.rounds }) }}
            </div>
          </div>

          <div class="ip-hist-block">
            <div class="detail-label">{{ t('patrol.ipHistory.bans') }}</div>
            <el-table v-if="ipData.bans.length" :data="ipData.bans" size="small" max-height="260">
              <el-table-column :label="t('patrol.ipHistory.colBanTime')" width="150">
                <template #default="{ row }"><span class="mono">{{ fmtTime(row.created_at) }}</span></template>
              </el-table-column>
              <el-table-column :label="t('patrol.ipHistory.colStatus')" width="130">
                <template #default="{ row }">
                  <el-tag size="small" :type="banStatusType(row)" effect="plain">{{ banStatusText(row) }}</el-tag>
                </template>
              </el-table-column>
              <el-table-column prop="source_type" :label="t('patrol.ipHistory.colSource')" width="110" />
              <el-table-column :label="t('patrol.ipHistory.colExpire')" width="150">
                <template #default="{ row }">
                  <span class="mono">{{ row.expire_at ? fmtTime(row.expire_at) : t('patrol.ipHistory.permanent') }}</span>
                </template>
              </el-table-column>
              <el-table-column :label="t('patrol.ipHistory.colRemark')" min-width="180">
                <template #default="{ row }">
                  <span style="font-size: 12px">{{ row.remark || '—' }}</span>
                </template>
              </el-table-column>
            </el-table>
            <span v-else class="text-muted" style="font-size: 12px">{{ t('patrol.ipHistory.noBans') }}</span>
          </div>
        </template>
        <div v-else-if="!ipLoading" class="text-muted" style="font-size: 13px">{{ t('patrol.ipHistory.loadFailed') }}</div>
      </div>
    </el-drawer>

    <!-- 单 IP 封禁确认：只对判定为「可封禁」的候选行出现。
         确认后走与黑名单手动新增相同的链路（写黑名单 + 生成 BLOCK 任务 + 下发 + 审计），
         巡检历史判定不改写；时长为 0 表示永久。 -->
    <el-dialog v-model="banVisible" :title="t('patrol.ban.title')" width="480px">
      <el-alert type="warning" :closable="false" show-icon
                :title="t('patrol.ban.tip')" style="margin-bottom: 12px" />
      <div class="mono" style="font-size: 16px; font-weight: 600; margin-bottom: 14px">{{ banForm.ip }}</div>
      <el-form label-width="88px">
        <el-form-item :label="t('patrol.ban.duration')">
          <el-radio-group v-model="banForm.duration_seconds">
            <el-radio-button :value="7200">{{ t('patrol.ban.d2h') }}</el-radio-button>
            <el-radio-button :value="86400">{{ t('patrol.ban.d24h') }}</el-radio-button>
            <el-radio-button :value="604800">{{ t('patrol.ban.d7d') }}</el-radio-button>
            <el-radio-button :value="0">{{ t('patrol.ban.forever') }}</el-radio-button>
          </el-radio-group>
        </el-form-item>
        <el-form-item :label="t('patrol.ban.remark')">
          <el-input v-model="banForm.remark" maxlength="200" clearable
                    :placeholder="t('patrol.ban.remarkPlaceholder')" />
        </el-form-item>
      </el-form>
      <template #footer>
        <el-button @click="banVisible = false">{{ t('common.action.cancel') }}</el-button>
        <el-button type="danger" :loading="banSaving" @click="submitBan">{{ t('patrol.ban.confirm') }}</el-button>
      </template>
    </el-dialog>

    <el-dialog v-model="whitelistVisible" :title="t('patrol.whitelist.title')" width="580px">
      <el-alert type="info" :closable="false" show-icon :title="t('patrol.whitelist.tip')"
                style="margin-bottom: 12px" />
      <div class="mono" style="font-size: 16px; font-weight: 600; margin-bottom: 12px">
        {{ whitelistRow?.ip_value }}
      </div>
      <el-table :data="whitelistRow?.rules || []" size="small" max-height="360">
        <el-table-column :label="t('patrol.whitelist.colRule')" min-width="220">
          <template #default="{ row }">
            <el-tag size="small" :type="ruleType(row.key)" effect="plain">{{ row.name }}</el-tag>
            <span v-if="row.count > 1" class="text-muted" style="margin-left: 6px">×{{ row.count }}</span>
            <div v-if="row.desc" class="text-muted"
                 style="font-size: 12px; margin-top: 3px; line-height: 1.5">{{ row.desc }}</div>
          </template>
        </el-table-column>
        <el-table-column :label="t('patrol.whitelist.colStatus')" width="110">
          <template #default="{ row }">
            <el-tag size="small" effect="plain"
                    :type="isRuleWhitelisted(row.key, whitelistRow?.ip_value) ? 'warning' : 'info'">
              {{ isRuleWhitelisted(row.key, whitelistRow?.ip_value)
                ? t('patrol.whitelist.statusOn') : t('patrol.whitelist.statusOff') }}
            </el-tag>
          </template>
        </el-table-column>
        <el-table-column :label="t('patrol.col.oper')" width="110" align="right">
          <template #default="{ row }">
            <el-button v-if="isRuleWhitelisted(row.key, whitelistRow?.ip_value)"
                       link type="danger" size="small" :loading="whitelistSaving"
                       @click="removeRuleWhitelist(row.key)">{{ t('patrol.whitelist.remove') }}</el-button>
            <el-button v-else link type="primary" size="small" :loading="whitelistSaving"
                       @click="addRuleWhitelist(row.key)">{{ t('patrol.whitelist.add') }}</el-button>
          </template>
        </el-table-column>
      </el-table>
      <template #footer>
        <el-button @click="whitelistVisible = false">{{ t('common.action.close') }}</el-button>
      </template>
    </el-dialog>

    <el-dialog v-model="globalWhitelistVisible" :title="t('patrol.whitelist.globalTitle')" width="880px">
      <el-alert type="info" :closable="false" show-icon :title="t('patrol.whitelist.globalTip')"
                style="margin-bottom: 12px" />
      <div v-if="canRun" class="wl-add-row">
        <el-input v-model="wlAddForm.ip" :placeholder="t('patrol.whitelist.addIpPh')" clearable
                  style="width: 190px" @keyup.enter="submitGlobalWhitelist" />
        <el-select v-model="wlAddForm.rule_keys" multiple collapse-tags
                   :placeholder="t('patrol.whitelist.addRulePh')" style="width: 230px">
          <el-option v-for="r in whitelistRuleOptions" :key="r.key" :label="r.name" :value="r.key" />
        </el-select>
        <el-input v-model="wlAddForm.remark" :placeholder="t('patrol.whitelist.addRemarkPh')"
                  maxlength="255" clearable style="flex: 1; min-width: 140px" />
        <el-button type="primary" :loading="wlAdding" @click="submitGlobalWhitelist">
          {{ t('patrol.whitelist.add') }}
        </el-button>
      </div>
      <div class="wl-filter-row">
        <el-input v-model="wlFilter.ip" :placeholder="t('patrol.whitelist.filterIpPh')" clearable
                  style="width: 200px" @keyup.enter="loadGlobalWhitelist" @clear="loadGlobalWhitelist" />
        <el-select v-model="wlFilter.rule_key" clearable :placeholder="t('patrol.whitelist.filterRulePh')"
                   style="width: 230px" @change="loadGlobalWhitelist">
          <el-option v-for="r in whitelistRuleOptions" :key="r.key" :label="r.name" :value="r.key" />
        </el-select>
        <el-button :loading="globalWlLoading" @click="loadGlobalWhitelist">
          {{ t('patrol.whitelist.search') }}
        </el-button>
        <span class="text-muted" style="font-size: 12px; margin-left: auto">
          {{ t('patrol.whitelist.total', { n: globalWlItems.length }) }}
        </span>
      </div>
      <el-table :data="globalWlItems" v-loading="globalWlLoading" size="small" max-height="420"
                :empty-text="t('patrol.whitelist.empty')">
        <el-table-column :label="t('patrol.whitelist.colIp')" min-width="140">
          <template #default="{ row }"><span class="mono">{{ row.ip_value }}</span></template>
        </el-table-column>
        <el-table-column :label="t('patrol.whitelist.colRule')" min-width="200">
          <template #default="{ row }">
            <el-tag size="small" :type="ruleType(row.rule_key)" effect="plain">{{ row.rule_name }}</el-tag>
            <span class="text-muted mono" style="font-size: 11px; margin-left: 6px">{{ row.rule_key }}</span>
          </template>
        </el-table-column>
        <el-table-column :label="t('patrol.whitelist.colRemark')" min-width="140">
          <template #default="{ row }">{{ row.remark || '—' }}</template>
        </el-table-column>
        <el-table-column :label="t('patrol.whitelist.colCreatedBy')" width="100">
          <template #default="{ row }">{{ row.created_by || '—' }}</template>
        </el-table-column>
        <el-table-column :label="t('patrol.whitelist.colCreatedAt')" width="160">
          <template #default="{ row }">{{ fmtTime(row.created_at) }}</template>
        </el-table-column>
        <el-table-column :label="t('patrol.col.oper')" width="96" align="right">
          <template #default="{ row }">
            <el-button v-if="canRun" link type="danger" size="small"
                       :loading="globalWlRemoving === row.id"
                       @click="removeGlobalWhitelist(row)">{{ t('patrol.whitelist.remove') }}</el-button>
            <span v-else class="text-muted">—</span>
          </template>
        </el-table-column>
      </el-table>
      <template #footer>
        <el-button @click="globalWhitelistVisible = false">{{ t('common.action.close') }}</el-button>
      </template>
    </el-dialog>
  </div>
</template>

<script setup>
import { computed, nextTick, onMounted, reactive, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import { useRoute, useRouter } from 'vue-router'
import { ElMessage } from 'element-plus'
import { Connection, InfoFilled, Lock, Search, Setting, Tickets, VideoPlay, Warning } from '@element-plus/icons-vue'
import { api } from '../api'
import { store } from '../store'
import RuleEvidence from '../components/RuleEvidence.vue'
import PatrolAiResult from '../components/PatrolAiResult.vue'
import PatrolCredentialAiResult from '../components/PatrolCredentialAiResult.vue'
import { fmtDateTime as fmtTime, fmtShort, parseServerTime } from '../utils/time'
import { aiRiskText, aiTagType, canManualBan, decisionLabel, decisionTagType as decisionType, isBlacklistedDecision, pickLabel } from '../utils/patrolTags'

const { t, te } = useI18n()
const route = useRoute()
// 全局搜索跳转用 resolve 生成 href（自动带 base），新标签页打开不丢当前页状态
const router = useRouter()
const run = ref(null)
const runs = ref([])
// 近 N 小时「命中过规则」的候选 IP：历史批次一轮一行、绝大多数是 0，
// 想找「这两天有没有 IP 命中过」得翻好几页才碰上一个非零行。
const RECENT_RANGES = [
  { hours: 24, label: '24h' },
  { hours: 72, label: '3d' },
  { hours: 168, label: '7d' },
]
const recentHours = ref(24)
const recentLoading = ref(false)
const recent = ref({ items: [], total: 0, runs_in_window: 0, scanned: 0, truncated: false })
// 0 候选要分两种：跑了但都没命中（正常），还是一次都没跑（系统没工作）
const recentEmptyText = computed(() => (
  recent.value.runs_in_window
    ? t('patrol.recent.emptyNoHit', { n: recent.value.runs_in_window })
    : t('patrol.recent.emptyNoRuns')
))
const total = ref(0)
const page = ref(1)
const loading = ref(false)
// 候选明细单独异步加载（首屏 latest 只取轻量头，candidates 由 run_id 补拉）
const candLoading = ref(false)
const running = ref(false)
const mcpLoading = ref(false)
const mcpVisible = ref(false)
const mcpInfo = ref(null)
// 封禁分层账本（近 N 天）：第一层 Graylog 告警封禁 vs 第二层 AI 巡检补封
const layerDays = ref(7)
const layers = ref(null)
// 封禁未生效明细：卡片只有数字，时间线要能下钻——封禁什么时候下发、
// 封后日志什么时候又出现，两者并排才判断得出是「没挡住」还是「封前就在打」。
const ineffectiveVisible = ref(false)

// ---- Graylog MCP 配置 ----
const cfgVisible = ref(false)
const cfgLoading = ref(false)
const cfgSaving = ref(false)
const cfgProbing = ref(false)
const cfgTokenSet = ref(false)
const cfgTokenHint = ref('')
const cfgSource = ref('env')
const cfgUpdatedBy = ref('')
const cfgUpdatedAt = ref('')
const streamLoading = ref(false)
const streamOptions = ref([])
// 规则说明弹层：清单从后端拿（/patrols/rules），前端不复制一份字典——
// 规则改了页面不跟着改，解释就会过期，比没有解释更误导。
const rulesVisible = ref(false)
const ruleCatalog = ref({ ip: [], account: [] })
// 必须显式给 el-tabs 一个激活页签：Element Plus 的 el-tabs 只认 v-model /
// default-value，不认 Element UI 那套 `default-active`。没给就从 "0" 起步，
// 而页签 name 是 ip / account，两边永远对不上 → 两个页签内容全被 v-show 隐藏，
// 弹层看起来就是「有页签标题、下面一片空白」。（2026-12-12 用户报的就是这个）
const ruleTab = ref('ip')
const rulesLoading = ref(false)
const rulesError = ref('')
// 通知：webhook 同 token 一样只回掩码，留空 = 不修改
const notifySet = ref(false)
const notifyHint = ref('')
const notifyTesting = ref(false)
// 规则策略：每条规则一个独立开关 + 可调阈值（默认值与后端
// patrol_settings.DEFAULT_RULE_POLICY 一致，保存时仍由后端做范围收敛）。
// 规则名取 /patrols/rules（后端唯一来源），这里只维护「有哪些维度、上下限」。
const RULE_POLICY = [
  { key: 'ips_observed', group: 'ip', dims: [
    { key: 'targets', min: 2, max: 50, def: 3 },
    { key: 'ports', min: 2, max: 200, def: 4 },
    { key: 'domains', min: 2, max: 50, def: 3 },
    { key: 'hits', min: 2, max: 1000, def: 8 },
  ] },
  { key: 'waf_observed', group: 'ip', dims: [
    { key: 'targets', min: 2, max: 50, def: 3 },
    { key: 'ports', min: 2, max: 200, def: 4 },
    { key: 'domains', min: 2, max: 50, def: 3 },
    { key: 'urls', min: 2, max: 200, def: 3 },
  ] },
  { key: 'waf_reject', group: 'ip', dims: [
    { key: 'hits', min: 1, max: 1000, def: 5 }] },
  { key: 'bruteforce_login', group: 'ip', dims: [
    { key: 'hits', min: 1, max: 1000, def: 10 }] },
  { key: 'waf_spoofed', group: 'ip', dims: [] },
  { key: 'high_freq', group: 'ip', dims: [
    { key: 'hits', min: 2, max: 10000, def: 50 }] },
  { key: 'multi_stream', group: 'ip', dims: [
    { key: 'streams', min: 2, max: 10, def: 2 }] },
  { key: 'intel_hit', group: 'ip', dims: [] },
  { key: 'scan_sensitive_file', group: 'ip', dims: [] },
  { key: 'scan_multi_vector', group: 'ip', dims: [
    { key: 'categories', min: 2, max: 20, def: 3 }] },
  { key: 'scan_dir_bruteforce', group: 'ip', dims: [
    { key: 'paths', min: 2, max: 200, def: 6 }] },
  { key: 'scan_db_panel', group: 'ip', dims: [
    { key: 'panels', min: 2, max: 20, def: 2 }] },
  { key: 'auth_redirect_scan', group: 'ip', dims: [
    { key: 'paths', min: 2, max: 200, def: 6 }] },
  { key: 'web_attack_payload', group: 'ip', dims: [] },
  { key: 'webshell_access', group: 'ip', dims: [] },
  { key: 'nemesiis_exploit', group: 'ip', dims: [] },
  // 凭据盗用：hits=已拦截且带凭据的条数（默认单条即判）；severity=命中后提升到的严重度；
  // exclusions=日志级排除条件（访问控制类拦截等误报），行式编辑，选项由后端下发
  { key: 'credential_replay', group: 'ip', exclusions: true, dims: [
    { key: 'hits', min: 1, max: 1000, def: 1 },
    { key: 'severity', min: 1, max: 5, def: 5 },
  ] },
  { key: 'slow_scan', group: 'ip', dims: [
    { key: 'hits', min: 10, max: 100000, def: 200 },
    { key: 'rounds', min: 2, max: 288, def: 24 },
  ] },
  { key: 'slow_bruteforce', group: 'ip', dims: [
    { key: 'rejects', min: 1, max: 100000, def: 15 }] },
  { key: 'persistent_source', group: 'ip', dims: [
    { key: 'rounds', min: 2, max: 288, def: 48 },
    { key: 'hits', min: 10, max: 100000, def: 100 },
  ] },
  { key: 'ip_multi_account', group: 'ip', dims: [
    { key: 'accounts', min: 2, max: 100, def: 5 }] },
  { key: 'acct_multi_ip', group: 'account', dims: [
    { key: 'ips', min: 2, max: 50, def: 3 }] },
  { key: 'acct_multi_ua', group: 'account', dims: [
    { key: 'uas', min: 2, max: 50, def: 3 }] },
  { key: 'acct_auth_burst', group: 'account', dims: [
    { key: 'hits', min: 2, max: 1000, def: 10 }] },
  { key: 'acct_cross_domain', group: 'account', dims: [
    { key: 'domains', min: 2, max: 100, def: 8 }] },
]
const DIM_LABEL_KEYS = {
  targets: 'patrol.cfg.policy.dim.targets',
  ports: 'patrol.cfg.policy.dim.ports',
  domains: 'patrol.cfg.policy.dim.domains',
  urls: 'patrol.cfg.policy.dim.urls',
  hits: 'patrol.cfg.policy.dim.hits',
  streams: 'patrol.cfg.policy.dim.streams',
  categories: 'patrol.cfg.policy.dim.categories',
  paths: 'patrol.cfg.policy.dim.paths',
  panels: 'patrol.cfg.policy.dim.panels',
  rounds: 'patrol.cfg.policy.dim.rounds',
  rejects: 'patrol.cfg.policy.dim.rejects',
  accounts: 'patrol.cfg.policy.dim.accounts',
  ips: 'patrol.cfg.policy.dim.ips',
  uas: 'patrol.cfg.policy.dim.uas',
  severity: 'patrol.cfg.policy.dim.severity',
}
// 同名维度在不同规则里的口径不同（次数 / 条数 / 24h 累计），单独给更准确的标签
const DIM_LABEL_OVERRIDES = {
  'waf_reject.hits': 'patrol.cfg.policy.label.rejectCount',
  'bruteforce_login.hits': 'patrol.cfg.policy.label.rejectCount',
  'slow_scan.hits': 'patrol.cfg.policy.label.h24Hits',
  'persistent_source.hits': 'patrol.cfg.policy.label.h24Hits',
  'acct_auth_burst.hits': 'patrol.cfg.policy.label.authCount',
  'acct_cross_domain.domains': 'patrol.cfg.policy.label.crossDomains',
  'acct_multi_ip.ips': 'patrol.cfg.policy.label.srcIps',
  'acct_multi_ua.uas': 'patrol.cfg.policy.label.uas',
  'ip_multi_account.accounts': 'patrol.cfg.policy.label.accounts',
  'credential_replay.hits': 'patrol.cfg.policy.label.credentialBlocked',
}
function defaultThresholds() {
  const out = {}
  for (const rule of RULE_POLICY) {
    const dims = { enabled: 1 }
    for (const dim of rule.dims) dims[dim.key] = dim.def
    if (rule.exclusions) dims.exclusions = []
    out[rule.key] = dims
  }
  return out
}
// 读库里的策略叠加到默认值上：老后端只回两条形状规则，其余规则保留默认
function mergeThresholds(saved) {
  const out = defaultThresholds()
  for (const rule of RULE_POLICY) {
    const got = saved?.[rule.key]
    if (!got || typeof got !== 'object') continue
    if (got.enabled !== undefined) out[rule.key].enabled = Number(got.enabled) ? 1 : 0
    for (const dim of rule.dims) {
      if (got[dim.key] !== undefined && got[dim.key] !== null) {
        out[rule.key][dim.key] = got[dim.key]
      }
    }
    if (rule.exclusions && Array.isArray(got.exclusions)) {
      out[rule.key].exclusions = got.exclusions
        .filter((r) => r && typeof r === 'object')
        .map((r) => ({ field: r.field || '', match: r.match || 'eq', value: r.value || '' }))
    }
  }
  return out
}
function policyByGroup(group) {
  return RULE_POLICY.filter((rule) => rule.group === group)
}
function dimLabel(ruleKey, dim) {
  return t(DIM_LABEL_OVERRIDES[`${ruleKey}.${dim}`] || DIM_LABEL_KEYS[dim])
}
function ruleDisplayName(key) {
  const all = [...(ruleCatalog.value.ip || []), ...(ruleCatalog.value.account || [])]
  return all.find((r) => r.key === key)?.name || key
}
// 排除条件（当前仅 credential_replay）：选项来自后端 exclusion_options，
// 老后端没下发时用静态兜底，页面照样能配。cidr 仅目标 IP 可选。
const EXCL_FIELDS_FALLBACK = ['threat_type', 'rule', 'rule_id', 'dst_ip', 'domain', 'url']
const exclOptions = computed(() => {
  const all = [...(ruleCatalog.value.ip || []), ...(ruleCatalog.value.account || [])]
  return all.find((r) => r.key === 'credential_replay')?.exclusion_options || {}
})
const exclFields = computed(() => exclOptions.value.fields || EXCL_FIELDS_FALLBACK)
const exclMax = computed(() => exclOptions.value.max || 20)
function exclMatches(field) {
  const all = exclOptions.value.matches || ['eq', 'contains', 'cidr']
  return field === 'dst_ip' ? all : all.filter((m) => m !== 'cidr')
}
function onExclFieldChange(row) {
  if (row.match === 'cidr' && row.field !== 'dst_ip') row.match = 'eq'
}
function addExclusion(key) {
  const list = form.thresholds[key].exclusions || (form.thresholds[key].exclusions = [])
  if (list.length >= exclMax.value) return
  list.push({ field: 'threat_type', match: 'eq', value: '' })
}
// 保存前逐行校验：后端归一化对非法行是静默丢弃（fail-safe），前端必须当场
// 提示，否则用户以为配上了、实际没生效——「配了不生效」是最难排查的形态。
function validateExclusions() {
  for (const rule of RULE_POLICY) {
    if (!rule.exclusions) continue
    for (const row of form.thresholds[rule.key]?.exclusions || []) {
      if (!row.field || !row.match || !String(row.value || '').trim()) {
        ElMessage.warning(t('patrol.cfg.policy.excl.invalid'))
        return false
      }
      if (row.match === 'cidr'
          && !/^\d{1,3}(\.\d{1,3}){3}\/\d{1,2}$/.test(String(row.value).trim())) {
        ElMessage.warning(t('patrol.cfg.policy.excl.badCidr'))
        return false
      }
    }
  }
  return true
}

const form = reactive({
  enabled: false,
  mcp_url: '',
  mcp_token: '',
  clear_token: false,
  mcp_auth: 'token',
  mcp_tool: 'search_messages',
  mcp_stream_tool: 'list_streams',
  mcp_args: '',
  streams: [],
  interval_seconds: 300,
  overlap_seconds: 60,
  repeat_hours: 24,
  ineffective_hits: 3,
  max_records: 2000,
  timeout_seconds: 30,
  notify: { enabled: false, feishu_url: '', min_would_block: 1, max_items: 10 },
  // 规则策略：每条规则独立开关 + 阈值（el-switch active-value=1 / inactive-value=0）
  thresholds: defaultThresholds(),
  clear_feishu: false,
})
const detailVisible = ref(false)
const detail = ref(null)
// 该 IP 历史（按 IP 反查逐轮判定）：候选行点 IP 打开。ipFilter 是判定筛选，
// 数据不重复请求——一次拿回整个窗口的轮次，筛选只在前端做。
const ipVisible = ref(false)
const ipLoading = ref(false)
const ipData = ref(null)
const ipFilter = ref('')
// 单 IP 一键封禁：仅对 would_block 行开放，弹窗确认后调用后端走手动黑名单链路。
// 封过的 IP 记在本地集合里显示「已封禁」，不改写巡检历史行（下一轮巡检会自然
// 判为 skipped_existing / ban_ineffective）。
const banVisible = ref(false)
const banSaving = ref(false)
const bannedIps = ref(new Set())
const banForm = reactive({ ip: '', run_id: null, duration_seconds: 86400, remark: '' })

const summary = computed(() => run.value?.summary || {})
const configuredStreams = computed(
  () => (summary.value.streams || []).filter((s) => !s.skipped).length,
)
// 覆盖度：单流失败与 6h 回看上限都会留下「没巡检到」的区间，必须让运营看见
const coverage = computed(() => summary.value.coverage || {})
const coverageDetail = computed(() => {
  const parts = []
  const gap = coverage.value.gap_seconds || 0
  if (gap > 0) {
    const text = gap >= 3600 ? `${(gap / 3600).toFixed(1)} h` : `${Math.round(gap / 60)} min`
    parts.push(t('patrol.coverage.gap', { gap: text }))
  }
  const missed = (coverage.value.missed_streams || []).map((s) => s.name)
  if (missed.length) parts.push(t('patrol.coverage.missed', { streams: missed.join(' / ') }))
  return parts.join(' · ') || t('patrol.coverage.desc')
})

// 形状规则（IPS 未阻断 / WAF 放行）的诊断：这两条规则要求「铺开」才判，
// 所以候选为 0 时必须让人分清「本轮真没攻击」和「有告警但没铺开」。
const shapeNotes = computed(() => (summary.value.shape_observe
  ? Object.entries(summary.value.shape_observe)
  : []
).filter(([, d]) => d && d.records).map(([key, d]) => ({
  key,
  text: t('patrol.shape.note', {
    name: d.name, n: d.records, ips: d.ips, judged: d.judged,
  }),
  details: (d.near_miss || []).map((n) => t('patrol.shape.nearMiss', {
    ip: n.ip, n: n.observed, targets: n.targets, ports: n.ports, domains: n.domains,
    urls: n.urls || 0,
  })),
})))

// ---- 执行日志（默认收起，点标题才展开）----
// 巡检是黑盒：页面上只有「候选 8」时，没人回答得了「22 条规则跑没跑、URL 规则
// 扫了几条」。「候选 0」到底是日志干净还是压根没扫到，也只能靠这张表解释。
const execOpen = ref([])          // 空 = 全部收起；手动巡检时自动展开看进度
const execLogRef = ref(null)
const isRunning = computed(() => run.value?.status === 'running')
const steps = computed(() => run.value?.steps || [])
const ruleScan = computed(() => summary.value.rule_scan || [])
const hitRuleCount = computed(() => ruleScan.value.filter((r) => r.hits).length)
const execSummary = computed(() => t('patrol.exec.summary', {
  rules: ruleScan.value.length, hits: hitRuleCount.value, steps: steps.value.length,
}))
const lastStepMsg = computed(() => {
  const last = steps.value[steps.value.length - 1]
  return last ? `+${(last.ms / 1000).toFixed(2)}s  ${last.msg}` : ''
})
// 扫描量：把「送了 / 判了 / 没判」拆开看。「拉了 3000 条只判了 40 条」是最容易
// 被误读的状态，跳过原因必须单列，否则看起来跟「设备没数据」一模一样。
const scanChips = computed(() => {
  const s = summary.value.scan
  if (!s || !s.records) return []
  const chips = [t('patrol.exec.chipRecords', { n: s.records.toLocaleString() })]
  // 窗口与单流上限必须和条数并排显示：「只扫了 3 条」可能只是窗口 5 分钟，
  // 而不是取数坏了。这两个数不写出来，验证时就没法把「少」和「错」分开。
  if (s.window_seconds) {
    chips.push(t('patrol.exec.chipWindow', { n: Math.round(s.window_seconds / 60) }))
  }
  if (s.per_stream_limit) {
    chips.push(t('patrol.exec.chipLimit', { n: s.per_stream_limit.toLocaleString() }))
  }
  // 覆盖了全局上限的流逐个点名：否则「每流上限 2,000」和某个流实际拉 6,000
  // 会同时出现在页面上，算「为什么只判了 N 条」时分母就错了
  for (const [name, n] of Object.entries(s.stream_limits || {})) {
    chips.push(t('patrol.exec.chipStreamLimit', { name, n: Number(n || 0).toLocaleString() }))
  }
  chips.push(t('patrol.exec.chipSplit', {
    alert: (s.alert || 0).toLocaleString(), access: (s.access || 0).toLocaleString(),
  }))
  // favicon.ico / robots.txt 自动 302：已从告警/URL 扫描量剔除，单列说明
  // 「记录 N 条为何告警偏小」，避免误读成取数坏了。
  if (s.noise_redirect) {
    chips.push(t('patrol.exec.chipNoise', { n: s.noise_redirect.toLocaleString() }))
  }
  // 带 URL 拆成告警/访问：URL 规则只吃告警类，访问类那部分（零信任全量日志）
  // 一条都没进过 URL 规则，混成一个数会让「扫 1,638 命中 0」误解为路径干净。
  chips.push(t('patrol.exec.chipUrl', {
    alert: (s.with_url_alert || 0).toLocaleString(),
    access: ((s.with_url || 0) - (s.with_url_alert || 0)).toLocaleString(),
  }))
  const skip = s.skipped || {}
  const total = Object.values(skip).reduce((a, b) => a + b, 0)
  if (total) {
    const detail = []
    if (skip.no_ip) detail.push(t('patrol.exec.skipNoIp', { n: skip.no_ip }))
    if (skip.proxy) detail.push(t('patrol.exec.skipProxy', { n: skip.proxy }))
    if (skip.non_public) detail.push(t('patrol.exec.skipPrivate', { n: skip.non_public }))
    if (skip.whitelist) detail.push(t('patrol.exec.skipWhite', { n: skip.whitelist }))
    chips.push(t('patrol.exec.chipSkip', { n: total, detail: detail.join(' / ') }))
  }
  return chips
})
const perStreamLimit = computed(() => Number(summary.value.scan?.per_stream_limit || 0))
function ruleRowClass({ row }) {
  if (row.hits) return 'exec-row-hit'
  // 打满上限的流：行底色提示「这行条数不完整」，避免拿它当完整分母
  return row.truncated ? 'exec-row-warn' : ''
}
// 运行中让日志跟着走：新增一行就滚到底，否则看到的水远是第一条
watch(() => steps.value.length, async () => {
  if (!execOpen.value.includes('exec')) return
  await nextTick()
  const el = execLogRef.value
  if (el) el.scrollTop = el.scrollHeight
})

// 规则名由后端给出（r.name 已是可读中文），本地只维护「处置预判」枚举
const RULE_TYPE = {
  intel_hit: 'danger', ips_observed: 'warning', waf_observed: 'warning',
  ip_multi_account: 'danger', high_freq: 'info', multi_stream: 'info',
  slow_scan: 'warning', slow_bruteforce: 'warning', persistent_source: 'warning',
  scan_sensitive_file: 'danger', scan_multi_vector: 'danger',
  scan_dir_bruteforce: 'warning', scan_db_panel: 'warning',
  auth_redirect_scan: 'warning',
  web_attack_payload: 'danger', webshell_access: 'danger',
  nemesiis_exploit: 'danger', credential_replay: 'danger',
}
// 文案与判定标签口径统一在 utils/patrolTags.js（报告页、AI 结果组件共用）
function pick(namespace, value) { return pickLabel(namespace, value, t, te) }
function ruleType(key) { return RULE_TYPE[key] || 'info' }
function decisionText(key) { return decisionLabel(key, t, te) }

function isBanned(ip) { return bannedIps.value.has(ip) }

// 规则级 IP 白名单：历史候选行「加白」只豁免所选规则，后续巡检该规则不再
// 把该 IP 列为候选；其它规则照常判定。结构 {ruleKey: [ip...]}，加白/取消后
// 用服务端返回的最新映射回写，避免本地状态与服务端漂移。
const ruleWhitelist = ref({})
const whitelistVisible = ref(false)
const whitelistSaving = ref(false)
const whitelistRow = ref(null)

// 全局规则白名单管理：集中查看所有「规则 → IP」加白记录（IP / 规则 / 备注 /
// 加白人 / 时间），支持筛选、弹窗内新增与取消加白；auditor 只读不展示写操作。
const canRun = computed(() => store.role !== 'auditor')

// ---- AI 异常研判（本轮）：后端在有候选/账号异常时自动生成，可手动重跑 ----
const aiLoading = ref(false)
const aiAnalysis = computed(() => run.value?.ai_analysis || null)
const aiHasInput = computed(() => {
  const r = run.value
  if (!r) return false
  return !!(r.ai_analysis || r.candidate_count > 0 || (r.summary?.account_total || 0) > 0)
})
const aiMeta = computed(() => {
  const a = aiAnalysis.value
  if (!a) return ''
  return aiMetaOf(a)
})
function aiMetaOf(a) {
  if (!a) return ''
  return t('patrol.ai.meta', { model: a.model || '—', time: fmtTime(a.created_at) })
}
// 同一套标签规则用于「本轮」卡片、历史批次清单与巡检报告页（见 utils/patrolTags.js）
const aiTagTypeOf = aiTagType
function aiTextOf(a) { return aiRiskText(a, t, te) }
const aiStatusTagType = computed(() => aiTagTypeOf(aiAnalysis.value))
const aiStatusText = computed(() => aiTextOf(aiAnalysis.value))
async function rerunAi() {
  const runId = run.value?.id
  if (!runId || aiLoading.value) return
  aiLoading.value = true
  try {
    const data = await api.patrolAiAnalysis(runId)
    const next = data?.ai_analysis || null
    if (run.value && run.value.id === runId) {
      run.value = { ...run.value, ai_analysis: next }
    }
    if (next?.status === 'ok') {
      ElMessage.success(t('patrol.ai.toastDone'))
    } else if (next) {
      ElMessage.warning(next.error || pick('patrol.ai.status', next.status || 'failed'))
    }
  } catch (e) {
    /* 拦截器已提示 */
  } finally {
    aiLoading.value = false
  }
}
// 历史批次（任意一轮）重跑 AI 研判：结果写回该轮，并同步到清单 / 详情 / 本轮卡片
const aiRerunId = ref(null)
async function rerunHistoryAi(row) {
  const runId = row?.id
  if (!runId || aiRerunId.value) return
  aiRerunId.value = runId
  try {
    const data = await api.patrolAiAnalysis(runId)
    const next = data?.ai_analysis || null
    runs.value = runs.value.map((r) => (r.id === runId ? { ...r, ai_analysis: next } : r))
    if (detail.value && detail.value.id === runId) {
      detail.value = { ...detail.value, ai_analysis: next }
    }
    if (run.value && run.value.id === runId) {
      run.value = { ...run.value, ai_analysis: next }
    }
    if (next?.status === 'ok') {
      ElMessage.success(t('patrol.ai.toastDone'))
    } else if (next) {
      ElMessage.warning(next.error || pick('patrol.ai.status', next.status || 'failed'))
    }
  } catch (e) {
    /* 拦截器已提示 */
  } finally {
    aiRerunId.value = null
  }
}

// ---- 凭据盗用专属 AI 复核：脱敏报文逐候选判误报，结论只标注不处置 ----
const credAiLoading = ref(false)
const credentialAi = computed(() => run.value?.credential_ai || null)
const credAiHasInput = computed(() => {
  const r = run.value
  if (!r) return false
  return !!(r.credential_ai || (r.candidates || []).some((c) => c.credential_samples?.length))
})
// 凭据复核元信息：额外带上「AI 分析 N 条」（送模型的候选数），与普通 AI 研判区分
function credAiMeta(a) {
  if (!a) return ''
  const n = a.ai_analyzed ?? a.candidates_total ?? 0
  return t('patrol.credAi.meta', { n, model: a.model || '—', time: fmtTime(a.created_at) })
}
const CRED_VERDICT_TYPE = { real_attack: 'danger', false_positive: 'success', uncertain: 'warning' }
function credVerdictType(v) { return CRED_VERDICT_TYPE[v] || 'info' }
function credVerdictText(v) {
  const key = `patrol.credAi.verdictLabel.${v}`
  return te(key) ? t(key) : (v || '—')
}
// 按 IP 取复核结论（候选行标签用）；source 缺省为本轮，详情抽屉传 detail.credential_ai
function credVerdictOf(ip, source) {
  const a = source === undefined ? credentialAi.value : source
  if (!ip || !a || a.status !== 'ok' || !Array.isArray(a.findings)) return ''
  const hit = a.findings.find((f) => f.ip === ip)
  return hit?.verdict || ''
}
async function rerunCredAi() {
  const runId = run.value?.id
  if (!runId || credAiLoading.value) return
  credAiLoading.value = true
  try {
    const data = await api.patrolCredentialAi(runId)
    const next = data?.credential_ai || null
    if (run.value && run.value.id === runId) {
      run.value = { ...run.value, credential_ai: next }
    }
    if (next?.status === 'ok') {
      ElMessage.success(t('patrol.credAi.toastDone'))
    } else if (next) {
      ElMessage.warning(next.error || next.reason || t('patrol.credAi.notTriggered'))
    }
  } catch (e) {
    /* 拦截器已提示 */
  } finally {
    credAiLoading.value = false
  }
}
const globalWhitelistVisible = ref(false)
const globalWlLoading = ref(false)
const globalWlItems = ref([])
const globalWlRemoving = ref(null)
const wlAdding = ref(false)
const wlFilter = reactive({ ip: '', rule_key: '' })
const wlAddForm = reactive({ ip: '', rule_keys: [], remark: '' })
const whitelistRuleOptions = computed(() => ruleCatalog.value.ip || [])

function isRuleWhitelisted(ruleKey, ip) {
  return (ruleWhitelist.value?.[ruleKey] || []).includes(ip)
}
function openWhitelist(row) {
  if (!row || !(row.rules || []).length) return
  whitelistRow.value = row
  whitelistVisible.value = true
}
async function loadRuleWhitelist() {
  try {
    const data = await api.patrolRuleWhitelist()
    ruleWhitelist.value = data?.items || {}
  } catch (e) {
    /* 白名单加载失败不挡候选表；下一次刷新/加白返回会补上 */
  }
}
async function addRuleWhitelist(ruleKey) {
  const row = whitelistRow.value
  if (!row || !ruleKey || whitelistSaving.value) return
  whitelistSaving.value = true
  try {
    const data = await api.patrolRuleWhitelistAdd({ ip: row.ip_value, rule_keys: [ruleKey] })
    ruleWhitelist.value = data?.items || {}
    const meta = (row.rules || []).find((r) => r.key === ruleKey) || {}
    ElMessage.success(t('patrol.whitelist.added', { ip: row.ip_value, rule: meta.name || ruleKey }))
  } catch (e) {
    /* 拦截器已提示（非公网 IP / 规则不存在 / 无权限等） */
  } finally {
    whitelistSaving.value = false
  }
}
async function removeRuleWhitelist(ruleKey) {
  const row = whitelistRow.value
  if (!row || !ruleKey || whitelistSaving.value) return
  whitelistSaving.value = true
  try {
    const data = await api.patrolRuleWhitelistRemove({ ip: row.ip_value, rule_key: ruleKey })
    ruleWhitelist.value = data?.items || {}
    const meta = (row.rules || []).find((r) => r.key === ruleKey) || {}
    ElMessage.success(t('patrol.whitelist.removed', { ip: row.ip_value, rule: meta.name || ruleKey }))
  } catch (e) {
    /* 拦截器已提示 */
  } finally {
    whitelistSaving.value = false
  }
}

async function openGlobalWhitelist() {
  globalWhitelistVisible.value = true
  if (!whitelistRuleOptions.value.length) await loadRules()
  await loadGlobalWhitelist()
}
async function loadGlobalWhitelist() {
  globalWlLoading.value = true
  try {
    const params = {}
    if (wlFilter.ip.trim()) params.ip = wlFilter.ip.trim()
    if (wlFilter.rule_key) params.rule_key = wlFilter.rule_key
    const data = await api.patrolRuleWhitelistItems(params)
    globalWlItems.value = data?.items || []
    await loadRuleWhitelist()
  } catch (e) {
    /* 拦截器已提示 */
  } finally {
    globalWlLoading.value = false
  }
}
async function submitGlobalWhitelist() {
  const ip = wlAddForm.ip.trim()
  if (!ip) { ElMessage.warning(t('patrol.whitelist.addIpRequired')); return }
  if (!wlAddForm.rule_keys.length) { ElMessage.warning(t('patrol.whitelist.addRuleRequired')); return }
  if (wlAdding.value) return
  wlAdding.value = true
  try {
    const data = await api.patrolRuleWhitelistAdd({
      ip, rule_keys: wlAddForm.rule_keys, remark: wlAddForm.remark.trim() || undefined,
    })
    ruleWhitelist.value = data?.items || {}
    const names = wlAddForm.rule_keys
      .map((k) => (whitelistRuleOptions.value.find((r) => r.key === k) || {}).name || k)
      .join(t('patrol.whitelist.ruleSep'))
    if ((data?.added || []).length) {
      ElMessage.success(t('patrol.whitelist.addedBatch', { ip: data?.ip || ip, rules: names }))
    } else {
      ElMessage.info(t('patrol.whitelist.already', { ip: data?.ip || ip }))
    }
    wlAddForm.ip = ''
    wlAddForm.rule_keys = []
    wlAddForm.remark = ''
    await loadGlobalWhitelist()
  } catch (e) {
    /* 拦截器已提示（非公网 IP / 规则不存在 / 无权限等） */
  } finally {
    wlAdding.value = false
  }
}
async function removeGlobalWhitelist(row) {
  if (!row || globalWlRemoving.value) return
  globalWlRemoving.value = row.id
  try {
    const data = await api.patrolRuleWhitelistRemove({ ip: row.ip_value, rule_key: row.rule_key })
    ruleWhitelist.value = data?.items || {}
    ElMessage.success(t('patrol.whitelist.removed', {
      ip: row.ip_value, rule: row.rule_name || row.rule_key,
    }))
    await loadGlobalWhitelist()
  } catch (e) {
    /* 拦截器已提示 */
  } finally {
    globalWlRemoving.value = null
  }
}

function openBan(ip, runId) {
  if (!ip || isBanned(ip)) return
  banForm.ip = ip
  banForm.run_id = runId ?? null
  banForm.duration_seconds = 86400
  banForm.remark = ''
  banVisible.value = true
}
async function submitBan() {
  if (!banForm.ip || banSaving.value) return
  banSaving.value = true
  try {
    const data = await api.patrolBanCandidate({
      ip: banForm.ip,
      run_id: banForm.run_id,
      duration_seconds: banForm.duration_seconds,
      remark: banForm.remark.trim() || undefined,
    })
    const next = new Set(bannedIps.value)
    next.add(data.ip)
    bannedIps.value = next
    banVisible.value = false
    if (data.task_count > 0) {
      ElMessage.success(t('patrol.ban.done', { ip: data.ip, n: data.task_count }))
    } else {
      ElMessage.warning(t('patrol.ban.doneNoTask', { ip: data.ip }))
    }
  } catch (e) {
    /* 拦截器已提示（白名单 / 已在黑名单 / 无权限 / 判定不可封等） */
  } finally {
    banSaving.value = false
  }
}

function ruleMeta(key) {
  const all = [...(ruleCatalog.value.ip || []), ...(ruleCatalog.value.account || [])]
  return all.find((r) => r.key === key) || {}
}
// 一个标签能回答三件事：这条规则在说什么、门槛是多少、这轮命中几次
function ruleTip(rule) {
  const meta = ruleMeta(rule.key)
  const parts = [rule.desc || meta.desc].filter(Boolean)
  const threshold = rule.threshold || meta.threshold
  if (threshold) parts.push(t('patrol.rule.thresholdTip', { v: threshold }))
  if (meta.weight) parts.push(t('patrol.rule.weightTip', { n: meta.weight }))
  if ((rule.count || 0) > 1) parts.push(t('patrol.rule.countTip', { n: rule.count }))
  return parts.join(' · ') || rule.name
}
async function loadRules() {
  rulesLoading.value = true
  rulesError.value = ''
  try {
    const data = await api.patrolRules()
    ruleCatalog.value = { ip: data?.ip || [], account: data?.account || [] }
    if (!ruleCatalog.value.ip.length && !ruleCatalog.value.account.length) {
      rulesError.value = t('patrol.rule.empty')
    }
  } catch (e) {
    // 拦截器已弹过一次提示；这里再留一行在弹层里，否则失败后只看得到空白
    rulesError.value = e?.message || t('patrol.rule.loadFailed')
  } finally {
    rulesLoading.value = false
  }
}
async function openRules() {
  rulesVisible.value = true
  // 每次都拉一遍：门槛数字跟着巡检设置变，缓存住会显示过期的 3/4/3/8
  await loadRules()
}
const notifyText = computed(() => {
  const info = summary.value.notify || {}
  if (!info.enabled) return ''
  if (!info.written) return info.skipped || t('patrol.notify.skipped')
  if (info.sent) return t('patrol.notify.sent', { n: info.items || 0 })
  return t('patrol.notify.writtenOnly', {
    n: info.items || 0, err: info.error || info.skipped_push || '',
  })
})
// 间隔按秒给：封禁入库与日志往往只差几秒，按分钟四舍五入会把「封前 8 秒」
// 显示成「封后 0 分钟」——正负都分不出来，结论会反。
function gapOf(row) {
  const sec = row.after_ban_seconds
  if (sec === null || sec === undefined) return { text: t('patrol.ineffectiveDetail.noGap'), type: 'info' }
  const before = sec < 0
  const abs = Math.abs(sec)
  if (abs < 60) {
    return {
      text: before
        ? t('patrol.ineffectiveDetail.beforeBanSec', { n: abs })
        : t('patrol.ineffectiveDetail.afterBanSec', { n: abs }),
      type: before ? 'info' : 'danger',
    }
  }
  const min = Math.round(abs / 60)
  return {
    text: before
      ? t('patrol.ineffectiveDetail.beforeBan', { n: min })
      : t('patrol.ineffectiveDetail.afterBan', { n: min }),
    type: before ? 'info' : (min <= 10 ? 'danger' : 'warning'),
  }
}
function statusText(status) { return pick('patrol.status', status) }
// 时间显示统一走 utils/time：后端给的是不带时区标记的 UTC，必须补 Z 再转本地

async function loadLatest() {
  loading.value = true
  try {
    // 先取轻量头（不含候选明细 JSON）：统计卡/执行日志/状态先出来，
    // 候选长列表随后由 loadCandidates 异步补齐，不再让首屏等整包。
    run.value = await api.patrolLatest({ candidates: false })
  } finally { loading.value = false }
  loadCandidates()
}

async function loadCandidates() {
  const runId = run.value?.id
  if (!runId) {
    if (run.value) run.value.candidates = []
    return
  }
  candLoading.value = true
  try {
    const full = await api.patrolRunDetail(runId)
    // 加载期间可能又跑完新一轮：只认当前展示的那一轮，避免旧结果覆盖新头
    if (run.value && run.value.id === full.id) {
      run.value = { ...run.value, ...full }
    }
  } catch (e) {
    // 候选明细失败不覆盖已显示的轻量头；拦截器已提示，表格保持为空
  } finally { candLoading.value = false }
}

async function loadLayers() {
  try {
    layers.value = await api.banLayerStats({ days: layerDays.value })
  } catch (e) { layers.value = null }
}

function openIneffective() {
  if (!layers.value) loadLayers()
  ineffectiveVisible.value = true
}

async function loadRuns() {
  loading.value = true
  try {
    const data = await api.patrolRuns({ page: page.value, page_size: 10 })
    runs.value = data.items || []
    total.value = data.total || 0
  } finally { loading.value = false }
}

async function loadRecent() {
  recentLoading.value = true
  loadRuleWhitelist()
  try {
    recent.value = (await api.patrolRecentCandidates({
      hours: recentHours.value, limit: 100,
    })) || { items: [], total: 0, runs_in_window: 0 }
  } catch (e) {
    recent.value = { items: [], total: 0, runs_in_window: 0, scanned: 0, truncated: false }
  } finally { recentLoading.value = false }
}

async function doRun() {
  running.value = true
  // 自动展开执行日志：不展开的话「进度」等于没有——人点了按钮却看不到在跑什么
  if (!execOpen.value.includes('exec')) execOpen.value = [...execOpen.value, 'exec']
  // POST 是同步的（一轮通常几秒，取数慢时会几十秒），期间另开轮询读 latest，
  // 页面才能看到「正在取哪条流」。POST 返回就必须停——否则会一直打接口。
  // 轮询只要轻量头：候选明细正在跑时没有意义，等 POST 返回完整结果
  const poller = setInterval(async () => {
    try {
      const latest = await api.patrolLatest({ candidates: false })
      if (latest && latest.status === 'running') run.value = latest
    } catch (e) { /* 轮询失败不影响主请求 */ }
  }, 900)
  try {
    run.value = await api.patrolRun()
    candLoading.value = false
    ElMessage.success(t('patrol.toast.done', { fetched: run.value.fetched, n: run.value.candidate_count }))
    loadRuns()
    loadRecent()
    loadLayers()
  } catch (e) {
    if (e?.response?.status !== 401) ElMessage.error(e?.message || t('patrol.toast.failed'))
  } finally {
    clearInterval(poller)
    running.value = false
  }
}

function streamTitle(id) {
  if (!id) return ''
  return (streamOptions.value.find((s) => s.id === id) || {}).title || ''
}

function mergeStreamOptions(streams) {
  if (!Array.isArray(streams) || !streams.length) return
  const known = new Set(streamOptions.value.map((s) => s.id))
  streamOptions.value = [
    ...streamOptions.value,
    ...streams.filter((s) => s && s.id && !known.has(s.id)),
  ]
}

async function openConfig() {
  cfgVisible.value = true
  cfgLoading.value = true
  try {
    const cfg = await api.patrolConfig()
    Object.assign(form, {
      enabled: cfg.enabled,
      mcp_url: cfg.mcp_url || '',
      mcp_token: '',
      clear_token: false,
      mcp_auth: cfg.mcp_auth || 'token',
      mcp_tool: cfg.mcp_tool || 'search_messages',
      mcp_stream_tool: cfg.mcp_stream_tool || 'list_streams',
      mcp_args: cfg.mcp_args || '',
      streams: (cfg.streams || []).map((s) => ({ ...s })),
      interval_seconds: cfg.interval_seconds || 300,
      overlap_seconds: cfg.overlap_seconds ?? 60,
      repeat_hours: cfg.repeat_hours || 24,
      ineffective_hits: cfg.ineffective_hits ?? 3,
      max_records: cfg.max_records || 2000,
      timeout_seconds: Math.round(cfg.timeout_seconds || 30),
      notify: {
        enabled: !!cfg.notify?.enabled,
        // 明文 webhook 不回来：留空表示「不修改」，只有勾 clear_feishu 才清空
        feishu_url: '',
        min_would_block: cfg.notify?.min_would_block ?? 1,
        max_items: cfg.notify?.max_items ?? 10,
      },
      // 规则策略：默认值 + 库里保存值（含每条规则 enabled）；缺项保留默认
      thresholds: mergeThresholds(cfg.thresholds),
      clear_feishu: false,
    })
    cfgTokenSet.value = !!cfg.token_set
    cfgTokenHint.value = cfg.token_hint || ''
    notifySet.value = !!cfg.notify?.feishu_set
    notifyHint.value = cfg.notify?.feishu_hint || ''
    cfgSource.value = cfg.source || 'env'
    cfgUpdatedBy.value = cfg.updated_by || ''
    cfgUpdatedAt.value = cfg.updated_at || ''
  } catch (e) { /* 拦截器已提示 */ } finally { cfgLoading.value = false }
}

function draftPayload() {
  const payload = {
    enabled: form.enabled,
    mcp_url: form.mcp_url,
    mcp_auth: form.mcp_auth,
    mcp_tool: form.mcp_tool,
    mcp_stream_tool: form.mcp_stream_tool,
    mcp_args: form.mcp_args,
    streams: form.streams,
    interval_seconds: form.interval_seconds,
    overlap_seconds: form.overlap_seconds,
    repeat_hours: form.repeat_hours,
    ineffective_hits: form.ineffective_hits,
    max_records: form.max_records,
    timeout_seconds: form.timeout_seconds,
    notify: { ...form.notify },
    // 整表提交：每条规则连同 enabled 与维度一起保存；后端按规则深合并兜底
    thresholds: Object.fromEntries(RULE_POLICY.map((rule) => [
      rule.key, { ...form.thresholds[rule.key] },
    ])),
  }
  if (form.clear_feishu) payload.clear_feishu = true
  if (form.mcp_token) payload.mcp_token = form.mcp_token
  if (form.clear_token) payload.clear_token = true
  return payload
}

async function fetchStreams() {
  if (!form.mcp_url) { ElMessage.warning(t('patrol.toast.needUrl')); return }
  streamLoading.value = true
  try {
    const info = await api.patrolMcpTest({
      mcp_url: form.mcp_url,
      mcp_auth: form.mcp_auth,
      mcp_token: form.mcp_token || undefined,
      mcp_tool: form.mcp_tool,
      mcp_stream_tool: form.mcp_stream_tool,
      streams: form.streams,
    })
    if (info.error) { ElMessage.error(t('patrol.toast.streamFail', { err: info.error })); return }
    mergeStreamOptions(info.streams)
    ElMessage.success(t('patrol.toast.fetched', { n: info.streams?.length || 0 }))
  } catch (e) { /* 拦截器已提示 */ } finally { streamLoading.value = false }
}

async function probe() {
  cfgProbing.value = true
  try {
    const info = await api.patrolMcpTest(draftPayload())
    if (info.error) { ElMessage.error(t('patrol.toast.mcpDown', { err: info.error })); return }
    mergeStreamOptions(info.streams)
    const tools = (info.tools || []).map((tool) => tool.name).join(', ') || t('patrol.toast.noTools')
    ElMessage.success(t('patrol.toast.connOk', {
      server: info.server?.name || 'unknown',
      transport: info.transport,
      tools,
    }))
  } catch (e) { /* 拦截器已提示 */ } finally { cfgProbing.value = false }
}

async function saveConfig() {
  if (!form.mcp_url) { ElMessage.warning(t('patrol.toast.needUrl')); return }
  if (!validateExclusions()) return
  cfgSaving.value = true
  try {
    await api.patrolConfigSave(draftPayload())
    ElMessage.success(t('patrol.toast.saved'))
    cfgVisible.value = false
    await Promise.all([loadLatest(), loadRuns()])
  } catch (e) { /* 拦截器已提示 */ } finally { cfgSaving.value = false }
}

async function testNotify() {
  notifyTesting.value = true
  try {
    await api.patrolNotifyTest()
    ElMessage.success(t('patrol.toast.notifySent'))
  } catch (e) { /* 拦截器已提示 */ } finally { notifyTesting.value = false }
}

async function testMcp() {
  mcpLoading.value = true
  try {
    const info = await api.patrolMcpStatus()
    if (!info.configured) {
      ElMessage.warning(info.error || t('patrol.toast.notConfigured'))
      return
    }
    if (info.error) {
      ElMessage.error(t('patrol.toast.mcpDown', { err: info.error }))
      return
    }
    mcpInfo.value = info
    mcpVisible.value = true
  } finally { mcpLoading.value = false }
}

async function copyStream(id) {
  try {
    await navigator.clipboard.writeText(id)
    ElMessage.success(t('patrol.toast.copied', { id }))
  } catch (e) {
    ElMessage.warning(t('patrol.toast.copyDenied'))
  }
}

async function openDetail(row) {
  detail.value = await api.patrolRunDetail(row.id)
  detailVisible.value = true
}

// ---- 该 IP 历史 ----
// 24h × 每 5 分钟一轮 ≈ 288 轮上限，一次拿回来在前端过滤比每次点筛选都请求划算
const ipTimeline = computed(() => {
  const rows = ipData.value?.timeline || []
  return ipFilter.value ? rows.filter((r) => r.decision === ipFilter.value) : rows
})
// 一句结论：把「为什么没封」的三种成因直接写出来，不用人去数判定标签。
// 顺序有讲究——白名单/生效中封禁是「正常不封」，dry-run 是「设计如此」，
// 其余才可能是真的要去看。
const ipVerdict = computed(() => {
  const d = ipData.value
  if (!d) return { type: 'info', text: '' }
  if (!d.runs_in_window) {
    return { type: 'warning', text: t('patrol.ipHistory.verdictNoRuns', { h: d.hours }) }
  }
  if (d.whitelisted) {
    return { type: 'info', text: t('patrol.ipHistory.verdictWhitelist', { match: d.whitelist_match || '—' }) }
  }
  if (d.currently_blocked) {
    return { type: 'success', text: t('patrol.ipHistory.verdictBlocked') }
  }
  if (d.ever_blockable && d.dry_run_only) {
    return { type: 'warning', text: t('patrol.ipHistory.verdictDryRun', { n: d.decisions.find((x) => x.decision === 'would_block')?.count || 0 }) }
  }
  if (d.ever_blockable) {
    return { type: 'warning', text: t('patrol.ipHistory.verdictMissed', { n: d.decisions.find((x) => x.decision === 'would_block')?.count || 0 }) }
  }
  return { type: 'info', text: t('patrol.ipHistory.verdictNone') }
})

async function openIpHistory(ip) {
  ipVisible.value = true
  ipLoading.value = true
  ipData.value = null
  ipFilter.value = ''
  try {
    ipData.value = await api.patrolIpHistory(ip, { hours: 24 })
  } catch (e) {
    ipData.value = null
  } finally { ipLoading.value = false }
}

// ---- 全局搜索跳转 ----
// 巡检页只回答「这轮/近 N 天命中过谁」；跨黑名单 / 边界聚合 / 告警 / 威胁域名的完整
// 轨迹在全局搜索页。新标签页打开，保留巡检页当前筛选与展开状态。
// 全局搜索时间范围只有 1h/24h/7d/30d/all：历史候选的 3d 无对应项，向上取 7d
// 以覆盖 72h 窗口（宁可多看一天，也不要少看 48 小时）。
const RECENT_SEARCH_RANGE = { 24: '24h', 72: '7d', 168: '7d' }
function recentSearchRange() {
  return RECENT_SEARCH_RANGE[recentHours.value] || '24h'
}
function globalSearchTip(rangeKey) {
  return t('patrol.globalSearch.tip', { range: t(`traceSearch.range.${rangeKey}`) })
}
function openGlobalSearch(ip, rangeKey = '24h') {
  if (!ip) return
  const { href } = router.resolve({
    path: '/trace',
    query: { q: ip, range: rangeKey, focus: 'timeline' },
  })
  window.open(href, '_blank', 'noopener')
}
// 黑名单状态要按「时间」再判一次：status=active 但已过期的行，在天级扫描改状态前
// 一直挂着 active，直接显示「已下发」会让人以为现在还在封。
const BAN_STATUS = {
  active: 'banActive', expired: 'banExpired', disabled: 'banDisabled',
  rejected: 'banRejected', whitelisted: 'banWhitelisted',
}
function banExpired(row) {
  const expire = parseServerTime(row.expire_at)
  return !!expire && expire.getTime() <= Date.now()
}
function banStatusText(row) {
  if (row.status === 'active' && banExpired(row)) return t('patrol.ipHistory.banExpired')
  return t(`patrol.ipHistory.${BAN_STATUS[row.status] || 'banRejected'}`)
}
function banStatusType(row) {
  if (row.status === 'active') return banExpired(row) ? 'info' : 'danger'
  return row.status === 'rejected' ? 'warning' : 'info'
}

onMounted(async () => {
  // 首页「封禁未生效」提示条带 ?ineffective=1 跳过来：直接展开时间线。
  if (route.query.ineffective) ineffectiveVisible.value = true
  // 首屏只等三路轻量请求（最近一轮轻量头 + 历史批次 + 规则目录）：
  // 不再把 5 个接口 Promise.all 一起等，分层账本/近 N 小时候选/候选明细都在
  // 首帧后各自异步加载，谁慢谁晚到，互不阻塞也不互相抢 DB。
  await Promise.allSettled([loadLatest(), loadRuns(), loadRules()])
  // 首页「查看本轮」带 ?run=<id> 跳过来：直接打开该轮详情抽屉
  const runId = String(route.query.run || '')
  if (/^\d+$/.test(runId)) {
    try {
      detail.value = await api.patrolRunDetail(runId)
      detailVisible.value = true
    } catch (e) { /* 拦截器已提示 */ }
  }
  // 首屏内容已出现后再拉两张重的历史统计（异步，不 await）
  setTimeout(() => {
    loadLayers()
    loadRecent()
  }, 0)
})
</script>

<style scoped>
/* AI 异常研判：结论在上、逐候选发现与建议在下；不抢候选表的视觉重心 */
.ai-head { display: flex; align-items: center; justify-content: space-between; gap: 10px; flex-wrap: wrap; }
.ai-head-left { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.ai-meta { font-size: 12px; font-weight: 400; color: var(--el-text-color-secondary); }
.ai-hint { font-size: 12px; line-height: 1.6; margin-bottom: 8px; }
.ai-summary { font-size: 14px; font-weight: 600; line-height: 1.7; margin: 4px 0 8px; }
.ai-behavior { font-size: 13px; line-height: 1.7; color: var(--el-text-color-regular); margin-bottom: 8px; }
.ai-behavior-label { color: var(--el-text-color-secondary); }
.ai-findings { display: flex; flex-direction: column; gap: 6px; margin-bottom: 8px; }
.ai-finding { display: flex; align-items: baseline; flex-wrap: wrap; gap: 6px 8px; font-size: 13px; line-height: 1.6; padding: 6px 8px; border-radius: 6px; background: var(--el-fill-color-light); }
.ai-cand { font-size: 12px; color: var(--el-text-color-regular); }
.ai-finding-label { font-weight: 600; }
.ai-finding-reason { color: var(--el-text-color-regular); }
.ai-advice { margin: 4px 0 0; padding-left: 18px; font-size: 13px; line-height: 1.7; color: var(--el-text-color-regular); }
.ai-raw { font-size: 12px; line-height: 1.6; white-space: pre-wrap; word-break: break-word; background: var(--el-fill-color-light); border-radius: 6px; padding: 8px 10px; margin-bottom: 6px; }
.hist-ai { padding: 6px 12px 8px 44px; }
.hist-ai-head { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; margin-bottom: 6px; }
.stream-row { display: flex; flex-wrap: wrap; gap: 8px; }
.stream-chip { display: flex; align-items: center; gap: 8px; font-size: 12px; background: var(--el-fill-color-light); border-radius: 6px; padding: 5px 10px; }
.stream-chip.stream-bad { background: var(--el-color-danger-light-9); }
.stream-name { font-weight: 600; }
.form-hint { font-size: 12px; color: var(--el-text-color-secondary); line-height: 1.6; }
.stream-title { font-size: 12px; color: var(--el-text-color-secondary); margin-top: 2px; }
.stream-title.warn { color: var(--el-color-warning); }
.unit { margin-left: 6px; font-size: 12px; color: var(--el-text-color-secondary); }
.clickable { cursor: pointer; }
.clickable:hover { color: var(--el-color-primary); }
/* 候选表里的 IP 可点：点开该 IP 的历史判定。用虚线下划线示意可点，
   不改成按钮——一屏几十行，按钮会喧宾夺主。 */
.ip-link { cursor: pointer; border-bottom: 1px dashed var(--el-text-color-placeholder); }
.ip-link:hover { color: var(--el-color-primary); border-bottom-color: var(--el-color-primary); }
/* 候选行操作列：封禁/加白/全局搜索并排，放不下时换行而不是撑破列宽 */
.oper-cell { display: flex; flex-wrap: wrap; align-items: center; gap: 2px 8px; }
.ip-hist-head { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; margin-bottom: 10px; }
.ip-hist-ip { font-size: 16px; font-weight: 600; }
.ip-hist-chips { display: flex; flex-wrap: wrap; gap: 8px; margin-bottom: 12px; }
.ip-chip { font-size: 12px; background: var(--el-fill-color-light); border-radius: 6px; padding: 4px 10px; }
.ip-hist-block { margin-bottom: 16px; }
.ip-hist-dec { cursor: pointer; }
/* 通知结果：这轮发没发出去必须能看出来——否则「配了通知」和「真的发了」分不清 */
.notify-line { display: flex; align-items: center; gap: 6px; margin-top: 10px; font-size: 12px; color: var(--el-text-color-secondary); }
.notify-dot { width: 6px; height: 6px; border-radius: 50%; background: var(--el-color-info); }
.notify-dot.ok { background: var(--el-color-success); }
.notify-dot.skip { background: var(--el-color-warning); }
/* 形状规则诊断：候选为 0 时说明「有告警但没铺开」，而不是让人以为没攻击 */
.shape-note { display: flex; flex-wrap: wrap; gap: 8px; }
.shape-chip { font-size: 12px; color: var(--el-text-color-secondary); background: var(--el-fill-color-light); border: 1px dashed var(--el-border-color); border-radius: 12px; padding: 2px 10px; cursor: help; }
.shape-form-row { padding: 8px 0 2px; border-bottom: 1px dashed var(--el-border-color-lighter); }
.shape-form-row:last-child { border-bottom: none; }
.shape-form-title { font-size: 12px; font-weight: 600; color: var(--el-text-color-regular); margin-bottom: 6px; }
/* 规则策略：每条规则独立开关 + 可调维度（按 IP / 账号分组紧凑排列） */
.policy-group { margin-bottom: 8px; }
.policy-group-title { font-size: 12px; font-weight: 600; color: var(--el-text-color-regular); margin: 8px 0 2px; }
.policy-row { padding: 7px 0 6px; border-bottom: 1px dashed var(--el-border-color-lighter); }
.policy-row:last-child { border-bottom: none; }
.policy-row.off .policy-name { color: var(--el-text-color-secondary); }
.policy-row.off .policy-dims, .policy-row.off .policy-exclusions { opacity: .58; }
.policy-head { display: flex; align-items: center; gap: 8px; margin-bottom: 4px; }
.policy-name { font-size: 13px; color: var(--el-text-color-regular); }
.policy-info { color: var(--el-text-color-secondary); cursor: help; }
.policy-dims { display: flex; flex-wrap: wrap; gap: 6px 18px; padding-left: 40px; }
.policy-exclusions { padding-left: 40px; margin-top: 6px; }
.policy-exclusions-head { display: flex; align-items: center; gap: 10px; }
.excl-row { display: flex; align-items: center; gap: 8px; margin-bottom: 6px; flex-wrap: wrap; }
.policy-dim { display: inline-flex; align-items: center; gap: 6px; }
.policy-dim-label { font-size: 12px; color: var(--el-text-color-secondary); white-space: nowrap; }
.policy-dim :deep(.el-input-number) { width: 104px; }
/* 执行日志：默认收起，点标题展开。终端风格固定深底——日志用浅底看不清层级 */
.exec-card { padding: 10px 16px; }
.exec-collapse { border: none; }
.exec-collapse :deep(.el-collapse-item__header) { border: none; height: auto; padding: 2px 0; font-size: 13px; }
.exec-collapse :deep(.el-collapse-item__wrap) { border: none; }
.exec-collapse :deep(.el-collapse-item__content) { padding-bottom: 6px; }
.exec-title { font-weight: 600; white-space: nowrap; }
.exec-sum { font-size: 12px; font-weight: 400; color: var(--el-text-color-secondary); margin-left: 10px; min-width: 0; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.exec-meta { display: flex; flex-wrap: wrap; gap: 6px; margin: 2px 0 10px; }
.exec-chip { font-size: 11px; color: var(--el-text-color-regular); background: var(--el-fill-color-light); border-radius: 10px; padding: 2px 9px; }
.exec-sub { font-size: 12px; color: var(--el-text-color-secondary); margin-bottom: 6px; }
.exec-zero { font-size: 11px; color: var(--el-color-warning); }
.exec-hit { font-weight: 600; color: var(--el-color-danger); }
:deep(.exec-row-hit) { background: var(--el-color-danger-light-9); }
:deep(.exec-row-warn) { background: var(--el-color-info-light-9); }
.exec-log { background: #1e1e1e; color: #d4d4d4; border-radius: 6px; padding: 8px 10px; max-height: 260px; overflow: auto; font-family: ui-monospace, Menlo, Consolas, monospace; font-size: 12px; line-height: 1.7; }
.exec-line { display: flex; gap: 10px; }
.exec-ms { flex: 0 0 60px; text-align: right; color: #6a9955; }
.exec-msg { flex: 1; word-break: break-all; }
.exec-line.lv-warn .exec-msg { color: #dcdcaa; }
.exec-line.lv-error .exec-msg { color: #f48771; }
.exec-none { color: #808080; }
.wl-add-row, .wl-filter-row { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; margin-bottom: 10px; }
.wl-add-row { padding-bottom: 10px; border-bottom: 1px dashed var(--el-border-color-lighter); }
</style>
