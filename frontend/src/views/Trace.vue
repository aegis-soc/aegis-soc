<template>
  <div class="page trace-page">
    <div class="page-header">
      <div>
        <h2 class="page-title">{{ t('traceSearch.title') }}</h2>
        <p class="page-desc">{{ t('traceSearch.desc') }}</p>
      </div>
      <div class="head-actions">
        <span class="mode-label">{{ t('traceSearch.mode.label') }}</span>
        <el-tooltip :content="modeHint" placement="bottom">
          <el-radio-group
            v-model="modeValue" size="small" :disabled="!canEditMode || savingMode"
            @change="saveMode"
          >
            <el-radio-button value="local">{{ t('traceSearch.mode.local') }}</el-radio-button>
            <el-radio-button value="full">{{ t('traceSearch.mode.full') }}</el-radio-button>
          </el-radio-group>
        </el-tooltip>
      </div>
    </div>

    <el-alert
      v-if="config && modeValue === 'full' && !(config.streams || []).length"
      type="warning" show-icon :closable="false" style="margin-bottom: 12px"
      :title="t('traceSearch.mode.noStreams')"
    />

    <div class="table-card search-card">
      <div class="search-row">
        <el-input
          v-model="q" size="large" clearable class="search-input"
          :placeholder="t('traceSearch.placeholder')" @keyup.enter="runSearch"
        >
          <template #prefix><el-icon><Search /></el-icon></template>
        </el-input>
        <el-select v-model="range" style="width: 130px" size="large">
          <el-option
            v-for="r in RANGE_KEYS" :key="r"
            :label="t('traceSearch.range.' + r)" :value="r"
          />
          <el-option :label="t('traceSearch.range.custom')" value="custom" />
        </el-select>
        <el-date-picker
          v-if="range === 'custom'" v-model="customRange" type="datetimerange"
          value-format="YYYY-MM-DDTHH:mm:ss" class="range-picker"
          :start-placeholder="t('traceSearch.custom.placeholder')"
          :end-placeholder="t('traceSearch.custom.placeholder')"
        />
        <el-button type="primary" size="large" :icon="Search" :loading="loading" @click="runSearch">
          {{ t('traceSearch.search') }}
        </el-button>
        <el-button v-if="searched" size="large" @click="reset">{{ t('traceSearch.reset') }}</el-button>
      </div>
      <div v-if="result" class="window-line">
        <span class="window-chip">{{ t('traceSearch.window.local') }}：{{ windowLocal }}</span>
        <span class="window-chip">{{ t('traceSearch.window.live') }}：{{ windowLive }}</span>
        <span v-if="result.window?.live_capped" class="window-chip warn">{{ t('traceSearch.window.capped') }}</span>
        <span class="dim">
          {{ t('traceSearch.stat.localMs') }} {{ result.duration_ms ?? 0 }} ms
        </span>
      </div>
    </div>

    <div v-if="result" class="stat-grid">
      <div class="stat-card">
        <div class="stat-label">{{ t('traceSearch.stat.total') }}</div>
        <div class="stat-value">{{ counts.total ?? 0 }}</div>
        <div class="stat-hint">{{ t('traceSearch.stat.totalHint') }}</div>
      </div>
      <div class="stat-card">
        <div class="stat-label">{{ t('traceSearch.stat.blacklist') }}</div>
        <div class="stat-value">{{ counts.blacklist ?? 0 }}</div>
        <div class="stat-hint">{{ t('traceSearch.stat.blacklistHint') }}</div>
      </div>
      <div class="stat-card">
        <div class="stat-label">{{ t('traceSearch.stat.patrol') }}</div>
        <div class="stat-value">{{ counts.patrol ?? 0 }}</div>
        <div class="stat-hint">{{ t('traceSearch.stat.patrolHint') }}</div>
      </div>
      <div class="stat-card">
        <div class="stat-label">{{ t('traceSearch.stat.edge') }}</div>
        <div class="stat-value">{{ counts.edge ?? 0 }}</div>
        <div class="stat-hint">{{ t('traceSearch.stat.edgeHint') }}</div>
      </div>
      <div class="stat-card">
        <div class="stat-label">{{ t('traceSearch.stat.alerts') }}</div>
        <div class="stat-value">{{ counts.alerts ?? 0 }}</div>
        <div class="stat-hint">{{ t('traceSearch.stat.alertsHint') }}</div>
      </div>
      <div class="stat-card">
        <div class="stat-label">{{ t('traceSearch.stat.threatDomain') }}</div>
        <div class="stat-value">{{ counts.threat_domain ?? 0 }}</div>
        <div class="stat-hint">{{ t('traceSearch.stat.threatDomainHint') }}</div>
      </div>
      <div class="stat-card">
        <div class="stat-label">{{ t('traceSearch.stat.live') }}</div>
        <div class="stat-value">{{ liveResult ? (liveResult.matched ?? 0) : '—' }}</div>
        <div class="stat-hint">
          {{ liveResult
            ? t('traceSearch.stat.liveFetched') + ' ' + (liveResult.fetched ?? 0)
            : t('traceSearch.stat.liveHint') }}
        </div>
      </div>
    </div>

    <el-alert
      v-if="showEmptyHint" type="info" show-icon :closable="false" style="margin-bottom: 14px"
      :title="t('traceSearch.empty.title')"
      :description="modeValue === 'full' ? t('traceSearch.empty.fullHint') : t('traceSearch.empty.localHint')"
    />

    <el-card v-if="job" shadow="never" class="section-card">
      <template #header>
        <div class="card-head">
          <span class="card-title">
            {{ t('traceSearch.job.title') }}
            <el-tag size="small" :type="JOB_TAG[job.status] || 'info'">
              {{ t('traceSearch.job.status.' + (job.status || 'queued')) }}
            </el-tag>
          </span>
          <div class="head-right">
            <span class="dim">
              {{ t('traceSearch.job.progress', {
                done: job.progress?.done ?? 0, total: job.progress?.total ?? 0 }) }}
            </span>
            <el-button
              v-if="jobActive" size="small" type="warning" plain
              :disabled="job.cancel_requested" @click="cancelJob"
            >{{ t('traceSearch.job.cancel') }}</el-button>
          </div>
        </div>
      </template>
      <el-alert
        v-if="job.error" :type="job.status === 'failed' ? 'error' : 'info'"
        :closable="false" :title="job.error" style="margin-bottom: 10px"
      />
      <el-alert
        v-if="job.cancel_requested && jobActive" type="warning" :closable="false"
        :title="t('traceSearch.job.cancelRequested')" style="margin-bottom: 10px"
      />
      <el-table
        :data="liveStreams" size="small" v-loading="jobActive"
        :empty-text="t('traceSearch.job.noneStreams')"
      >
        <el-table-column :label="t('traceSearch.job.stream')" min-width="160">
          <template #default="{ row }">
            <span>{{ row.name || row.source_code || '—' }}</span>
            <span v-if="row.stream_id" class="dim mono"> · {{ row.stream_id }}</span>
          </template>
        </el-table-column>
        <el-table-column :label="t('traceSearch.job.status')" width="100">
          <template #default="{ row }">
            <el-tag size="small" :type="JOB_TAG[row.status] || 'info'">
              {{ t('traceSearch.job.status.' + (row.status || 'pending')) }}
            </el-tag>
          </template>
        </el-table-column>
        <el-table-column prop="fetched" :label="t('traceSearch.job.fetched')" width="90" align="right" />
        <el-table-column prop="matched" :label="t('traceSearch.job.matched')" width="90" align="right" />
        <el-table-column :label="t('traceSearch.job.duration')" width="100" align="right">
          <template #default="{ row }">
            {{ row.duration_ms ? row.duration_ms + ' ms' : '—' }}
          </template>
        </el-table-column>
        <el-table-column :label="t('traceSearch.job.truncated')" width="100">
          <template #default="{ row }">
            <el-tag v-if="row.truncated" size="small" type="warning" effect="plain">
              {{ t('traceSearch.job.truncated') }}
            </el-tag>
            <span v-else class="dim">—</span>
          </template>
        </el-table-column>
        <el-table-column :label="t('traceSearch.job.error')" min-width="200" show-overflow-tooltip>
          <template #default="{ row }">
            <span v-if="row.error" class="error-text">{{ row.error }}</span>
            <span v-else class="dim">—</span>
          </template>
        </el-table-column>
      </el-table>
    </el-card>

    <el-card v-if="liveResult" shadow="never" class="section-card">
      <template #header>
        <div class="card-head">
          <span class="card-title">
            {{ t('traceSearch.job.resultTitle') }}
            <el-tag size="small" :type="JOB_TAG[liveResult.status] || 'info'">
              {{ t('traceSearch.job.status.' + (liveResult.status || 'ok')) }}
            </el-tag>
          </span>
          <span class="dim">
            {{ t('traceSearch.job.statMatched', {
              n: liveResult.matched ?? 0, n2: liveResult.fetched ?? 0 }) }}
          </span>
        </div>
      </template>
      <div class="live-stats">
        <div class="mini-block">
          <div class="mini-title">{{ t('traceSearch.live.actions') }}</div>
          <div class="tag-list">
            <el-tag v-for="(cnt, key) in liveResult.stats?.actions || {}" :key="key" size="small" type="info">
              {{ key }} × {{ cnt }}
            </el-tag>
            <span v-if="!Object.keys(liveResult.stats?.actions || {}).length" class="dim">—</span>
          </div>
        </div>
        <div v-for="block in topBlocks" :key="block.key" class="mini-block">
          <div class="mini-title">{{ t(block.labelKey) }}</div>
          <div class="tag-list">
            <el-tag
              v-for="it in block.items" :key="it.value" size="small" effect="plain"
              class="cell-tag"
            >{{ it.value }} × {{ it.count }}</el-tag>
            <span v-if="!block.items.length" class="dim">—</span>
          </div>
        </div>
      </div>
      <div class="sub-head">
        <span>{{ t('traceSearch.live.samples') }}</span>
        <span class="dim">{{ t('traceSearch.live.samplesHint') }}</span>
      </div>
      <el-table
        :data="liveResult.samples || []" size="small" max-height="420"
        :empty-text="t('traceSearch.live.noSamples')"
      >
        <el-table-column :label="t('traceSearch.live.col.ts')" width="155">
          <template #default="{ row }">{{ fmtTime(row.ts) }}</template>
        </el-table-column>
        <el-table-column :label="t('traceSearch.live.col.stream')" width="120" show-overflow-tooltip>
          <template #default="{ row }">{{ row.stream || '—' }}</template>
        </el-table-column>
        <el-table-column :label="t('traceSearch.live.col.action')" width="100">
          <template #default="{ row }">{{ row.action_norm || row.action || '—' }}</template>
        </el-table-column>
        <el-table-column :label="t('traceSearch.live.col.src')" min-width="150">
          <template #default="{ row }">
            <span class="mono">{{ srcText(row) }}</span>
          </template>
        </el-table-column>
        <el-table-column :label="t('traceSearch.live.col.dst')" min-width="150">
          <template #default="{ row }">
            <span class="mono">{{ dstText(row) }}</span>
          </template>
        </el-table-column>
        <el-table-column :label="t('traceSearch.live.col.domain')" min-width="150" show-overflow-tooltip>
          <template #default="{ row }"><span class="mono">{{ row.domain || '—' }}</span></template>
        </el-table-column>
        <el-table-column :label="t('traceSearch.live.col.url')" min-width="180" show-overflow-tooltip>
          <template #default="{ row }"><span class="mono">{{ row.url || '—' }}</span></template>
        </el-table-column>
        <el-table-column :label="t('traceSearch.live.col.user')" width="110" show-overflow-tooltip>
          <template #default="{ row }">{{ row.username || '—' }}</template>
        </el-table-column>
        <el-table-column :label="t('traceSearch.live.col.rule')" min-width="140" show-overflow-tooltip>
          <template #default="{ row }">{{ row.rule || '—' }}</template>
        </el-table-column>
        <el-table-column :label="t('traceSearch.live.col.matched')" min-width="150">
          <template #default="{ row }">
            <el-tag
              v-for="f in row.matched_fields || []" :key="f" size="small" effect="plain"
              type="warning" class="cell-tag"
            >{{ f }}</el-tag>
          </template>
        </el-table-column>
      </el-table>
    </el-card>

    <el-row v-if="result" :gutter="12">
      <el-col :span="12">
        <el-card ref="timelineCard" shadow="never"
                 class="section-card half-card timeline-card"
                 :class="{ 'timeline-focus': timelineFocus }">
          <template #header>
            <div class="card-head">
              <span class="card-title">
                {{ t('traceSearch.timeline.title') }}
                <span v-if="timelineEvents.length" class="dim">({{ timelineEvents.length }})</span>
              </span>
              <el-select v-model="timelineKind" size="small" style="width: 130px">
                <el-option :label="t('traceSearch.timeline.all')" value="all" />
                <el-option :label="t('traceSearch.timeline.local')" value="local" />
                <el-option :label="t('traceSearch.timeline.live')" value="live" />
                <el-option
                  v-for="k in LOCAL_KINDS" :key="k"
                  :label="t('traceSearch.timeline.kind.' + k)" :value="k"
                />
              </el-select>
            </div>
          </template>
          <div v-if="timelineEvents.length" class="timeline-box">
            <el-timeline>
              <el-timeline-item
                v-for="(ev, idx) in timelineEvents" :key="idx"
                :timestamp="fmtTime(ev.ts)" placement="top"
                :type="LEVEL_TAG[ev.level] || 'info'"
              >
                <div class="timeline-head">
                  <el-tag size="small" :type="KIND_TAG[ev.kind] || 'info'" effect="plain">
                    {{ t('traceSearch.timeline.kind.' + ev.kind) }}
                  </el-tag>
                  <span class="timeline-title">{{ ev.title }}</span>
                </div>
                <div class="timeline-detail">{{ ev.detail }}</div>
              </el-timeline-item>
            </el-timeline>
          </div>
          <el-empty v-else :description="t('traceSearch.timeline.empty')" :image-size="70" />
          <div v-if="timelineNote" class="dim small">{{ timelineNote }}</div>
        </el-card>
      </el-col>
      <el-col :span="12">
        <el-card shadow="never" class="section-card half-card">
          <template #header>
            <div class="card-head">
              <span class="card-title">{{ t('traceSearch.relation.title') }}</span>
              <span class="dim small">{{ t('traceSearch.relation.hint') }}</span>
            </div>
          </template>
          <div v-show="hasRelations" ref="graphEl" class="graph-box"></div>
          <el-empty v-if="!hasRelations" :description="t('traceSearch.relation.empty')" :image-size="70" />
          <div v-if="!hasRelations && patrolOnlyHint" class="gap-note relation-note">
            {{ t('traceSearch.relation.patrolOnly') }}
          </div>
        </el-card>
      </el-col>
    </el-row>

    <div v-if="result && local" class="table-card section-card">
      <div class="layer-actions">
        <el-button
          size="small" link type="primary"
          @click="go(result.query?.kind === 'domain' ? '/blacklist-domain' : '/blacklist-ip')"
        >{{ result.query?.kind === 'domain' ? t('traceSearch.jump.blacklistDomain') : t('traceSearch.jump.blacklistIp') }}</el-button>
        <el-button
          v-if="result.query?.kind === 'ip'" size="small" link type="primary" @click="go('/patrol')"
        >{{ t('traceSearch.jump.patrol') }}</el-button>
        <el-button
          v-if="result.query?.kind === 'ip'" size="small" link type="primary" @click="go('/analysis/ips')"
        >{{ t('traceSearch.jump.analysis', { name: 'IPS' }) }}</el-button>
        <el-button size="small" link type="primary" @click="go('/alerts')">
          {{ t('traceSearch.jump.alerts') }}
        </el-button>
        <el-button
          v-if="result.query?.kind === 'domain'" size="small" link type="primary"
          @click="go('/threat-domains')"
        >{{ t('traceSearch.jump.threat') }}</el-button>
      </div>

      <el-tabs v-model="layerTab">
        <el-tab-pane :label="`${t('traceSearch.layer.blacklist.title')} (${counts.blacklist ?? 0})`" name="blacklist">
          <div v-if="layers.blacklist?.error" class="gap-note">
            {{ t('traceSearch.layerError', { message: layers.blacklist.error }) }}
          </div>
          <el-alert
            v-if="layers.blacklist?.whitelist?.hit" type="warning" show-icon :closable="false"
            style="margin-bottom: 10px"
            :title="t('traceSearch.layer.blacklist.whitelistTitle')"
            :description="whitelistText"
          />
          <el-table
            :data="layers.blacklist?.items || []" size="small" max-height="340"
            :empty-text="t('traceSearch.layer.blacklist.empty')"
          >
            <el-table-column :label="t('traceSearch.layer.blacklist.col.value')" min-width="180">
              <template #default="{ row }"><span class="mono">{{ row.ioc_value }}</span></template>
            </el-table-column>
            <el-table-column :label="t('traceSearch.layer.blacklist.col.type')" width="90">
              <template #default="{ row }">
                <el-tag size="small" effect="plain">{{ row.ioc_type }}</el-tag>
              </template>
            </el-table-column>
            <el-table-column :label="t('traceSearch.layer.blacklist.col.status')" width="110">
              <template #default="{ row }">
                <el-tag size="small" :type="row.active_now ? 'danger' : 'info'">
                  {{ row.status_label || row.status }}
                </el-tag>
              </template>
            </el-table-column>
            <el-table-column :label="t('traceSearch.layer.blacklist.col.active')" width="100">
              <template #default="{ row }">
                {{ row.active_now
                  ? t('traceSearch.layer.blacklist.col.activeYes')
                  : t('traceSearch.layer.blacklist.col.activeNo') }}
              </template>
            </el-table-column>
            <el-table-column :label="t('traceSearch.layer.blacklist.col.source')" width="130" show-overflow-tooltip>
              <template #default="{ row }">{{ row.source_label || row.source_type || '—' }}</template>
            </el-table-column>
            <el-table-column :label="t('traceSearch.layer.blacklist.col.geo')" width="150" show-overflow-tooltip>
              <template #default="{ row }">{{ row.geo || '—' }}</template>
            </el-table-column>
            <el-table-column :label="t('traceSearch.layer.blacklist.col.expire')" width="160">
              <template #default="{ row }">{{ fmt(row.expire_at) }}</template>
            </el-table-column>
            <el-table-column :label="t('traceSearch.layer.blacklist.col.created')" width="160">
              <template #default="{ row }">{{ fmt(row.created_at) }}</template>
            </el-table-column>
            <el-table-column :label="t('traceSearch.layer.blacklist.col.remark')" min-width="140" show-overflow-tooltip>
              <template #default="{ row }">{{ row.remark || '—' }}</template>
            </el-table-column>
          </el-table>

          <div class="sub-head">
            <span>{{ t('traceSearch.layer.blacklist.tasksTitle') }}</span>
            <span class="dim">({{ (layers.blacklist?.tasks || []).length }})</span>
          </div>
          <el-table
            :data="layers.blacklist?.tasks || []" size="small"
            :empty-text="t('traceSearch.layer.blacklist.tasksEmpty')"
          >
            <el-table-column :label="t('traceSearch.layer.blacklist.taskCol.taskNo')" width="150">
              <template #default="{ row }"><span class="mono">{{ row.task_no }}</span></template>
            </el-table-column>
            <el-table-column :label="t('traceSearch.layer.blacklist.taskCol.device')" min-width="140" show-overflow-tooltip>
              <template #default="{ row }">{{ row.device_name || '—' }}</template>
            </el-table-column>
            <el-table-column :label="t('traceSearch.layer.blacklist.taskCol.operation')" width="90">
              <template #default="{ row }">{{ row.operation }}</template>
            </el-table-column>
            <el-table-column :label="t('traceSearch.layer.blacklist.taskCol.status')" width="110">
              <template #default="{ row }">
                <el-tag
                  size="small"
                  :type="row.task_status === 'SUCCESS' ? 'success'
                    : (row.task_status === 'FAILED' ? 'danger' : 'warning')"
                >{{ row.task_status }}</el-tag>
              </template>
            </el-table-column>
            <el-table-column :label="t('traceSearch.layer.blacklist.taskCol.result')" min-width="180" show-overflow-tooltip>
              <template #default="{ row }">{{ row.result_msg || '—' }}</template>
            </el-table-column>
            <el-table-column :label="t('traceSearch.layer.blacklist.taskCol.created')" width="160">
              <template #default="{ row }">{{ fmt(row.created_at) }}</template>
            </el-table-column>
          </el-table>
        </el-tab-pane>

        <el-tab-pane :label="`${t('traceSearch.layer.patrol.title')} (${counts.patrol ?? 0})`" name="patrol">
          <template v-if="layers.patrol?.supported === false">
            <div class="gap-note">{{ layerUnsupportedText(layers.patrol) }}</div>
          </template>
          <template v-else>
            <div v-if="layers.patrol?.error" class="gap-note">
              {{ t('traceSearch.layerError', { message: layers.patrol.error }) }}
            </div>
            <div v-else class="gap-note">{{ t('traceSearch.layer.patrol.note') }}</div>
            <el-alert
              v-if="layers.patrol?.truncated" type="warning" show-icon :closable="false"
              style="margin-bottom: 8px"
              :title="t('traceSearch.layer.patrol.truncated', {
                total: layers.patrol?.total ?? 0, shown: layers.patrol?.count ?? 0 })"
            />
            <el-table
              :data="layers.patrol?.items || []" size="small" max-height="320"
              :empty-text="t('traceSearch.layer.patrol.empty')"
            >
              <el-table-column type="expand" width="36">
                <template #default="{ row }">
                  <RuleEvidence :rules="row.rules || []" :type-map="RULE_TYPE" />
                  <div v-if="(row.samples || []).length" class="patrol-samples">
                    <span class="dim">{{ t('traceSearch.layer.patrol.samples') }}：</span>
                    <el-tag
                      v-for="(s, i) in row.samples" :key="i" size="small" effect="plain"
                      class="cell-tag"
                    >{{ s }}</el-tag>
                  </div>
                </template>
              </el-table-column>
              <el-table-column :label="t('traceSearch.layer.patrol.col.ts')" width="160">
                <template #default="{ row }">{{ fmt(row.ts) }}</template>
              </el-table-column>
              <el-table-column :label="t('traceSearch.layer.patrol.col.decision')" width="120">
                <template #default="{ row }">
                  <el-tag
                    size="small"
                    :type="row.decision === 'would_block' ? 'danger'
                      : (row.decision === 'ban_ineffective' ? 'warning' : 'info')"
                  >{{ row.decision_label || row.decision }}</el-tag>
                </template>
              </el-table-column>
              <el-table-column prop="hits" :label="t('traceSearch.layer.patrol.col.hits')" width="90" align="right" />
              <el-table-column :label="t('traceSearch.layer.patrol.col.streams')" width="190" show-overflow-tooltip>
                <template #default="{ row }">{{ patrolStreamsText(row.streams) }}</template>
              </el-table-column>
              <el-table-column :label="t('traceSearch.layer.patrol.col.rules')" min-width="180" show-overflow-tooltip>
                <template #default="{ row }">{{ ruleNames(row.rules) }}</template>
              </el-table-column>
              <el-table-column :label="t('traceSearch.layer.patrol.col.reason')" min-width="160" show-overflow-tooltip>
                <template #default="{ row }">{{ row.decision_reason || '—' }}</template>
              </el-table-column>
              <el-table-column :label="t('traceSearch.layer.patrol.col.firstSeen')" width="160">
                <template #default="{ row }">{{ fmt(row.first_seen) }}</template>
              </el-table-column>
              <el-table-column :label="t('traceSearch.layer.patrol.col.lastSeen')" width="160">
                <template #default="{ row }">{{ fmt(row.last_seen) }}</template>
              </el-table-column>
            </el-table>
            <div class="sub-head">
              <span>{{ t('traceSearch.layer.patrol.roundsTitle') }}</span>
              <span class="dim">({{ (layers.patrol?.rounds || []).length }})</span>
            </div>
            <el-table
              :data="layers.patrol?.rounds || []" size="small"
              :empty-text="t('traceSearch.layer.patrol.roundsEmpty')"
            >
              <el-table-column :label="t('traceSearch.layer.patrol.roundCol.ts')" width="160">
                <template #default="{ row }">{{ fmt(row.ts) }}</template>
              </el-table-column>
              <el-table-column prop="hits" :label="t('traceSearch.layer.patrol.roundCol.hits')" width="90" align="right" />
              <el-table-column prop="waf_rejects" :label="t('traceSearch.layer.patrol.roundCol.wafRejects')" width="110" align="right" />
              <el-table-column prop="brute_logins" :label="t('traceSearch.layer.patrol.roundCol.bruteLogins')" width="110" align="right" />
              <el-table-column :label="t('traceSearch.layer.patrol.roundCol.streams')" min-width="190" show-overflow-tooltip>
                <template #default="{ row }">{{ patrolStreamsText(row.streams) }}</template>
              </el-table-column>
            </el-table>
          </template>
        </el-tab-pane>

        <el-tab-pane :label="`${t('traceSearch.layer.edge.title')} (${counts.edge ?? 0})`" name="edge">
          <template v-if="layers.edge?.supported === false">
            <div class="gap-note">{{ layerUnsupportedText(layers.edge) }}</div>
          </template>
          <template v-else>
            <div v-if="layers.edge?.error" class="gap-note">
              {{ t('traceSearch.layerError', { message: layers.edge.error }) }}
            </div>
            <div v-else class="gap-note">{{ t('traceSearch.layer.edge.note') }}</div>
            <el-table
              :data="layers.edge?.items || []" size="small" max-height="380"
              :empty-text="t('traceSearch.layer.edge.empty')"
            >
              <el-table-column :label="t('traceSearch.layer.edge.col.bucket')" width="150">
                <template #default="{ row }">{{ fmt(row.bucket) }}</template>
              </el-table-column>
              <el-table-column :label="t('traceSearch.layer.edge.col.source')" width="150" show-overflow-tooltip>
                <template #default="{ row }">{{ row.source_label || row.source_code }}</template>
              </el-table-column>
              <el-table-column :label="t('traceSearch.layer.edge.col.roles')" width="150">
                <template #default="{ row }">
                  <el-tag
                    v-for="r in row.roles || []" :key="r" size="small" class="cell-tag"
                    :type="r === 'dst' ? 'warning' : 'danger'" effect="plain"
                  >{{ t('traceSearch.layer.edge.role.' + r) }}</el-tag>
                </template>
              </el-table-column>
              <el-table-column :label="t('traceSearch.layer.edge.col.hits')" width="110" align="right">
                <template #default="{ row }">
                  <span class="strong">{{ row.hits ?? 0 }}</span>
                  <span v-if="row.src_hits || row.proxy_hits || row.dst_hits" class="dim">
                    （{{ row.src_hits || 0 }}/{{ row.proxy_hits || 0 }}/{{ row.dst_hits || 0 }}）
                  </span>
                </template>
              </el-table-column>
              <el-table-column :label="t('traceSearch.layer.edge.col.actions')" min-width="140">
                <template #default="{ row }">{{ pairsText(row.actions) }}</template>
              </el-table-column>
              <el-table-column :label="t('traceSearch.layer.edge.col.dst')" min-width="170">
                <template #default="{ row }">{{ pairsText(row.dst_ips) }}</template>
              </el-table-column>
              <el-table-column :label="t('traceSearch.layer.edge.col.dstDomain')" min-width="170">
                <template #default="{ row }">{{ pairsText(row.dst_domains) }}</template>
              </el-table-column>
              <el-table-column :label="t('traceSearch.layer.edge.col.srcs')" min-width="160">
                <template #default="{ row }">{{ srcsText(row.srcs) }}</template>
              </el-table-column>
              <el-table-column :label="t('traceSearch.layer.edge.col.rules')" min-width="150" show-overflow-tooltip>
                <template #default="{ row }">{{ pairsText(row.rules) }}</template>
              </el-table-column>
            </el-table>
          </template>
        </el-tab-pane>

        <el-tab-pane :label="`${t('traceSearch.layer.alerts.title')} (${counts.alerts ?? 0})`" name="alerts">
          <div v-if="layers.alerts?.error" class="gap-note">
            {{ t('traceSearch.layerError', { message: layers.alerts.error }) }}
          </div>
          <el-table
            :data="layers.alerts?.items || []" size="small" max-height="380"
            :empty-text="t('traceSearch.layer.alerts.empty')"
          >
            <el-table-column :label="t('traceSearch.layer.alerts.col.received')" width="160">
              <template #default="{ row }">{{ fmt(row.received_at) }}</template>
            </el-table-column>
            <el-table-column :label="t('traceSearch.layer.alerts.col.alertId')" width="150">
              <template #default="{ row }"><span class="mono">{{ row.alert_id }}</span></template>
            </el-table-column>
            <el-table-column :label="t('traceSearch.layer.alerts.col.title')" min-width="220" show-overflow-tooltip>
              <template #default="{ row }">{{ row.title || '—' }}</template>
            </el-table-column>
            <el-table-column :label="t('traceSearch.layer.alerts.col.risk')" width="100">
              <template #default="{ row }">
                <el-tag
                  size="small"
                  :type="['high', 'critical'].includes((row.risk_level || row.severity || '').toLowerCase())
                    ? 'danger' : 'warning'"
                >{{ row.risk_level || row.severity || '—' }}</el-tag>
              </template>
            </el-table-column>
            <el-table-column :label="t('traceSearch.layer.alerts.col.status')" width="100">
              <template #default="{ row }">{{ row.status || '—' }}</template>
            </el-table-column>
            <el-table-column :label="t('traceSearch.layer.alerts.col.srcIps')" min-width="150">
              <template #default="{ row }">
                <span class="mono">{{ joinOrDash(row.src_ips, ', ') }}</span>
              </template>
            </el-table-column>
            <el-table-column :label="t('traceSearch.layer.alerts.col.matched')" min-width="170">
              <template #default="{ row }">
                <el-tag
                  v-for="f in row.matched_fields || []" :key="f" size="small" effect="plain"
                  type="warning" class="cell-tag"
                >{{ f }}</el-tag>
              </template>
            </el-table-column>
          </el-table>
        </el-tab-pane>

        <el-tab-pane :label="`${t('traceSearch.layer.threat.title')} (${counts.threat_domain ?? 0})`" name="threat">
          <template v-if="layers.threat_domain?.supported === false">
            <div class="gap-note">{{ layerUnsupportedText(layers.threat_domain) }}</div>
          </template>
          <template v-else>
            <div v-if="layers.threat_domain?.error" class="gap-note">
              {{ t('traceSearch.layerError', { message: layers.threat_domain.error }) }}
            </div>
            <el-table
              :data="layers.threat_domain?.items || []" size="small" max-height="380"
              :empty-text="t('traceSearch.layer.threat.empty')"
            >
              <el-table-column :label="t('traceSearch.layer.threat.col.domain')" min-width="190">
                <template #default="{ row }"><span class="mono">{{ row.domain }}</span></template>
              </el-table-column>
              <el-table-column :label="t('traceSearch.layer.threat.col.threats')" min-width="150">
                <template #default="{ row }">
                  <el-tag
                    v-for="name in splitNames(row.threat_names)" :key="name" size="small"
                    type="danger" effect="plain" class="cell-tag"
                  >{{ name }}</el-tag>
                  <span v-if="!splitNames(row.threat_names).length" class="dim">—</span>
                </template>
              </el-table-column>
              <el-table-column prop="hit_count" :label="t('traceSearch.layer.threat.col.hits')" width="100" align="right" />
              <el-table-column :label="t('traceSearch.layer.threat.col.firstSeen')" width="160">
                <template #default="{ row }">{{ fmt(row.first_seen) }}</template>
              </el-table-column>
              <el-table-column :label="t('traceSearch.layer.threat.col.lastSeen')" width="160">
                <template #default="{ row }">{{ fmt(row.last_seen) }}</template>
              </el-table-column>
              <el-table-column :label="t('traceSearch.layer.threat.col.srcIp')" width="150">
                <template #default="{ row }"><span class="mono">{{ row.last_src_ip || '—' }}</span></template>
              </el-table-column>
              <el-table-column :label="t('traceSearch.layer.threat.col.source')" min-width="150" show-overflow-tooltip>
                <template #default="{ row }">{{ row.source_label || '—' }}</template>
              </el-table-column>
            </el-table>
          </template>
        </el-tab-pane>
      </el-tabs>
    </div>
  </div>
</template>

<script setup>
import * as echarts from 'echarts'
import { computed, nextTick, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import { useRoute, useRouter } from 'vue-router'
import { ElMessage } from 'element-plus'
import { Search } from '@element-plus/icons-vue'
import { api } from '../api'
import { store } from '../store'
import { fmtDateTime as fmtTime, fmtShort } from '../utils/time'
import RuleEvidence from '../components/RuleEvidence.vue'

const { t } = useI18n()
const route = useRoute()
const router = useRouter()

const RANGE_KEYS = ['1h', '24h', '7d', '30d', 'all']
const LOCAL_KINDS = ['blacklist', 'patrol', 'edge', 'alerts', 'threat_domain']
const LEVEL_TAG = { danger: 'danger', warning: 'warning', success: 'success', info: 'info' }
const KIND_TAG = {
  blacklist: 'danger', patrol: 'warning', edge: 'warning',
  alerts: 'danger', threat_domain: 'warning', live: 'primary',
}
const JOB_TAG = {
  pending: 'info', queued: 'info', running: 'warning', done: 'success',
  failed: 'danger', partial: 'warning', cancelled: 'info',
  ok: 'success', empty: 'info', error: 'danger', skipped: 'info',
}
const TERMINAL = new Set(['done', 'failed', 'cancelled'])
const NODE_KINDS = ['ip', 'domain', 'user']
const NODE_COLORS = { ip: '#f56c6c', domain: '#e6a23c', user: '#409eff' }
const EDGE_COLORS = {
  connect: '#909399', domain: '#e6a23c', alert: '#f56c6c', user: '#409eff', threat: '#9c27b0',
}
// 与巡检页保持一致：规则类型决定证据标签颜色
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

const config = ref(null)
const modeValue = ref('local')
const savingMode = ref(false)
const canEditMode = computed(() => store.role === 'admin')
const modeHint = computed(() => {
  if (!canEditMode.value) return t('traceSearch.mode.adminOnly')
  return modeValue.value === 'full' ? t('traceSearch.mode.fullHint') : t('traceSearch.mode.localHint')
})

const q = ref('')
const range = ref('7d')
const customRange = ref([])
const loading = ref(false)
const searched = ref(false)
const result = ref(null)
const job = ref(null)
const liveResult = ref(null)
const timelineKind = ref('all')
const layerTab = ref('blacklist')
// 带参跳转（巡检页「全局搜索」）：?q=<ip>&range=<范围>&focus=timeline
// 自动搜索后滚到时间线卡片并短暂高亮，避免落在一堆统计卡上还要自己往下找。
const timelineCard = ref(null)
const timelineFocus = ref(false)
let focusTimer = null
let pendingFocus = ''

let pollTimer = null
let pollFailures = 0

const local = computed(() => result.value?.local || null)
const counts = computed(() => local.value?.counts || {})
const layers = computed(() => local.value?.layers || {})
const jobActive = computed(() => {
  const status = job.value?.status
  return Boolean(job.value) && !TERMINAL.has(status)
})
const liveStreams = computed(() => {
  if (liveResult.value) return liveResult.value.streams || []
  if (job.value) {
    return (job.value.progress?.streams || []).map((s) => ({ ...s, status: s.state || s.status }))
  }
  return []
})

const showEmptyHint = computed(() => {
  if (!searched.value || loading.value || !result.value || !local.value) return false
  if ((counts.value.total || 0) > 0) return false
  if (jobActive.value) return false
  return !(liveResult.value && (liveResult.value.matched || 0) > 0)
})

const windowLocal = computed(() => {
  const w = result.value?.window
  if (!w) return '—'
  if (w.key === 'all' || !w.start) return t('traceSearch.window.all')
  return `${fmtShort(w.start)} ~ ${fmtShort(w.end)}`
})
const windowLive = computed(() => {
  const w = result.value?.window
  if (!w) return '—'
  return `${fmtShort(w.live_start)} ~ ${fmtShort(w.live_end)}`
})

const whitelistText = computed(() => {
  const entries = layers.value.blacklist?.whitelist?.entries || []
  if (!entries.length) return layers.value.blacklist?.whitelist?.match || '—'
  return entries.map((e) => (e.remark
    ? t('traceSearch.layer.blacklist.whitelistEntry', { cidr: e.cidr, remark: e.remark })
    : e.cidr)).join('；')
})

const timelineEvents = computed(() => {
  if (!result.value) return []
  const pick = timelineKind.value
  const events = []
  if (pick === 'all' || pick === 'local' || LOCAL_KINDS.includes(pick)) {
    for (const ev of result.value.local?.timeline || []) {
      if (pick === 'all' || pick === 'local' || pick === ev.kind) events.push(ev)
    }
  }
  if (pick === 'all' || pick === 'live') {
    for (const g of liveResult.value?.timeline || []) {
      events.push({
        ts: g.ts,
        kind: 'live',
        level: 'info',
        title: `${g.stream || g.source_code || '—'} · ${g.action || 'unknown'} ×${g.count ?? 0}`,
        detail: sampleLine(g.sample),
      })
    }
  }
  return events.sort((a, b) => String(b.ts || '').localeCompare(String(a.ts || ''))).slice(0, 200)
})

const timelineNote = computed(() => {
  if (!result.value) return ''
  const total = (result.value.local?.timeline?.length || 0)
    + (liveResult.value?.timeline?.length || 0)
  if (result.value.local?.timeline_truncated || liveResult.value?.timeline_truncated || total > 200) {
    return t('traceSearch.timeline.truncated', { n: Math.max(total, 200) })
  }
  return ''
})

function mergeRelations(localRel, liveRel) {
  const sources = [liveRel, localRel].filter((r) => r && (r.nodes || []).length)
  if (!sources.length) return null
  let center = sources[0].center
  const nodeMap = new Map()
  const edgeMap = new Map()
  for (const rel of sources) {
    center = rel.center || center
    for (const n of rel.nodes || []) {
      const cur = nodeMap.get(n.id)
      if (!cur) {
        nodeMap.set(n.id, { ...n })
      } else {
        cur.count = (cur.count || 0) + (n.count || 0)
        cur.is_center = Boolean(cur.is_center || n.is_center)
        if (n.last_seen && (!cur.last_seen || n.last_seen > cur.last_seen)) cur.last_seen = n.last_seen
        if (n.first_seen && (!cur.first_seen || n.first_seen < cur.first_seen)) cur.first_seen = n.first_seen
      }
    }
    for (const e of rel.edges || []) {
      const key = `${e.source}|${e.target}|${e.type || ''}`
      const cur = edgeMap.get(key)
      if (cur) cur.count = (cur.count || 0) + (e.count || 0)
      else edgeMap.set(key, { ...e })
    }
  }
  const nodes = [...nodeMap.values()].sort((a, b) => Number(b.is_center) - Number(a.is_center)
    || (b.count || 0) - (a.count || 0))
  const edges = [...edgeMap.values()]
  return { center, nodes, edges, truncated: Boolean(sources[0].truncated) }
}

const relations = computed(() => mergeRelations(local.value?.relations, liveResult.value?.relations))
const hasRelations = computed(() => (relations.value?.edges || []).length > 0)
// 只有黑名单/巡检命中、没有任何能产生关联边的层：说明空图是数据性质，不是漏查
const patrolOnlyHint = computed(() => {
  if (hasRelations.value) return false
  const hitLayers = ['blacklist', 'patrol'].filter((k) => (counts.value[k] ?? 0) > 0)
  const relLayers = ['edge', 'alerts', 'threat_domain'].filter((k) => (counts.value[k] ?? 0) > 0)
  return hitLayers.length > 0 && relLayers.length === 0
})

const topBlocks = computed(() => {
  const s = liveResult.value?.stats || {}
  return [
    { key: 'src', labelKey: 'traceSearch.live.topSrc', items: s.top_src || [] },
    { key: 'dst', labelKey: 'traceSearch.live.topDst', items: s.top_dst || [] },
    { key: 'domain', labelKey: 'traceSearch.live.topDomain', items: s.top_domain || [] },
    { key: 'url', labelKey: 'traceSearch.live.topUrl', items: s.top_url || [] },
    { key: 'user', labelKey: 'traceSearch.live.topUser', items: s.top_user || [] },
  ]
})

// ---------------------------------------------------------------- 图表
const graphEl = ref(null)
let graphChart = null
let graphObserver = null

function renderGraph() {
  if (!graphEl.value) return
  const rel = relations.value
  if (!rel || !(rel.edges || []).length) {
    if (graphChart) graphChart.clear()
    return
  }
  // 容器被 v-show 隐藏（如仅零信任 ZTNA_AUTH 命中：本地 5 层没有关联边，
  // 要等实时结果回来才有图）时 clientWidth/clientHeight 为 0。此时绝不能
  // echarts.init：画布会按 0（或默认小尺寸）建好，之后图被挤成一个小长方形
  // 且不会自己恢复。等容器真正显示、拿到有效尺寸再初始化/重绘。
  const width = graphEl.value.clientWidth
  const height = graphEl.value.clientHeight
  if (!width || !height) return
  if (!graphChart) {
    graphChart = echarts.init(graphEl.value)
    graphChart.on('click', (params) => {
      if (params.dataType !== 'node') return
      const relNow = relations.value
      const node = (relNow?.nodes || []).find((n) => n.id === params.data.id)
      if (!node || node.is_center) return
      if (node.kind !== 'ip' && node.kind !== 'domain') return
      q.value = node.value
      runSearch()
    })
    // 侧边栏收起/展开、布局变化不会触发 window.resize，盯住容器尺寸兜底
    if (typeof ResizeObserver !== 'undefined') {
      graphObserver = new ResizeObserver(() => graphChart?.resize())
      graphObserver.observe(graphEl.value)
    }
  } else {
    // 每次重绘前把画布同步到容器当前尺寸（隐藏期间显示出来也靠这一步兜回来）
    graphChart.resize({ width, height })
  }
  const categories = NODE_KINDS.map((kind) => ({ name: t('traceSearch.relation.kind.' + kind) }))
  const catIndex = { ip: 0, domain: 1, user: 2 }
  const nodes = rel.nodes.map((n) => ({
    id: n.id,
    name: n.value,
    kind: n.kind,
    count: n.count || 0,
    symbolSize: n.is_center
      ? 44
      : Math.max(14, Math.min(32, 14 + Math.log2((n.count || 1) + 1) * 5)),
    category: catIndex[n.kind] ?? 0,
    itemStyle: n.is_center
      ? { color: '#f56c6c', borderColor: '#fff', borderWidth: 2 }
      : { color: NODE_COLORS[n.kind] || '#909399' },
    label: { show: true, fontSize: n.is_center ? 13 : 11, color: '#303133' },
  }))
  const links = rel.edges.map((e) => ({
    source: e.source,
    target: e.target,
    edgeType: e.type || 'connect',
    count: e.count || 0,
    lineStyle: {
      width: Math.min(4, 1 + Math.log2((e.count || 1) + 1)),
      color: EDGE_COLORS[e.type] || '#c0c4cc',
      curveness: 0.12,
    },
  }))
  graphChart.setOption({
    tooltip: {
      trigger: 'item',
      formatter: (p) => {
        if (p.dataType === 'node') {
          const node = rel.nodes.find((x) => x.id === p.data.id) || {}
          const kind = t('traceSearch.relation.kind.' + (node.kind || 'ip'))
          return `${kind}：${node.value || p.name}<br/>`
            + t('traceSearch.relation.edgeCount', { n: node.count || 0 })
        }
        const edge = rel.edges.find((e) => e.source === p.data.source && e.target === p.data.target) || {}
        return `${t('traceSearch.relation.rel.' + (edge.type || 'connect'))}<br/>`
          + t('traceSearch.relation.edgeCount', { n: edge.count || 0 })
      },
    },
    legend: {
      top: 2, left: 'center', icon: 'circle', itemWidth: 10, itemHeight: 10,
      textStyle: { color: '#606266', fontSize: 11 },
      data: categories.map((c) => c.name),
    },
    series: [{
      type: 'graph',
      layout: 'force',
      roam: true,
      draggable: true,
      categories,
      force: { repulsion: 240, edgeLength: [70, 140], gravity: 0.08 },
      label: { position: 'right' },
      edgeSymbol: ['none', 'arrow'],
      edgeSymbolSize: 6,
      emphasis: { focus: 'adjacency', lineStyle: { width: 3 } },
      data: nodes,
      links,
    }],
  }, true)
}

function onResize() {
  graphChart?.resize()
}

// ---------------------------------------------------------------- 格式化辅助
function fmt(value) {
  return value ? fmtTime(value) : '—'
}
function joinOrDash(list, sep) {
  const arr = (list || []).filter((x) => x !== null && x !== undefined && x !== '')
  return arr.length ? arr.join(sep) : '—'
}
function pairsText(obj) {
  const entries = Object.entries(obj || {})
  if (!entries.length) return '—'
  return entries.map(([k, v]) => `${k} × ${v}`).join('，')
}
function srcsText(list) {
  const arr = Array.isArray(list) ? list : []
  if (!arr.length) return '—'
  return arr.map((s) => `${s.ip} × ${s.count}`).join('，')
}
function ruleNames(list) {
  const arr = Array.isArray(list) ? list : []
  if (!arr.length) return '—'
  return arr.map((r) => (r.count ? `${r.name} × ${r.count}` : r.name)).join('，')
}
// 巡检命中流名（如 ZTNA-AUTH）→ 配置里的可读标签，同时保留原始流名便于对照
const patrolStreamLabels = computed(() => layers.value.patrol?.stream_labels || {})
function patrolStreamsText(list) {
  const arr = (list || []).filter(Boolean)
  if (!arr.length) return '—'
  return arr.map((s) => {
    const label = patrolStreamLabels.value[String(s).toUpperCase()]
    return label && label !== s ? `${label}（${s}）` : s
  }).join(' / ')
}
function splitNames(value) {
  return String(value || '').split(/[,，]/).map((x) => x.trim()).filter(Boolean)
}
function srcText(row) {
  const ip = row.src_ip || ''
  if (!ip) return '—'
  return row.src_port ? `${ip}:${row.src_port}` : ip
}
function dstText(row) {
  const ip = row.dst_ip || ''
  if (!ip) return '—'
  return row.dst_port ? `${ip}:${row.dst_port}` : ip
}
function sampleLine(sample) {
  if (!sample || typeof sample !== 'object') return '—'
  const parts = []
  if (sample.action_norm || sample.action) parts.push(`动作 ${sample.action_norm || sample.action}`)
  if (sample.src_ip) parts.push(`${srcText(sample)}${sample.dst_ip ? ' → ' + dstText(sample) : ''}`)
  if (sample.domain) parts.push(`域名 ${sample.domain}`)
  if (sample.url) parts.push(sample.url)
  if (sample.username) parts.push(`用户 ${sample.username}`)
  if (sample.rule) parts.push(`规则 ${sample.rule}`)
  return parts.join(' · ') || '—'
}
function layerUnsupportedText(layer) {
  if (layer?.reason === 'patrol_ip_only') return t('traceSearch.unsupported.patrol')
  if (layer?.reason === 'edge_no_domain_dimension') return t('traceSearch.unsupported.edge')
  if (layer?.reason === 'domain_only') return t('traceSearch.unsupported.threat')
  if (layer?.error) return t('traceSearch.layerError', { message: layer.error })
  return ''
}

// ---------------------------------------------------------------- 配置与搜索
async function loadConfig() {
  try {
    const cfg = await api.traceConfig()
    config.value = cfg
    modeValue.value = cfg.mode || 'local'
    if (cfg.default_range) range.value = cfg.default_range
  } catch (e) { /* 拦截器已提示 */ }
}

async function saveMode(next) {
  const prev = config.value?.mode || 'local'
  if (next === prev) return
  savingMode.value = true
  try {
    const res = await api.saveTraceConfig({ mode: next })
    config.value = { ...(config.value || {}), mode: res.mode }
    modeValue.value = res.mode
    ElMessage.success(t('traceSearch.savedMode'))
  } catch (e) {
    modeValue.value = prev
  } finally {
    savingMode.value = false
  }
}

function stopPolling() {
  if (pollTimer) {
    clearInterval(pollTimer)
    pollTimer = null
  }
}

function buildParams() {
  const params = { q: q.value.trim(), range: range.value }
  if (range.value === 'custom') {
    const [start, end] = customRange.value || []
    params.start = new Date(start).toISOString()
    params.end = new Date(end).toISOString()
  }
  return params
}

async function fetchJob() {
  if (!job.value?.id) return
  try {
    const data = await api.traceJob(job.value.id)
    pollFailures = 0
    job.value = data
    if (TERMINAL.has(data.status)) {
      stopPolling()
      liveResult.value = data.result || null
      await nextTick()
      renderGraph()
    }
  } catch (e) {
    pollFailures += 1
    if (pollFailures >= 3) stopPolling()
  }
}

function startPolling() {
  stopPolling()
  pollFailures = 0
  // 立即拉一次，避免首屏总是 queued
  fetchJob()
  pollTimer = setInterval(fetchJob, 900)
}

async function runSearch() {
  const value = q.value.trim()
  if (!value) {
    pendingFocus = ''
    ElMessage.warning(t('traceSearch.placeholder'))
    return
  }
  if (range.value === 'custom') {
    const pair = customRange.value || []
    if (pair.length !== 2 || !pair[0] || !pair[1]) {
      pendingFocus = ''
      ElMessage.warning(t('traceSearch.custom.placeholder'))
      return
    }
  }
  // 只消费本次搜索携带的定位意图：用户之后手点图节点重搜不应再跳回时间线
  const focus = pendingFocus
  pendingFocus = ''
  stopPolling()
  liveResult.value = null
  job.value = null
  loading.value = true
  try {
    const data = await api.traceSearch(buildParams())
    result.value = data
    searched.value = true
    timelineKind.value = 'all'
    job.value = data.job || null
    if (job.value) {
      if (TERMINAL.has(job.value.status)) liveResult.value = job.value.result || null
      else startPolling()
    }
    await nextTick()
    renderGraph()
    if (focus === 'timeline') focusTimeline()
  } catch (e) {
    /* 拦截器已提示 */
  } finally {
    loading.value = false
  }
}

// 等结果卡片真正落到 DOM 后再滚动定位；短暂高亮让「已经到了」在长页面上看得见
async function focusTimeline() {
  await nextTick()
  requestAnimationFrame(() => {
    const el = timelineCard.value?.$el || timelineCard.value
    if (!el) return
    el.scrollIntoView({ behavior: 'smooth', block: 'start' })
    timelineFocus.value = true
    if (focusTimer) clearTimeout(focusTimer)
    focusTimer = setTimeout(() => {
      timelineFocus.value = false
      focusTimer = null
    }, 3200)
  })
}

async function cancelJob() {
  if (!job.value?.id) return
  try {
    const data = await api.cancelTraceJob(job.value.id)
    job.value = { ...job.value, ...data }
  } catch (e) { /* 拦截器已提示 */ }
}

function reset() {
  stopPolling()
  q.value = ''
  result.value = null
  job.value = null
  liveResult.value = null
  searched.value = false
  customRange.value = []
  timelineKind.value = 'all'
  layerTab.value = 'blacklist'
  graphChart?.clear()
  // 地址栏里还留着上次的 ?q=...，不清掉的话刷新或分享会又自动搜一次
  if (Object.keys(route.query).length) router.replace({ path: route.path })
}

function go(path) {
  router.push(path)
}

// ---- 带参进入（巡检页「全局搜索」新标签页 / 同页改参）----
function queryText(value) {
  const first = Array.isArray(value) ? value[0] : value
  return String(first ?? '').trim()
}

// 自动填入并搜索；range 只认页面支持的枚举值，非法值忽略、沿用默认范围
function applyRouteQuery() {
  const nextQ = queryText(route.query.q)
  if (!nextQ) return
  q.value = nextQ
  const nextRange = queryText(route.query.range).toLowerCase()
  if (RANGE_KEYS.includes(nextRange)) range.value = nextRange
  pendingFocus = queryText(route.query.focus) === 'timeline' ? 'timeline' : ''
  runSearch()
}

// 节点点击/重搜后，关系或时间线数据变化时同步重绘。
// flush: 'post' 等 DOM 更新完（v-show 生效、容器有真实宽高）再画，
// 避免「先隐藏态初始化画布」导致仅零信任命中时图被压成一小块。
watch(relations, () => { renderGraph() }, { flush: 'post' })
// 同页内再次带参跳转、或浏览器前进/后退改了参数时重新应用；
// 用拼接串比较，参数未变（如仅 replace 其他 query 键）不重复搜索
watch(
  () => [queryText(route.query.q), queryText(route.query.range), queryText(route.query.focus)].join('\u0000'),
  () => { applyRouteQuery() },
)

onMounted(async () => {
  window.addEventListener('resize', onResize)
  await loadConfig()
  // 放在 loadConfig 之后：避免默认范围覆盖链接里带的 range
  applyRouteQuery()
})
onBeforeUnmount(() => {
  stopPolling()
  if (focusTimer) { clearTimeout(focusTimer); focusTimer = null }
  window.removeEventListener('resize', onResize)
  graphObserver?.disconnect()
  graphObserver = null
  graphChart?.dispose()
  graphChart = null
})
</script>

<style scoped>
.head-actions { display: flex; align-items: center; gap: 8px; }
.mode-label { font-size: 12px; color: #909399; }
.search-card { padding: 14px 16px; margin-bottom: 14px; }
.search-row { display: flex; gap: 10px; align-items: center; flex-wrap: wrap; }
.search-input { flex: 1; min-width: 280px; }
.range-picker { width: 360px; }
.window-line { display: flex; flex-wrap: wrap; gap: 8px 12px; align-items: center; margin-top: 10px; font-size: 12px; }
.window-chip {
  padding: 2px 8px; border-radius: 4px; background: #f4f6fa; color: #606266;
}
.window-chip.warn { background: #fdf6ec; color: #b88230; }
.section-card { margin-bottom: 14px; }
.section-card :deep(.el-card__header) { padding: 12px 16px; }
.card-head { display: flex; align-items: center; justify-content: space-between; gap: 10px; flex-wrap: wrap; }
.card-title { font-size: 14px; font-weight: 600; display: inline-flex; align-items: center; gap: 8px; }
.head-right { display: flex; align-items: center; gap: 10px; }
.dim { color: #909399; font-size: 12px; font-weight: 400; }
.small { font-size: 11px; }
.mono { font-family: Consolas, Monaco, monospace; font-size: 12px; }
.strong { font-weight: 600; }
.error-text { color: #f56c6c; font-size: 12px; }
.cell-tag { margin: 0 4px 3px 0; }
.half-card { height: 560px; }
/* 从巡检页带 focus=timeline 进入时滚到这张卡：留出 scroll-margin 不贴边，
   高亮用 outline（el-card 的 never-shadow 会盖掉 box-shadow，靠优先级不可靠） */
.timeline-card { scroll-margin-top: 12px; }
.timeline-focus { outline: 2px solid var(--el-color-primary-light-5); outline-offset: 2px; }
.timeline-box { height: 450px; overflow-y: auto; padding: 4px 6px 0 2px; }
.timeline-head { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.timeline-title { font-size: 13px; font-weight: 600; color: #303133; }
.timeline-detail { font-size: 12px; color: #606266; margin-top: 4px; line-height: 1.5; word-break: break-all; }
.graph-box { height: 470px; width: 100%; }
.live-stats { display: grid; grid-template-columns: repeat(auto-fit, minmax(240px, 1fr)); gap: 10px 18px; margin-bottom: 6px; }
.mini-block { min-width: 0; }
.mini-title { font-size: 12px; color: #909399; margin-bottom: 6px; }
.tag-list { display: flex; flex-wrap: wrap; gap: 4px; align-items: center; }
.sub-head {
  display: flex; align-items: center; gap: 8px; font-size: 13px; font-weight: 600;
  color: #303133; margin: 16px 0 8px;
}
.layer-actions { display: flex; flex-wrap: wrap; gap: 4px 6px; margin-bottom: 6px; }
.gap-note {
  font-size: 12px; color: #909399; background: #f8f9fb; border: 1px dashed #e4e7ed;
  border-radius: 6px; padding: 8px 12px; margin-bottom: 10px; line-height: 1.6;
}
.relation-note { margin: 0 16px 12px; }
.patrol-samples { padding: 0 8px 10px 8px; font-size: 12px; line-height: 1.8; }
</style>
