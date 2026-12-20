<template>
  <div class="page">
    <div class="page-header">
      <div>
        <h2 class="page-title">{{ t('logSources.title') }}</h2>
        <p class="page-desc">{{ t('logSources.desc') }}</p>
      </div>
      <div class="head-actions">
        <el-button type="primary" :icon="Plus" :disabled="!isAdmin" @click="openCreate">
          {{ t('logSources.action.add') }}
        </el-button>
        <el-button :icon="Connection" @click="openMcp">{{ t('logSources.mcp.configure') }}</el-button>
        <el-button :icon="List" @click="openStreams" :loading="loadingStreams">
          {{ t('logSources.stream.fromGraylog') }}
        </el-button>
        <el-button :icon="Refresh" @click="load" :loading="loading">{{ t('common.action.refresh') }}</el-button>
      </div>
    </div>

    <el-alert
      v-if="!data.mcp.configured"
      type="warning" show-icon :closable="false" style="margin-bottom: 16px"
      :title="t('logSources.mcp.unconfigured')"
      :description="t('logSources.mcp.unconfiguredHint')"
    >
      <template #default>
        <div style="margin-top: 6px">
          <el-button size="small" type="primary" @click="openMcp">{{ t('logSources.mcp.configureNow') }}</el-button>
          <el-button size="small" @click="$router.push('/patrol')">{{ t('logSources.mcp.goPatrol') }}</el-button>
        </div>
      </template>
    </el-alert>

    <div v-else-if="data.mcp.url" class="mcp-bar">
      <span class="mcp-dot"></span>
      <span class="mono">{{ data.mcp.url }}</span>
      <span class="text-muted">{{ t('logSources.mcp.modeInline', { mode: data.mcp.mode || '-' }) }}</span>
      <el-button link size="small" @click="openMcp">{{ t('logSources.mcp.edit') }}</el-button>
    </div>

    <div class="stat-row">
      <div class="stat-card">
        <div class="stat-label">{{ t('logSources.summary.total') }}</div>
        <div class="stat-value">{{ summary.total }}</div>
      </div>
      <div class="stat-card">
        <div class="stat-label">{{ t('logSources.summary.configured') }}</div>
        <div class="stat-value">{{ summary.configured }}</div>
      </div>
      <div class="stat-card">
        <div class="stat-label">{{ t('logSources.summary.abnormal') }}</div>
        <div class="stat-value" :class="{ 'stat-bad': summary.abnormal > 0 }">{{ summary.abnormal }}</div>
      </div>
      <div class="stat-card">
        <div class="stat-label">{{ t('logSources.summary.fetched') }}</div>
        <div class="stat-value">{{ summary.fetched }}<span class="stat-unit">{{ t('logSources.summary.unit') }}</span></div>
        <div class="stat-hint">
          {{ summary.last_run_at ? t('logSources.summary.lastRun', { time: fmtTime(summary.last_run_at) }) : t('logSources.summary.noRun') }}
        </div>
      </div>
    </div>

    <div class="table-card">
      <el-table :data="data.items" v-loading="loading" size="small" :empty-text="t('logSources.empty')">
        <el-table-column :label="t('logSources.col.source')" min-width="150">
          <template #default="{ row }">
            <div class="src-name">{{ row.label || row.name }}</div>
            <span class="mono text-muted" style="font-size: 11px">
              {{ row.name }}<template v-if="row.source_code && row.source_code.toUpperCase() !== row.name"> · {{ row.source_code }}</template>
            </span>
          </template>
        </el-table-column>

        <el-table-column :label="t('logSources.col.stream')" min-width="180">
          <template #default="{ row }">
            <span v-if="row.stream_id" class="mono" style="font-size: 12px">{{ row.stream_id }}</span>
            <span v-else class="text-muted">{{ t('logSources.state.unconfigured') }}</span>
            <div v-if="row.query" class="mono text-muted" style="font-size: 11px">{{ row.query }}</div>
          </template>
        </el-table-column>

        <el-table-column :label="t('logSources.col.version')" width="90" align="center">
          <template #default="{ row }"><span class="mono">{{ row.schema_version }}</span></template>
        </el-table-column>

        <el-table-column :label="t('logSources.col.purpose')" width="150">
          <template #default="{ row }">
            <el-tag v-for="p in row.purpose" :key="p" size="small" effect="plain" style="margin-right: 4px">
              {{ t(`logSources.purpose.${p}`) }}
            </el-tag>
          </template>
        </el-table-column>

        <el-table-column :label="t('logSources.col.nature')" width="110" align="center">
          <template #default="{ row }">
            <el-tooltip :content="t(`logSources.form.natureHint.${row.log_nature || 'alert'}`)" placement="top">
              <el-tag size="small" :type="row.log_nature === 'access' ? 'info' : 'warning'" effect="plain">
                {{ t(`logSources.nature.${row.log_nature || 'alert'}`) }}
              </el-tag>
            </el-tooltip>
          </template>
        </el-table-column>

        <el-table-column :label="t('logSources.col.required')" width="110" align="center">
          <template #default="{ row }">
            <el-popover placement="top" width="320" trigger="hover">
              <template #reference>
                <span style="cursor: help">
                  <el-tag v-if="(row.errors || []).length" type="danger" size="small"
                          effect="plain" style="margin-right: 4px">!</el-tag>
                  {{ (row.required_fields || []).length
                  }}<span v-if="(row.optional_fields || []).length" class="dim">
                    +{{ (row.optional_fields || []).length }}</span>
                </span>
              </template>
              <div class="mono" style="font-size: 12px; line-height: 1.8">
                <div>{{ t('logSources.col.required') }}：{{ (row.required_fields || []).join(', ') || '-' }}</div>
                <div v-if="(row.optional_fields || []).length" class="dim">
                  {{ t('logSources.col.optional') }}：{{ (row.optional_fields || []).join(', ') }}
                </div>
                <div v-if="row.health.optional_skipped" class="field-warn">
                  {{ row.health.optional_skipped }}
                </div>
                <div v-for="(e, ei) in (row.errors || [])" :key="'e' + ei" class="field-warn"
                     style="margin-top: 6px">
                  {{ e }}
                </div>
                <div v-for="(w, wi) in (row.warnings || [])" :key="wi" class="field-warn"
                     style="margin-top: 6px">
                  {{ w }}
                </div>
              </div>
            </el-popover>
          </template>
        </el-table-column>

        <el-table-column :label="t('logSources.col.mapping')" width="96" align="center">
          <template #default="{ row }">
            <el-popover v-if="mapSummary(row).total" placement="top" width="340" trigger="hover">
              <template #reference>
                <div class="map-count" :class="{ 'map-warn': mapSummary(row).inert }">
                  <div>
                    {{ t('logSources.col.mapFieldShort') }}
                    <span class="mono">{{ mapSummary(row).fields }}</span>
                  </div>
                  <div>
                    {{ t('logSources.col.mapValueShort') }}
                    <span class="mono">{{ mapSummary(row).values }}</span>
                  </div>
                </div>
              </template>
              <div class="map-sec">{{ t('logSources.form.fieldMapping') }}</div>
              <div v-if="!mapSummary(row).fieldRows.length" class="dim">-</div>
              <div v-for="m in mapSummary(row).fieldRows" :key="'f' + m.k" class="map-line mono">
                {{ m.k }} ← {{ m.v }}
              </div>
              <div class="map-sec">{{ t('logSources.form.valueMapping') }}</div>
              <div v-if="!mapSummary(row).valueRows.length" class="dim">-</div>
              <div v-for="g in mapSummary(row).valueRows" :key="'v' + g.field" class="map-line">
                <span class="mono" :class="{ 'map-inert': !g.live }">{{ g.field }}</span>
                <span class="mono text-muted"> {{ g.pairs || '-' }}</span>
                <div v-if="!g.live" class="map-inert-note">{{ t('logSources.form.vmInert') }}</div>
              </div>
              <div class="map-foot">{{ t('logSources.form.mapFoot') }}</div>
            </el-popover>
            <span v-else class="text-muted">-</span>
          </template>
        </el-table-column>

        <el-table-column :label="t('logSources.col.fetched')" width="90" align="right">
          <template #default="{ row }"><span class="mono">{{ row.health.fetched }}</span></template>
        </el-table-column>

        <el-table-column :label="t('logSources.col.missing')" width="100" align="right">
          <template #default="{ row }">
            <el-popover v-if="row.health.missing_total" placement="top" width="240" trigger="hover">
              <template #reference>
                <span class="mono" :class="{ 'text-danger': row.health.missing_ratio > 0.005 }">
                  {{ pct(row.health.missing_ratio) }}
                </span>
              </template>
              <div class="mono" style="font-size: 12px; line-height: 1.8">
                <div v-for="(n, f) in row.health.missing" :key="f">{{ f }}: {{ n }}</div>
              </div>
            </el-popover>
            <span v-else class="mono text-muted">-</span>
          </template>
        </el-table-column>

        <el-table-column :label="t('logSources.col.schemaBad')" width="100" align="right">
          <template #default="{ row }">
            <span class="mono" :class="{ 'text-danger': row.health.schema_bad_ratio > 0.01 }">
              {{ row.health.schema_bad || '-' }}
            </span>
          </template>
        </el-table-column>

        <el-table-column :label="t('logSources.col.state')" width="110">
          <template #default="{ row }">
            <el-tooltip :content="t(`logSources.stateHint.${row.health.state}`)" placement="top">
              <el-tag size="small" :type="tagType(row.health.state)" effect="light">
                {{ t(`logSources.state.${row.health.state}`) }}
              </el-tag>
            </el-tooltip>
          </template>
        </el-table-column>

        <el-table-column :label="t('logSources.col.lastRun')" width="150">
          <template #default="{ row }">
            <span class="mono text-muted" style="font-size: 12px">{{ fmtTime(row.health.last_run_at) }}</span>
          </template>
        </el-table-column>

        <el-table-column :label="t('logSources.col.actions')" width="170" fixed="right">
          <template #default="{ row }">
            <el-button link type="primary" size="small" :disabled="!isAdmin" @click="openEdit(row)">
              {{ t('logSources.action.edit') }}
            </el-button>
            <el-button link type="warning" size="small" :disabled="!isAdmin" @click="openProbe(row)">
              {{ t('logSources.action.probe') }}
            </el-button>
          </template>
        </el-table-column>
      </el-table>
    </div>

    <div class="table-card" style="margin-top: 16px">
      <h3 style="margin: 0 0 10px; font-size: 14px">{{ t('logSources.spec.title') }}</h3>
      <p class="text-muted" style="font-size: 12px; margin: 0 0 8px">{{ t('logSources.spec.desc') }}</p>
      <p class="text-muted" style="font-size: 12px; margin: 0">
        {{ t('logSources.spec.reject', { stream: 'norm-*-reject' }) }}
      </p>
    </div>

    <el-drawer v-model="drawer.open" :title="drawer.title" size="520px" destroy-on-close>
      <el-form v-if="drawer.row" label-position="top" size="small">
        <template v-if="drawer.mode === 'create'">
          <el-form-item :label="t('logSources.form.sourceType')">
            <el-select v-model="form.source_code" style="width: 100%" @change="onSourceTypeChange">
              <el-option v-for="c in SOURCE_TYPES" :key="c" :label="t(`logSources.sourceType.${c}`)" :value="c" />
            </el-select>
            <div class="form-hint">{{ t('logSources.form.sourceTypeHint') }}</div>
          </el-form-item>
          <el-form-item :label="t('logSources.form.streamName')">
            <el-input
              v-model="form.name" maxlength="16" class="mono"
              :placeholder="t('logSources.form.streamNamePlaceholder')"
              @input="form.name = (form.name || '').toUpperCase()"
            />
            <div class="form-hint">{{ t('logSources.form.streamNameHint') }}</div>
          </el-form-item>
        </template>
        <el-form-item v-else :label="t('logSources.form.streamName')">
          <span class="mono">{{ drawer.row.name }}</span>
          <span class="dim" style="margin-left: 8px">{{ t('logSources.form.streamNameReadonly') }}</span>
        </el-form-item>
        <el-form-item :label="t('logSources.form.label')">
          <el-input v-model="form.label" maxlength="64" :placeholder="t('logSources.form.labelPlaceholder')" />
        </el-form-item>

        <el-form-item :label="t('logSources.form.streamId')">
          <el-select
            v-model="form.stream_id"
            filterable allow-create default-first-option clearable
            style="width: 100%"
            :placeholder="t('logSources.form.streamPlaceholder')"
            :loading="loadingStreams"
            :no-data-text="streamHint || t('logSources.stream.empty')"
            @visible-change="onStreamDropdown"
            @change="onStreamPick"
          >
            <el-option v-for="s in streamOptions" :key="s.id" :label="s.title" :value="s.id">
              <div class="opt-row">
                <span class="opt-title">{{ s.title }}</span>
                <el-tag
                  v-if="s.suggested && s.suggested === suggestedRole"
                  size="small" type="success" effect="plain"
                >{{ t('logSources.stream.suggested') }}</el-tag>
                <span class="opt-id mono">{{ s.id }}</span>
              </div>
            </el-option>
          </el-select>
          <div class="form-hint">{{ t('logSources.form.streamIdHint') }}</div>
          <div class="form-hint stream-hint">
            <span>{{ streamHint }}</span>
            <a v-if="mcpReady" class="link" @click.prevent="loadStreams(true)">
              {{ loadingStreams ? t('logSources.stream.loading') : t('logSources.stream.refresh') }}
            </a>
          </div>
        </el-form-item>

        <el-form-item :label="t('logSources.form.query')">
          <el-input v-model="form.query" maxlength="255" class="mono" placeholder="source_code:ztna" />
          <div class="form-hint">{{ t('logSources.form.queryHint') }}</div>
          <div v-if="queryTypo" class="field-warn">{{ queryTypo }}</div>
        </el-form-item>

        <el-form-item :label="t('logSources.form.schemaVersion')">
          <el-input v-model="form.schema_version" maxlength="16" style="width: 140px" class="mono" />
          <div class="form-hint">{{ t('logSources.form.schemaVersionHint') }}</div>
        </el-form-item>

        <el-form-item :label="t('logSources.form.maxRecords')">
          <el-input-number
            v-model="form.max_records" :min="0" :max="10000" :step="500"
            controls-position="right" style="width: 160px"
          />
          <span class="dim" style="margin-left: 8px">
            {{ t('logSources.form.maxRecordsGlobal', { n: (data.summary?.max_records || 0).toLocaleString() }) }}
          </span>
          <div class="form-hint">{{ t('logSources.form.maxRecordsHint') }}</div>
        </el-form-item>

        <el-form-item :label="t('logSources.form.requiredFields')">
          <div class="picker-row">
            <el-select
              v-model="form.required_fields" multiple filterable default-first-option
              style="width: 100%"
            >
              <el-option v-for="f in fieldOptions" :key="f.name" :label="f.name" :value="f.name">
                <span class="mono">{{ f.name }}</span>
                <span class="dim"> · {{ f.label }}</span>
              </el-option>
            </el-select>
            <el-button v-if="hasPreset" link type="primary" size="small" @click="applyPreset">
              {{ t('logSources.form.applyPreset') }}
            </el-button>
          </div>
          <div class="form-hint">{{ t('logSources.form.requiredHint') }}</div>
          <div v-if="unknownFields.length" class="field-warn">
            {{ t('logSources.form.unknownFields', { fields: unknownFields.join('、') }) }}
            <el-button link type="primary" size="small" @click="fixUnknown">
              {{ t('logSources.form.fixUnknown') }}
            </el-button>
          </div>
          <div v-if="missingBlocking.length" class="field-warn">
            {{ t('logSources.form.missingBlocking', { fields: missingBlocking.join(', ') }) }}
          </div>
          <div v-if="identityWarn" class="field-warn">{{ identityWarn }}</div>
          <div v-if="fieldStatus.length" class="field-status">
            <div v-for="st in fieldStatus" :key="st.field" class="field-chip">
              <el-tag size="small"
                :type="st.level === 'blocking' ? 'danger' : (st.level === 'suggested' ? 'warning' : 'info')">
                {{ st.field }}
              </el-tag>
              <span class="mono">→ {{ st.graylog }}</span>
              <span class="dim">（{{ t('logSources.form.how_' + st.how) }}）{{ st.label }}</span>
            </div>
          </div>
        </el-form-item>

        <el-form-item :label="t('logSources.form.optionalFields')">
          <el-select
            v-model="form.optional_fields" multiple filterable default-first-option
            style="width: 100%"
          >
            <el-option v-for="f in fieldOptions" :key="f.name" :label="f.name" :value="f.name">
              <span class="mono">{{ f.name }}</span>
              <span class="dim"> · {{ f.label }}</span>
            </el-option>
          </el-select>
          <div class="form-hint">{{ t('logSources.form.optionalHint') }}</div>
          <div v-if="optionalMissing.length" class="field-warn">
            {{ t('logSources.form.optionalMissing', { fields: optionalMissing.join(', ') }) }}
          </div>
        </el-form-item>

        <el-form-item :label="t('logSources.form.fieldMapping')">
          <div class="mapping-box">
            <div v-for="(m, i) in form.field_mapping" :key="i" class="mapping-row">
              <el-select
                v-model="m.k" filterable default-first-option
                :placeholder="t('logSources.form.mapPlatform')" class="mono mapping-input"
              >
                <el-option v-for="f in fieldOptions" :key="f.name" :label="f.name" :value="f.name">
                  <span class="mono">{{ f.name }}</span>
                  <span class="dim"> · {{ f.label }}</span>
                </el-option>
              </el-select>
              <span class="mapping-arrow">→</span>
              <el-input
                v-model="m.v" maxlength="64" class="mono mapping-input"
                :placeholder="t('logSources.form.mapGraylog')"
              />
              <el-button link type="danger" size="small" @click="form.field_mapping.splice(i, 1)">
                {{ t('logSources.form.mapRemove') }}
              </el-button>
            </div>
            <el-button size="small" @click="form.field_mapping.push({ k: '', v: '' })">
              + {{ t('logSources.form.mapAdd') }}
            </el-button>
            <div class="form-hint">{{ t('logSources.form.mappingHint') }}</div>
          </div>
        </el-form-item>

        <el-form-item :label="t('logSources.form.valueMapping')">
          <div class="mapping-box">
            <div v-for="(g, gi) in form.value_mapping" :key="gi" class="mapping-group">
              <div class="mapping-group-head">
                <el-select
                  v-model="g.field" filterable allow-create default-first-option
                  :placeholder="t('logSources.form.vmField')" class="mono mapping-input"
                >
                  <el-option v-for="f in valueFieldOptions" :key="f" :label="f" :value="f" />
                </el-select>
                <el-button link type="danger" size="small"
                           @click="form.value_mapping.splice(gi, 1)">
                  {{ t('logSources.form.mapRemove') }}
                </el-button>
              </div>
              <div v-if="g.field && g.field !== 'action'" class="field-warn">
                {{ t('logSources.form.vmInert') }}
              </div>
              <div v-for="(r, ri) in g.rows" :key="ri" class="mapping-row">
                <el-input v-model="r.raw" maxlength="64" class="mono mapping-input"
                          :placeholder="t('logSources.form.vmRaw')" />
                <span class="mapping-arrow">→</span>
                <el-select v-model="r.canon" filterable allow-create class="mono mapping-input"
                           :placeholder="t('logSources.form.vmCanon')">
                  <el-option v-for="c in ACTION_VOCAB" :key="c" :label="c" :value="c" />
                </el-select>
                <el-button link type="danger" size="small" @click="g.rows.splice(ri, 1)">
                  {{ t('logSources.form.mapRemove') }}
                </el-button>
              </div>
              <el-button size="small" @click="g.rows.push({ raw: '', canon: '' })">
                + {{ t('logSources.form.vmAddValue') }}
              </el-button>
            </div>
            <el-button size="small" @click="form.value_mapping.push({ field: 'action', rows: [{ raw: '', canon: '' }] })">
              + {{ t('logSources.form.vmAddField') }}
            </el-button>
            <div class="form-hint">{{ t('logSources.form.vmHint') }}</div>
          </div>
        </el-form-item>

        <el-form-item :label="t('logSources.form.ipWhitelist')">
          <el-input
            v-model="form.ip_whitelist_text" type="textarea" :rows="2" class="mono"
            :placeholder="t('logSources.form.whitelistHint')"
          />
        </el-form-item>

        <el-form-item :label="t('logSources.form.nature')">
          <el-radio-group v-model="form.log_nature" @change="onNatureChange">
            <el-radio value="alert">{{ t('logSources.nature.alert') }}</el-radio>
            <el-radio value="access">{{ t('logSources.nature.access') }}</el-radio>
          </el-radio-group>
          <div class="form-hint">{{ t(`logSources.form.natureHint.${form.log_nature}`) }}</div>
        </el-form-item>

        <el-form-item :label="t('logSources.form.purpose')">
          <el-checkbox-group v-model="form.purpose">
            <el-checkbox v-for="p in ['lba', 'patrol', 'soar', 'edge']" :key="p" :value="p">
              {{ t(`logSources.purpose.${p}`) }}
            </el-checkbox>
          </el-checkbox-group>
          <div class="form-hint">{{ t('logSources.form.purposeHint') }}</div>
        </el-form-item>

        <el-form-item :label="t('logSources.form.enabled')">
          <el-switch v-model="form.enabled" />
          <div class="form-hint">{{ t('logSources.form.enabledHint') }}</div>
        </el-form-item>
      </el-form>

      <template #footer>
        <div class="drawer-foot">
          <el-button v-if="drawer.mode === 'edit'" size="small" :loading="verifying" @click="verifyStream(drawer.row)">
            {{ verifying ? t('logSources.action.verifying') : t('logSources.action.verify') }}
          </el-button>
          <div>
            <el-button size="small" @click="drawer.open = false">{{ t('logSources.form.cancel') }}</el-button>
            <el-button size="small" type="primary" :loading="saving" @click="save">{{ t('logSources.form.save') }}</el-button>
          </div>
        </div>
      </template>
    </el-drawer>

    <el-dialog v-model="streamDialog.open" :title="t('logSources.stream.fromGraylog')" width="720px">
      <p class="dialog-desc">{{ t('logSources.stream.dialogHint') }}</p>
      <el-table :data="streamOptions" size="small" max-height="420" :empty-text="streamHint">
        <el-table-column :label="t('logSources.stream.col.title')" min-width="180" prop="title" />
        <el-table-column :label="t('logSources.stream.col.id')" min-width="220">
          <template #default="{ row }">
            <span class="mono" style="font-size: 12px">{{ row.id }}</span>
          </template>
        </el-table-column>
        <el-table-column :label="t('logSources.stream.col.suggested')" width="110">
          <template #default="{ row }">
            <el-tag v-if="row.suggested" size="small" effect="plain">{{ row.suggested }}</el-tag>
            <span v-else class="text-muted">-</span>
          </template>
        </el-table-column>
        <el-table-column :label="t('logSources.stream.col.desc')" min-width="180">
          <template #default="{ row }">
            <span class="text-muted" style="font-size: 12px">{{ row.description || '-' }}</span>
          </template>
        </el-table-column>
        <el-table-column width="72" align="right">
          <template #default="{ row }">
            <el-button link size="small" @click="copyId(row.id)">{{ t('logSources.stream.copy') }}</el-button>
          </template>
        </el-table-column>
      </el-table>
      <el-collapse v-if="!streamOptions.length && streamAttempts.length" class="diag-box">
        <el-collapse-item :title="t('logSources.stream.diagTitle')" name="diag">
          <p class="dialog-desc">{{ t('logSources.stream.diagHint') }}</p>
          <div v-for="(a, i) in streamAttempts" :key="i" class="diag-row">
            <span :class="['diag-dot', a.ok ? 'ok' : 'fail']"></span>
            <span class="diag-step">{{ a.step }}</span>
            <span v-if="a.ok" class="diag-count">→ {{ a.count }}</span>
            <span v-else-if="a.detail" class="diag-err">{{ a.detail }}</span>
            <div v-if="a.raw" class="diag-raw">{{ a.raw }}</div>
          </div>
        </el-collapse-item>
      </el-collapse>
      <template #footer>
        <el-button size="small" :loading="loadingStreams" @click="loadStreams(true)">
          {{ loadingStreams ? t('logSources.stream.loading') : t('logSources.stream.refresh') }}
        </el-button>
        <el-button size="small" type="primary" @click="streamDialog.open = false">
          {{ t('common.action.close') }}
        </el-button>
      </template>
    </el-dialog>

    <el-dialog v-model="mcpDialog.open" :title="t('logSources.mcp.title')" width="600px">
      <el-alert
        v-if="mcpDialog.info && !mcpDialog.info.error && mcpDialog.info.server && mcpDialog.info.server.name"
        type="success" show-icon :closable="false" style="margin-bottom: 12px"
        :title="t('logSources.mcp.connected', { name: mcpDialog.info.server.name, ver: mcpDialog.info.server.version || '-' })"
      />
      <el-alert
        v-else-if="mcpDialog.info && mcpDialog.info.error"
        type="error" show-icon :closable="false" style="margin-bottom: 12px"
        :title="mcpDialog.info.error"
      />
      <el-form label-position="top" size="small">
        <el-form-item :label="t('logSources.mcp.url')" required>
          <el-input v-model="mcpForm.mcp_url" clearable placeholder="https://graylog.example.com/api/mcp" class="mono" />
          <div class="form-hint">{{ t('logSources.mcp.urlHint') }}</div>
        </el-form-item>
        <el-form-item :label="t('logSources.mcp.token')">
          <el-input
            v-model="mcpForm.mcp_token" type="password" show-password clearable
            :placeholder="mcpTokenSet ? t('logSources.mcp.tokenSet', { hint: mcpTokenHint || '-' }) : t('logSources.mcp.tokenPlaceholder')"
          />
          <div class="form-hint">{{ t('logSources.mcp.tokenHint') }}</div>
        </el-form-item>
        <el-form-item :label="t('logSources.mcp.auth')">
          <el-select v-model="mcpForm.mcp_auth" style="width: 100%">
            <el-option value="token" :label="t('logSources.mcp.authToken')" />
            <el-option value="bearer" :label="t('logSources.mcp.authBearer')" />
            <el-option value="basic" :label="t('logSources.mcp.authBasic')" />
            <el-option value="raw" :label="t('logSources.mcp.authRaw')" />
            <el-option value="none" :label="t('logSources.mcp.authNone')" />
          </el-select>
        </el-form-item>
      </el-form>
      <div class="form-hint">
        {{ mcpDialog.source === 'db' ? t('logSources.mcp.sourceDb') : t('logSources.mcp.sourceEnv') }}
        · {{ t('logSources.mcp.plainHint') }}
      </div>
      <template #footer>
        <el-button size="small" :loading="mcpTesting" @click="testMcp(false)">
          {{ mcpTesting ? t('logSources.mcp.testing') : t('logSources.mcp.test') }}
        </el-button>
        <el-button size="small" @click="mcpDialog.open = false">{{ t('common.action.close') }}</el-button>
        <el-button size="small" type="primary" :loading="mcpSaving" @click="saveMcp">
          {{ t('logSources.form.save') }}
        </el-button>
      </template>
    </el-dialog>

    <el-dialog v-model="probe.open" :title="t('logSources.probe.title', { name: probe.label })" width="700px" destroy-on-close>
      <div v-loading="probe.loading" style="min-height: 120px">
        <template v-if="probe.data">
          <el-alert v-if="probe.data.error" type="error" show-icon :closable="false"
                    :title="probe.data.error" style="margin-bottom: 12px" />
          <el-descriptions v-else :column="3" size="small" border>
            <el-descriptions-item :label="t('logSources.probe.tool')">
              <span class="mono">{{ probe.data.tool }}</span>
            </el-descriptions-item>
            <el-descriptions-item :label="t('logSources.probe.fetched')">
              <b>{{ probe.data.fetched }}</b>
            </el-descriptions-item>
            <el-descriptions-item :label="t('logSources.probe.control')">
              {{ probe.data.control.fetched }}
            </el-descriptions-item>
          </el-descriptions>

          <p v-if="probeHint" class="dialog-desc" style="margin: 10px 0 0">{{ probeHint }}</p>

          <template v-if="probeFields.length">
            <h4 class="probe-title">{{ t('logSources.probe.fieldsTitle') }}</h4>
            <div class="probe-chips">
              <el-tag v-for="f in probeFields" :key="f.name" size="small" effect="plain">
                <span class="mono">{{ f.name }}</span>
                <span class="dim"> × {{ f.count }}</span>
              </el-tag>
            </div>
            <div class="form-hint">{{ t('logSources.probe.fieldsHint') }}</div>
          </template>

          <template v-if="probeOptional.length">
            <h4 class="probe-title">{{ t('logSources.probe.optionalTitle') }}</h4>
            <div class="probe-chips">
              <el-tag v-for="f in probeOptional" :key="f.name" size="small" effect="plain"
                      :type="f.present ? 'success' : 'danger'">
                {{ f.label }}
                <span class="mono">{{ f.present }}/{{ f.total }}</span>
              </el-tag>
            </div>
            <div class="form-hint">{{ t('logSources.probe.optionalHint') }}</div>
          </template>

          <h4 class="probe-title">{{ t('logSources.probe.args') }}</h4>
          <pre class="code-block">{{ pretty(probe.data.arguments) }}</pre>

          <template v-if="probeSchema">
            <h4 class="probe-title">{{ t('logSources.probe.schema') }}</h4>
            <pre class="code-block">{{ probeSchema }}</pre>
          </template>

          <h4 class="probe-title">{{ t('logSources.probe.raw') }}</h4>
          <pre class="code-block">{{ probe.data.raw || t('logSources.probe.emptyRaw') }}</pre>
        </template>
      </div>
      <template #footer>
        <el-button size="small" :loading="probe.loading" @click="runProbe(probe.row)">{{ t('logSources.probe.again') }}</el-button>
        <el-button size="small" @click="probe.open = false">{{ t('common.action.close') }}</el-button>
      </template>
    </el-dialog>
  </div>
</template>

<script setup>
import { computed, onMounted, reactive, ref } from 'vue'
import { fmtDateTime as fmtTime } from '../utils/time'
import { useI18n } from 'vue-i18n'
import { ElMessage } from 'element-plus'
import { Refresh, List, Connection, Plus } from '@element-plus/icons-vue'
import api from '../api'
import { store } from '../store'

const { t } = useI18n()

const loading = ref(false)
const saving = ref(false)
const verifying = ref(false)
const drawer = reactive({ open: false, row: null, title: '', mode: 'edit' })
const SOURCE_TYPES = ['ips', 'waf', 'ztna', 'nta']
const form = reactive({
  name: '', source_code: '',
  label: '', stream_id: '', query: '', schema_version: '1.0',
  required_fields: [], optional_fields: [], field_mapping: [], value_mapping: [],
  purpose: [], enabled: true,
  log_nature: 'alert',
  // 单流取数上限：0 = 跟随全局（巡检设置页）。只有访问类流需要单独调大，
  // 共用一个值时「给零信任加额度」会连 IPS/WAF 一起拉，整轮被最慢那条拖住。
  max_records: 0,
})
// 平台标准动作词表：规则只认这些值，厂商枚举在值映射里翻过来
const ACTION_VOCAB = ['observe', 'audit', 'block', 'ban', 'pass', 'reject']
// 值映射的字段固定是 action：采集与巡检都只取 value_mapping["action"]。
// 可选列表里只放 action，避免「配在 waf_action 名下、后台永远不读」的坑
// （设备列名叫 waf_action 时，先在「字段映射」里把它指到 action）。
const valueFieldOptions = ['action']
const data = reactive({ mcp: {}, items: [], summary: {}, spec: {} })

// 当前正在编辑/创建的数据源类型：创建模式跟随表单，编辑模式取行数据
const activeCode = computed(() => (
  drawer.mode === 'create' ? form.source_code : drawer.row?.source_code
))

// ---- 必填字段校验（与后端 patrol_settings.validate_required_fields 同口径）----
// 阻断项：ts/src_ip 缺失保存会被后端 400 拒绝；其余按源给出建议提示
const BLOCKING_FIELDS = ['ts', 'src_ip']
const SUGGESTED_BY_SOURCE = {
  ips: ['action', 'severity'], waf: ['action', 'url'],
  ztna: ['username', 'display_name', 'ua_class', 'dst_domain', 'l7_app_request_type',
         'auth_result', 'session_id'],
}
const FIELD_LABELS = {
  ts: '日志时间', src_ip: '来源IP', source_ip: '三层头IP', xff_ip: 'XFF客户端IP',
  xff_raw: 'XFF原始链', action: '动作', severity: '级别', url: '请求路径',
  status_code: '状态码', ua_raw: 'User-Agent', ua_class: '设备类型', username: '账号',
  display_name: '显示名', l7_app_request_type: '请求类型', dst_domain: '目标域名',
  // 复核字段：只用来查证设备给不给，不参与契约健康度
  method: '请求方法', query: '查询串', dst_ip: '目标地址', dst_port: '目标端口',
  out_bytes: '响应字节', content_type: '内容类型', ua_family: '客户端族',
  // 关联字段（集团标准 v1.1）：前五个决定关联能不能做，其余是查证
  session_id: '会话/请求ID', auth_result: '认证结果', outcome: '事件结果',
  direction: '流量方向', rule_id: '规则ID', src_port: '来源端口',
  protocol: '协议', app_protocol: '应用层协议', in_bytes: '请求字节',
  duration: '时长', device_id: '设备标识', site_id: '站点/出口',
  client_type: '终端类型', assigned_ip: '分配地址', resource: '访问资源',
  user_id: '用户ID', user_type: '账号类型', threat_type: '攻击类型',
}
const FIELD_ALIASES = { ts: 'timestamp', src: 'source' }   // 与后端 REQUEST_FIELD_ALIASES 同步

const fieldStatus = computed(() => {
  const mapping = Object.fromEntries((form.field_mapping || [])
    .filter((m) => m.k && m.v).map((m) => [m.k.trim(), m.v.trim()]))
  const suggested = SUGGESTED_BY_SOURCE[activeCode.value] || []
  return (form.required_fields || []).map((f) => {
    const graylog = mapping[f] || FIELD_ALIASES[f] || f
    const how = mapping[f] ? 'mapping' : (FIELD_ALIASES[f] ? 'alias' : 'same')
    const level = BLOCKING_FIELDS.includes(f) ? 'blocking'
      : (suggested.includes(f) ? 'suggested' : 'optional')
    return { field: f, graylog, how, level, label: FIELD_LABELS[f] || '' }
  })
})
const missingBlocking = computed(() =>
  BLOCKING_FIELDS.filter((f) => !(form.required_fields || []).includes(f)))

// 身份列：LBA 唯一聚合主体。缺了会「保存成功、试取成功、采集器照跑，但全是匿名」，
// 2026-12-13 真机就是这么坏了三天——所以边输入边提示，不等保存后才在采集日志里发现。
const IDENTITY_SOURCE = 'ztna'
const identityWarn = computed(() => {
  if (activeCode.value !== IDENTITY_SOURCE) return ''
  const declared = [...(form.required_fields || []), ...(form.optional_fields || [])]
  if (declared.includes('username')) return ''
  const target = (form.field_mapping || [])
    .filter((m) => (m.k || '').trim() === 'username' && (m.v || '').trim())
    .map((m) => m.v.trim())[0]
  // 把设备列名直接写进必填：能取到值，但反写会 pop 掉它，契约统计假报缺失
  if (target && declared.includes(target)) {
    return t('logSources.form.identityNative', { field: target })
  }
  return t('logSources.form.identityWarn')
})

// `_exists_` 少了冒号时 Graylog 不把它当字段判断，这半段条件静默失效：
// 有心排除 302 认证与匿名访问，实际一条都没排除，认证前流量全部混入（它们没有工号）。
const queryTypo = computed(() =>
  /_exists_(?!\s*:)/.test(form.query || '') ? t('logSources.form.queryExistsTypo') : '')

// Graylog 流清单：进入下拉时懒加载一次，之后复用；「刷新清单」可强制重取。
// 读的是 MCP 的 list_streams（服务端 /patrols/mcp/status 已封装），
// 拿不到就退回手填，不阻塞编辑。
const streamOptions = ref([])
const loadingStreams = ref(false)
const streamsLoaded = ref(false)
const streamHint = ref('')
const streamAttempts = ref([])
const mcpReady = ref(false)
const streamDialog = reactive({ open: false })

// Graylog 接入：地址与 Token 存在巡检配置里（patrol_setting），
// 这里只是把入口搬到数据源页，读写走同一对接口，不另造配置源。
const mcpDialog = reactive({ open: false, info: null, source: '' })
const mcpForm = reactive({ mcp_url: '', mcp_token: '', mcp_auth: 'token' })
const mcpTokenSet = ref(false)
const mcpTokenHint = ref('')
const mcpTesting = ref(false)
const mcpSaving = ref(false)

// 「试取」：对单个源立即打一次 Graylog（不受巡检间隔约束、不落库），
// 把实际发送的参数和服务端原始返回摆出来——「无数据」到底卡在哪一步一看就知道。
const probe = reactive({ open: false, loading: false, row: null, label: '', data: null })
const probeSchema = computed(() => {
  const props = probe.data?.schema?.properties
  if (!props || typeof props !== 'object') return ''
  return Object.entries(props).map(([name, type]) => `${name}: ${type || 'any'}`).join('\n')
})
const probeHint = computed(() => {
  const d = probe.data
  if (!d || d.error) return ''
  if (d.fetched > 0) return t('logSources.probe.hintOk')
  if ((d.control?.fetched || 0) > 0) return t('logSources.probe.hintFiltered')
  return t('logSources.probe.hintEmpty')
})

const ROLE_BY_CODE = { ips: 'IPS', waf: 'WAF', ztna: 'ZTNA' }
const suggestedRole = computed(() => ROLE_BY_CODE[activeCode.value] || '')

const isAdmin = computed(() => store.role === 'admin')
const summary = computed(() => data.summary || {})

// 契约字段目录：由后端 `/log-sources/field-catalog` 下发，是必填/复核下拉的唯一来源。
// 为什么不在前端写死：字段名属契约层，写死就等于多一份真源。2026-12-13 前端那份
// 硬编码清单少了 display_name / dst_domain / l7_app_request_type 三项（恰好都在零信任
// 必填里），一旦把自由输入关掉，姓名列就再也选不回来——比原来的 bug 更狠。
const catalog = ref({ items: [], presets: {} })
const catalogLoading = ref(false)
async function loadCatalog() {
  if (catalogLoading.value || (catalog.value.items || []).length) return
  catalogLoading.value = true
  try {
    const res = await api.logSourceFields()
    if (res && Array.isArray(res.items)) catalog.value = res
  } catch (e) {
    // 目录拉不到时退到本地兜底（下面 fieldOptions），只影响说明文字，不影响选值
  } finally {
    catalogLoading.value = false
  }
}
onMounted(loadCatalog)

// 兜底清单：仅在后端目录取不到时使用。键取 FIELD_LABELS——它和后端 ROLE_LABELS
// 一一对应，**不含**任何设备列名（waf_action / employee_id 这类不在这里）。
const DERIVED_FIELDS = ['ua_family', 'ip_verdict', 'src_ip_confidence',
  'src_ip_source', 'spoof_reason']
// 兜底名单（后端目录取不到时用）：FIELD_LABELS 的键 + 派生字段。
// 故意不含任何设备列名——旧前端那份清单里混着 waf_action / url_query 这类名字，
// 正是它们让「自由输入」看起来"有得选"。
const fallbackNames = computed(() => {
  const set = new Set(Object.keys(FIELD_LABELS))
  DERIVED_FIELDS.forEach((name) => set.add(name))
  return [...set]
})
const fieldOptions = computed(() => {
  const items = catalog.value.items || []
  const code = activeCode.value
  if (items.length) {
    // 本源推荐过的排前面：下拉几十项，先让人看到自己该用的那几个
    const rank = (f) => ((f.sources || []).includes(code) ? 0 : 1)
    return [...items].sort((a, b) => rank(a) - rank(b))
  }
  return fallbackNames.value.map((name) => ({
    name, label: FIELD_LABELS[name] || '', derived: DERIVED_FIELDS.includes(name),
    tier: 'extra', sources: [],
  }))
})
const contractNames = computed(() => {
  const items = catalog.value.items || []
  return new Set(items.length ? items.map((f) => f.name) : fallbackNames.value)
})
const hasPreset = computed(() =>
  Boolean((catalog.value.presets || {})[activeCode.value]))

// 清单里「不是平台字段」的值：设备列名（employee_id）、拼错的名字、旧版前端造出来的
// 野字段（url_query / ua_browser 等）。后端保存时会 400，这里先说清楚是哪几个。
const unknownFields = computed(() => {
  const names = contractNames.value
  if (!names.size) return []
  const declared = [...(form.required_fields || []), ...(form.optional_fields || [])]
  const left = (form.field_mapping || []).map((m) => (m.k || '').trim())
  return [...new Set([...declared, ...left].filter((n) => n && !names.has(n)))]
})

// 一键修：把写在清单里的设备列名「还」给映射——删掉非法名，同时保证它对应的
// 平台字段在清单里（例如必填里的 employee_id + 映射 username→employee_id
// 会变成 必填 username + 映射不动）。用户不用理解哪边是左哪边是右。
function fixUnknown() {
  const names = contractNames.value
  if (!names.size) return
  const mapping = form.field_mapping || []
  const ownerOf = (name) => {
    const hit = mapping.find((m) => (m.v || '').trim() === name
      && names.has((m.k || '').trim()))
    return hit ? hit.k.trim() : ''
  }
  const keep = (list) => {
    const out = []
    for (const name of list || []) {
      if (names.has(name)) { out.push(name); continue }
      const owner = ownerOf(name)
      if (owner && !out.includes(owner)) out.push(owner)
    }
    return out.filter((v, i, arr) => arr.indexOf(v) === i)
  }
  form.required_fields = keep(form.required_fields)
  form.optional_fields = keep(form.optional_fields)
    .filter((f) => !form.required_fields.includes(f))
  form.field_mapping = mapping.filter((m) => {
    const k = (m.k || '').trim()
    return !k || names.has(k)
  })
  form.value_mapping = (form.value_mapping || []).filter((g) => !g.field || names.has(g.field))
  ElMessage.success(t('logSources.form.fixUnknownDone'))
}

// 填入推荐值：接入新产品时不用先猜字段，拿一份能跑通的清单，再把设备真名填到映射右侧
function applyPreset() {
  const preset = (catalog.value.presets || {})[activeCode.value]
  if (!preset) return
  form.required_fields = [...(preset.required || [])]
  form.optional_fields = (preset.optional || [])
    .filter((f) => !form.required_fields.includes(f))
  ElMessage.success(t('logSources.form.applyPresetDone'))
}

// 复核字段里「本流一次都没取到值」的：说明设备不给这一列，提示但不算故障
const optionalMissing = computed(() => {
  const present = drawer.row?.health?.optional_present || {}
  return (form.optional_fields || []).filter((f) => f in present && !present[f])
})

// 探测结果：真实列名与条数（映射前），用来配 field_mapping 的依据
const probeFields = computed(() => {
  const raw = probe.data?.fields_present || {}
  return Object.entries(raw)
    .sort((a, b) => b[1] - a[1])
    .slice(0, 30)
    .map(([name, count]) => ({ name, count }))
})

// 探测时复核字段的填充情况：有值=设备给，没有=确认过设备不给
const probeOptional = computed(() => {
  const present = probe.data?.optional_present || {}
  return (probe.data?.optional_fields || []).map((name) => ({
    name,
    label: FIELD_LABELS[name] || name,
    present: present[name] || 0,
    total: probe.data?.fetched || 0,
  }))
})

function tagType(state) {
  if (state === 'ok') return 'success'
  if (state === 'degraded') return 'warning'
  if (state === 'failed') return 'danger'
  return 'info'
}

function pct(value) {
  return `${((value || 0) * 100).toFixed(2)}%`
}

// 列表上的「映射」列：配置存的是两份 dict，列表页原本没有任何地方能看到
// 已经配了哪些——只能点「编辑」翻抽屉，非管理员还点不开。这里把两份都摊平。
// 值映射只认 field=action 这一组（采集与巡检都只取 .get("action")），配在
// waf_action / ips_action 名下的不会生效，标出来比让它在后台空转好。
function mapSummary(row) {
  const fields = Object.entries(row?.field_mapping || {})
    .map(([k, v]) => ({ k, v }))
  const values = Object.entries(row?.value_mapping || {}).map(([field, table]) => {
    const pairs = Object.entries(table || {})
      .map(([raw, canon]) => `${raw}→${canon}`).join('、')
    return { field, pairs, live: field === 'action' }
  })
  const valueCount = Object.values(row?.value_mapping || {})
    .reduce((n, table) => n + Object.keys(table || {}).length, 0)
  return {
    fields: fields.length,
    values: valueCount,
    fieldRows: fields,
    valueRows: values,
    inert: values.filter((g) => !g.live && g.pairs).length,
    total: fields.length + values.length,
  }
}

// 时间显示统一走 utils/time：后端给的是不带时区标记的 UTC，必须补 Z 再转本地

async function load() {
  loading.value = true
  try {
    const res = await api.logSources()
    Object.assign(data, res || {})
  } catch (e) {
    // 拦截器已提示
  } finally {
    loading.value = false
  }
}

function openEdit(row) {
  drawer.row = row
  drawer.mode = 'edit'
  drawer.title = t('logSources.form.title', { name: row.label || row.name })
  form.name = row.name || ''
  form.source_code = row.source_code || ''
  form.label = row.label || ''
  form.stream_id = row.stream_id || ''
  form.query = row.query || ''
  form.schema_version = row.schema_version || '1.0'
  form.required_fields = [...(row.required_fields || [])]
  form.optional_fields = [...(row.optional_fields || [])]
  form.field_mapping = Object.entries(row.field_mapping || {})
    .map(([k, v]) => ({ k, v }))
  form.value_mapping = Object.entries(row.value_mapping || {})
    .map(([field, values]) => ({
      field,
      rows: Object.entries(values || {}).map(([raw, canon]) => ({ raw, canon })),
    }))
  form.ip_whitelist_text = (row.ip_whitelist || []).join('\n')
  form.purpose = [...(row.purpose || [])]
  // 日志性质：后端已按源补默认（零信任=访问类，其余=告警类），老数据也读得到
  form.log_nature = row.log_nature || (row.source_code === 'ztna' ? 'access' : 'alert')
  form.max_records = Number(row.max_records || 0)
  form.enabled = row.enabled !== false
  drawer.open = true
  sortStreams()
}

// 新增数据源：可建同源第二条流（如 ZTNA-AUTH 认证前 302 流），也能建任意新流
const ZTNA_PREAUTH_REQUIRED = ['ts', 'src_ip', 'url', 'l7_app_request_type', 'dst_domain']
const ZTNA_PREAUTH_OPTIONAL = ['status_code', 'ua_raw', 'ua_class', 'display_name',
  'method', 'query', 'session_id', 'dst_ip', 'dst_port']
async function openCreate() {
  await loadCatalog()
  drawer.mode = 'create'
  drawer.row = { name: '', source_code: 'ztna', health: {}, log_nature: 'access' }
  drawer.title = t('logSources.form.createTitle')
  form.name = ''
  form.source_code = 'ztna'
  form.label = ''
  form.stream_id = ''
  form.query = ''
  form.schema_version = '1.0'
  form.required_fields = []
  form.optional_fields = []
  form.field_mapping = []
  form.value_mapping = []
  form.ip_whitelist_text = ''
  form.purpose = ['patrol']
  form.enabled = true
  form.log_nature = 'access'
  form.max_records = 0
  applyTypeDefaults('ztna')
  drawer.open = true
  sortStreams()
}

function applyTypeDefaults(code) {
  // 新流只勾巡检；确需采集/边界再手动勾选，避免同源第二条流抢走 LBA/边界数据
  form.purpose = ['patrol']
  form.log_nature = code === 'ztna' ? 'access' : 'alert'
  const preset = (catalog.value.presets || {})[code]
  if (code === 'ztna' && form.log_nature === 'alert') {
    form.required_fields = [...ZTNA_PREAUTH_REQUIRED]
    form.optional_fields = [...ZTNA_PREAUTH_OPTIONAL]
  } else if (preset) {
    form.required_fields = [...(preset.required || [])]
    form.optional_fields = [...(preset.optional || [])]
  } else {
    form.required_fields = ['ts', 'src_ip']
    form.optional_fields = []
  }
}

function onSourceTypeChange(code) {
  applyTypeDefaults(code)
}

// 创建零信任流时切换告警类/访问类：认证前流按 IP 判定，契约里不该要 username
function onNatureChange(val) {
  if (drawer.mode !== 'create' || form.source_code !== 'ztna') return
  const preset = (catalog.value.presets || {}).ztna
  if (val === 'alert') {
    form.required_fields = [...ZTNA_PREAUTH_REQUIRED]
    form.optional_fields = [...ZTNA_PREAUTH_OPTIONAL]
  } else if (preset) {
    form.required_fields = [...(preset.required || [])]
    form.optional_fields = [...(preset.optional || [])]
  }
}

// 与当前源名匹配的流排最前：Graylog 里几十条流，翻起来太慢
function sortStreams() {
  streamOptions.value = [...streamOptions.value].sort((a, b) => {
    const sa = a.suggested && a.suggested === suggestedRole.value ? 1 : 0
    const sb = b.suggested && b.suggested === suggestedRole.value ? 1 : 0
    return sb - sa
  })
}

async function loadStreams(force = false) {
  if (loadingStreams.value) return
  if (streamsLoaded.value && !force) return
  loadingStreams.value = true
  try {
    const info = await api.patrolMcpStatus()
    if (!info?.configured) {
      mcpReady.value = false
      streamOptions.value = []
      streamAttempts.value = []
      streamHint.value = t('logSources.stream.noMcp')
      return
    }
    mcpReady.value = true
    const list = Array.isArray(info.streams) ? info.streams : []
    streamOptions.value = list
    streamAttempts.value = Array.isArray(info.streams_attempts) ? info.streams_attempts : []
    sortStreams()
    streamsLoaded.value = true
    streamHint.value = list.length
      ? t('logSources.stream.count', { n: list.length })
      : t('logSources.stream.empty')
  } catch (e) {
    // 拦截器已提示；保留手填入口
    streamHint.value = t('logSources.stream.loadFailed')
  } finally {
    loadingStreams.value = false
  }
}

function onStreamDropdown(visible) {
  if (visible) loadStreams()
}

function openStreams() {
  streamDialog.open = true
  loadStreams(true)
}

async function copyId(id) {
  try {
    await navigator.clipboard.writeText(id)
    ElMessage.success(t('logSources.stream.copied'))
  } catch (e) {
    // 非安全上下文（http、内嵌 webview）没有 clipboard API，退回让用户手选
    ElMessage.warning(id)
  }
}

function onStreamPick(id) {
  const hit = streamOptions.value.find((s) => s.id === id)
  if (!hit) return
  if (!form.label.trim()) form.label = hit.title
  // 名字关键词与当前源不符时提醒一句：防止把 ips 的流填进 ztna
  if (hit.suggested && hit.suggested !== suggestedRole.value) {
    ElMessage.warning(t('logSources.stream.mismatch', {
      title: hit.title, source: activeCode.value || '',
    }))
  }
}

async function openMcp() {
  mcpDialog.open = true
  mcpDialog.info = null
  mcpForm.mcp_token = ''
  try {
    const cfg = await api.patrolConfig()
    mcpForm.mcp_url = cfg.mcp_url || ''
    mcpForm.mcp_auth = cfg.mcp_auth || 'token'
    mcpTokenSet.value = !!cfg.token_set
    mcpTokenHint.value = cfg.token_hint || ''
    mcpDialog.source = cfg.source || ''
  } catch (e) {
    // 拦截器已提示
  }
  if (mcpForm.mcp_url) testMcp(true)
}

async function testMcp(silent) {
  const url = (mcpForm.mcp_url || '').trim()
  if (!url) {
    if (!silent) ElMessage.warning(t('logSources.mcp.needUrl'))
    return
  }
  mcpTesting.value = true
  try {
    const info = await api.patrolMcpTest({
      mcp_url: url,
      mcp_auth: mcpForm.mcp_auth,
      mcp_token: mcpForm.mcp_token || undefined,
    })
    mcpDialog.info = info
    if (!info?.error) {
      // 地址变了，流清单必须重拉，否则下拉里还是旧 Graylog 的流
      streamsLoaded.value = false
      await loadStreams(true)
    } else if (!silent) {
      ElMessage.error(info.error)
    }
  } catch (e) {
    // 拦截器已提示
  } finally {
    mcpTesting.value = false
  }
}

async function saveMcp() {
  const url = (mcpForm.mcp_url || '').trim()
  if (!url) {
    ElMessage.warning(t('logSources.mcp.needUrl'))
    return
  }
  mcpSaving.value = true
  try {
    // 只传这三个字段：后端 save() 对其余字段用当前值兜底，不会动流映射与节奏
    await api.patrolConfigSave({
      mcp_url: url,
      mcp_auth: mcpForm.mcp_auth,
      ...(mcpForm.mcp_token ? { mcp_token: mcpForm.mcp_token } : {}),
    })
    ElMessage.success(t('logSources.mcp.saved'))
    mcpDialog.open = false
    streamsLoaded.value = false
    streamOptions.value = []
    await load()
  } catch (e) {
    // 拦截器已提示
  } finally {
    mcpSaving.value = false
  }
}

async function save() {
  if (!drawer.row) return
  if (drawer.mode === 'create') {
    const name = (form.name || '').trim().toUpperCase()
    if (!name) {
      ElMessage.warning(t('logSources.form.streamNameRequired'))
      return
    }
    if (!/^[A-Z0-9_-]{1,16}$/.test(name)) {
      ElMessage.warning(t('logSources.form.streamNameInvalid'))
      return
    }
  }
  // 清单里混进非平台字段（设备列名/手写名字）会在后端 400，也可能取到值但反写无门。
  // 先拦：明确告诉用户点「一键修正」，别让他对着英文 400 猜。
  if (unknownFields.value.length) {
    ElMessage.warning(t('logSources.form.unknownBlock', {
      fields: unknownFields.value.join('、'),
    }))
    return
  }
  // 值映射先自查：字段为空（下拉输入后没回车确认）或标准值没选的行，
  // 后端会当非法项丢弃。静默丢一条比报错更难查——用户以为保存了，重开就没了。
  const groups = form.value_mapping || []
  const noField = groups.filter((g) => !(g.field || '').trim()
    && (g.rows || []).some((r) => (r.raw || '').trim())).length
  const noCanon = groups.filter((g) => (g.field || '').trim()
    && (g.rows || []).some((r) => (r.raw || '').trim() && !(r.canon || '').trim())).length
  if (noField || noCanon) {
    const parts = []
    if (noField) parts.push(t('logSources.form.vmNoField', { n: noField }))
    if (noCanon) parts.push(t('logSources.form.vmNoCanon', { n: noCanon }))
    ElMessage.warning(parts.join('；'))
    return
  }
  saving.value = true
  try {
    const mapping = {}
    form.field_mapping.forEach((m) => {
      const k = (m.k || '').trim()
      const v = (m.v || '').trim()
      if (k && v && k !== v) mapping[k] = v
    })
    const value_mapping = {}
    form.value_mapping.forEach((g) => {
      const field = (g.field || '').trim()
      const inner = {}
      g.rows.forEach((r) => {
        const raw = (r.raw || '').trim()
        const canon = (r.canon || '').trim()
        if (field && raw && canon && raw !== canon) inner[raw] = canon
      })
      if (field && Object.keys(inner).length) value_mapping[field] = inner
    })
    const ip_whitelist = form.ip_whitelist_text
      .split(/[\n,]/).map((x) => x.trim()).filter(Boolean)
    const payload = {
      label: form.label,
      stream_id: form.stream_id.trim(),
      query: form.query.trim(),
      schema_version: form.schema_version.trim() || '1.0',
      required_fields: form.required_fields,
      // 与后端 normalize 同口径：复核字段不能和必填重复，重复的必填优先
      optional_fields: (form.optional_fields || [])
        .filter((f) => !(form.required_fields || []).includes(f)),
      // 空映射传 null 而不是 {}：{} 在后端是「用户配了但一条都没有」，
      // 语义上等价于没配——零信任这类源会据此补设备实测映射。
      field_mapping: Object.keys(mapping).length ? mapping : null,
      value_mapping,
      ip_whitelist,
      purpose: form.purpose,
      enabled: form.enabled,
      log_nature: form.log_nature,
      // 0 传 0 而不是省略：省略在后端是「保留原值」，用户想把覆盖项清掉就清不掉
      max_records: Number(form.max_records || 0),
    }
    const res = drawer.mode === 'create'
      ? await api.logSourceCreate({
          ...payload,
          name: (form.name || '').trim().toUpperCase(),
          source_code: form.source_code,
        })
      : await api.logSourceUpdate(drawer.row.name || drawer.row.source_code, payload)
    // 能存下来 ≠ 能采到：身份列不在清单、query 语法失效都属于「保存成功但静默坏掉」，
    // 必须当场说出来，否则只能等采集日志里的 anon 数反过来提醒人。
    const warn = (res?.warnings || [])[0]
    if (warn) {
      ElMessage({ type: 'warning', message: warn, duration: 10000, showClose: true })
    } else {
      ElMessage.success(t('logSources.form.saved'))
    }
    // 本次只保存了这一条源，但别的源可能还带着同类问题（列表有红标）。
    // 这里点名，避免用户以为改完就干净了，也避免他再点一次又被别的源挡住。
    const others = (res?.other_sources || []).filter((s) => (s.errors || []).length)
    if (others.length) {
      ElMessage({
        type: 'warning', duration: 12000, showClose: true,
        message: t('logSources.form.otherSourcesBroken', {
          names: others.map((s) => s.label || s.source_code).join('、'),
        }),
      })
    }
    drawer.open = false
    await load()
  } catch (e) {
    // 拦截器已提示
  } finally {
    saving.value = false
  }
}

async function verifyStream(row) {
  if (!row) return
  verifying.value = true
  try {
    const info = await api.patrolMcpStatus()
    if (!info?.configured) {
      ElMessage.warning(t('logSources.action.verifyNoMcp'))
      return
    }
    const hit = (info.configured_streams || []).find(
      (s) => String(s.name || '').toUpperCase() === String(row.name).toUpperCase(),
    )
    const streamId = (form.stream_id || '').trim()
    if (!streamId) {
      ElMessage.warning(t('logSources.state.unconfigured'))
      return
    }
    // Graylog 的流清单只对「已保存的」stream_id 做比对：表单里改了新 ID 时
    // 直接校验会得出错误结论，先要求保存。
    if (!hit || hit.stream_id !== streamId) {
      ElMessage.warning(t('logSources.action.verifySaveFirst'))
      return
    }
    if (hit.exists === null || hit.exists === undefined) {
      ElMessage.warning(t('logSources.action.verifyNoMcp'))
      return
    }
    if (hit.exists === false) ElMessage.error(t('logSources.action.verifyMissing'))
    else ElMessage.success(t('logSources.action.verifyOk'))
  } catch (e) {
    // 拦截器已提示
  } finally {
    verifying.value = false
  }
}

function pretty(value) {
  if (value === null || value === undefined) return ''
  if (typeof value === 'string') return value
  try {
    return JSON.stringify(value, null, 2)
  } catch (e) {
    return String(value)
  }
}

function openProbe(row) {
  probe.open = true
  probe.row = row
  probe.label = row?.label || row?.name || ''
  probe.data = null
  runProbe(row)
}

async function runProbe(row) {
  if (!row) return
  probe.row = row
  probe.loading = true
  try {
    probe.data = await api.logSourceProbe(row.name || row.source_code)
  } catch (e) {
    // 拦截器已提示
  } finally {
    probe.loading = false
  }
}

onMounted(load)
</script>

<style scoped>
.head-actions {
  display: flex;
  gap: 8px;
}
.diag-box {
  margin-top: 10px;
}
.probe-title {
  margin: 14px 0 6px;
  font-size: 12px;
  color: var(--el-text-color-secondary);
  font-weight: 600;
}
.code-block {
  margin: 0;
  padding: 10px 12px;
  max-height: 220px;
  overflow: auto;
  background: var(--el-fill-color-light);
  border-radius: 6px;
  font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
  font-size: 12px;
  line-height: 1.5;
  white-space: pre-wrap;
  word-break: break-all;
}
.diag-row {
  display: flex;
  flex-wrap: wrap;
  align-items: baseline;
  gap: 6px;
  padding: 4px 0;
  font-size: 12px;
  border-bottom: 1px dashed var(--el-border-color-lighter);
}
.diag-dot {
  width: 6px;
  height: 6px;
  border-radius: 50%;
  flex: none;
}
.diag-dot.ok {
  background: var(--el-color-success);
}
.diag-dot.fail {
  background: var(--el-color-danger);
}
.diag-step {
  font-family: var(--el-font-family-mono, monospace);
  color: var(--el-text-color-regular);
}
.diag-count {
  color: var(--el-color-success);
}
.diag-err {
  color: var(--el-color-danger);
  word-break: break-all;
}
.diag-raw {
  flex-basis: 100%;
  margin: 2px 0 4px 12px;
  padding: 4px 8px;
  background: var(--el-fill-color-lighter);
  border-radius: 4px;
  color: var(--el-text-color-secondary);
  word-break: break-all;
  max-height: 72px;
  overflow: auto;
}
.dialog-desc {
  font-size: 12px;
  color: var(--el-text-color-secondary);
  margin: 0 0 10px;
  line-height: 1.6;
}
.mcp-bar {
  display: flex;
  align-items: center;
  gap: 10px;
  font-size: 12px;
  background: var(--el-fill-color-light);
  border-radius: 6px;
  padding: 6px 12px;
  margin-bottom: 12px;
}
.mcp-dot {
  width: 6px;
  height: 6px;
  border-radius: 50%;
  background: var(--el-color-success);
  flex: none;
}
.stat-row {
  display: grid;
  grid-template-columns: repeat(4, minmax(0, 1fr));
  gap: 16px;
  margin-bottom: 16px;
}
.stat-card {
  background: var(--el-bg-color);
  border: 1px solid var(--el-border-color-lighter);
  border-radius: 8px;
  padding: 14px 16px;
}
.stat-label {
  font-size: 12px;
  color: var(--el-text-color-secondary);
  margin-bottom: 8px;
}
.stat-value {
  font-size: 26px;
  font-weight: 500;
  line-height: 1.1;
  color: var(--el-text-color-primary);
}
.stat-bad {
  color: var(--el-color-danger);
}
.stat-unit {
  font-size: 12px;
  color: var(--el-text-color-secondary);
  margin-left: 4px;
}
.stat-hint {
  margin-top: 6px;
  font-size: 11px;
  color: var(--el-text-color-secondary);
}
.src-name {
  font-size: 13px;
  font-weight: 500;
}
.form-hint {
  font-size: 11px;
  color: var(--el-text-color-secondary);
  line-height: 1.6;
  margin-top: 4px;
}
.mapping-box {
  width: 100%;
}
.mapping-group { border: 1px solid var(--el-border-color-lighter); border-radius: 6px; padding: 8px; margin-bottom: 8px; }
.mapping-group-head { display: flex; align-items: center; gap: 8px; margin-bottom: 6px; }
.mapping-group-head .mapping-input { width: 220px; }
.mapping-row {
  display: flex;
  align-items: center;
  gap: 6px;
  margin-bottom: 6px;
}
.mapping-input {
  width: 180px;
}
.picker-row {
  display: flex;
  align-items: center;
  gap: 8px;
  width: 100%;
}
.mapping-arrow {
  color: var(--el-text-color-secondary);
}
.field-status {
  width: 100%;
  margin-top: 6px;
  display: flex;
  flex-direction: column;
  gap: 4px;
}
.field-chip {
  display: flex;
  align-items: center;
  gap: 6px;
  font-size: 12px;
}
.probe-chips {
  display: flex;
  flex-wrap: wrap;
  gap: 6px;
  margin: 6px 0;
}
.field-warn {
  width: 100%;
  margin-top: 6px;
  color: var(--el-color-danger);
  font-size: 12px;
}
.stream-hint {
  display: flex;
  justify-content: space-between;
  gap: 8px;
}
.stream-hint .link {
  color: var(--el-color-primary);
  cursor: pointer;
  white-space: nowrap;
}
.opt-row {
  display: flex;
  align-items: center;
  gap: 8px;
}
.opt-title {
  flex: 1;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}
.opt-id {
  font-size: 11px;
  color: var(--el-text-color-secondary);
}
.text-danger {
  color: var(--el-color-danger);
}
/* 本页模板里多处用 class="dim" 表示次要文字，但 scoped 样式一直没定义
   （别的页面各写各的），补上，否则「可选字段」「-」都不变灰 */
.dim {
  color: var(--el-text-color-secondary);
}
.drawer-foot {
  display: flex;
  justify-content: space-between;
  align-items: center;
}
/* 列表「映射」列：两行小字（字段数 / 值映射条数），悬停展开明细 */
.map-count {
  font-size: 11px;
  line-height: 1.6;
  color: var(--el-text-color-secondary);
  cursor: help;
}
.map-count .mono {
  color: var(--el-text-color-primary);
}
.map-warn {
  color: var(--el-color-warning);
}
.map-warn .mono {
  color: var(--el-color-warning);
}
.map-sec {
  font-size: 12px;
  font-weight: 600;
  color: var(--el-text-color-regular);
  margin: 6px 0 2px;
}
.map-line {
  font-size: 12px;
  line-height: 1.7;
  word-break: break-all;
}
.map-inert {
  color: var(--el-color-warning);
  text-decoration: line-through;
}
.map-inert-note {
  font-size: 11px;
  line-height: 1.4;
  color: var(--el-color-warning);
}
.map-foot {
  margin-top: 8px;
  padding-top: 6px;
  border-top: 1px dashed var(--el-border-color-lighter);
  font-size: 11px;
  line-height: 1.6;
  color: var(--el-text-color-secondary);
}
.mono {
  font-family: var(--el-font-family-mono, ui-monospace, SFMono-Regular, Menlo, monospace);
}
</style>
