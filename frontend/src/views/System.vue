<template>
  <div class="page">
    <div class="page-header">
      <div>
        <h2 class="page-title">
          {{ t('system.title') }}
          <el-tag size="small" type="info" effect="plain" style="margin-left: 8px; vertical-align: middle">v{{ status.version }}</el-tag>
        </h2>
        <p class="page-desc">{{ t('system.desc') }}</p>
      </div>
      <el-button :icon="Refresh" @click="load">{{ t('common.action.refresh') }}</el-button>
    </div>

    <el-tabs v-model="activeTab" class="system-tabs">
      <el-tab-pane :label="t('system.tabs.status')" name="status">

    <div class="table-card" style="margin-bottom: 16px">
      <h3 style="margin: 0 0 14px; font-size: 14px">{{ t('system.status.title') }}</h3>
      <el-descriptions :column="3" border size="small">
        <el-descriptions-item :label="t('system.status.version')">{{ status.version }}</el-descriptions-item>
        <el-descriptions-item :label="t('system.status.env')">{{ status.app_env }}</el-descriptions-item>
        <el-descriptions-item :label="t('system.status.database')">{{ status.database }}</el-descriptions-item>
        <el-descriptions-item :label="t('system.status.taskMode')">{{ status.task_eager ? t('system.status.taskModeSync') : t('system.status.taskModeCelery') }}</el-descriptions-item>
        <el-descriptions-item :label="t('system.status.cache')">{{ cacheMode }}</el-descriptions-item>
        <el-descriptions-item :label="t('system.status.plugins')">{{ status.plugin_count }}</el-descriptions-item>
        <!-- 这三个值是「部署到底生效了没有」的直接证据：进程启动时间 +
            进程加载的 commit。重启过，启动时间就会变。 -->
        <el-descriptions-item :label="t('system.status.startedAt')">{{ status.started_at || '-' }}</el-descriptions-item>
        <el-descriptions-item :label="t('system.status.uptime')">{{ t('system.status.uptimeValue', { h: status.uptime_hours }) }}</el-descriptions-item>
        <el-descriptions-item :label="t('system.status.runningCommit')">
          {{ !status.commit || status.commit === 'unknown' ? t('system.update.commitUnknown') : status.commit }}
        </el-descriptions-item>
        <!-- 界面构建戳：与「运行中的代码」（后端）并排，两者不一致就是「界面没跟上」 -->
        <el-descriptions-item :label="t('system.status.uiBuild')" :span="3">
          {{ uiCommit }}
          <span v-if="uiBuiltAtText" class="text-muted" style="font-size: 12px"> · {{ uiBuiltAtText }}</span>
        </el-descriptions-item>
      </el-descriptions>

      <!-- 界面与后端不是同一次构建时，页面上的判定/文案可能对不上。把它说出来，
           不必再靠「感觉没生效」去猜，也不用反复重建 -->
      <el-alert
        v-if="uiStale"
        type="warning" show-icon :closable="false" style="margin-top: 12px"
        :title="t('system.status.uiStale')"
        :description="t('system.status.uiStaleDesc', { ui: uiCommit, api: status.commit })"
      />
    </div>

    <div class="table-card" style="margin-bottom: 16px">
      <h3 style="margin: 0 0 8px; font-size: 14px">{{ t('system.update.title') }}</h3>
      <p class="text-muted" style="font-size: 12px; margin: 0 0 14px">{{ t('system.update.intro') }}</p>
      <el-descriptions :column="3" border size="small" style="margin-bottom: 14px">
        <el-descriptions-item :label="t('system.update.current')">v{{ status.version }}</el-descriptions-item>
        <el-descriptions-item :label="t('system.update.commit')">
          {{ !status.commit || status.commit === 'unknown' ? t('system.update.commitUnknown') : status.commit }}
        </el-descriptions-item>
        <el-descriptions-item :label="t('system.update.headCommit')">
          {{ !status.head_commit || status.head_commit === 'unknown' ? t('system.update.commitUnknown') : status.head_commit }}
        </el-descriptions-item>
        <el-descriptions-item :label="t('system.update.buildTime')" :span="3">{{ status.build_time || '-' }}</el-descriptions-item>
      </el-descriptions>

      <!-- 拉完代码没重启是最常见的「明明更新了却没生效」：直接把差异指出来 -->
      <el-alert
        v-if="status.needs_restart"
        type="warning" show-icon :closable="false" style="margin-bottom: 12px"
        :title="t('system.update.needsRestart')"
        :description="t('system.update.needsRestartDesc', { running: status.commit, disk: status.head_commit })"
      />

      <el-button :loading="update.loading" :disabled="!isAdmin" @click="runCheck(true)">{{ t('system.update.check') }}</el-button>
      <span v-if="!isAdmin" class="text-muted" style="margin-left: 12px; font-size: 12px">{{ t('system.update.adminOnly') }}</span>

      <div v-if="update.checked" style="margin-top: 14px">
        <el-alert
          v-if="update.error" type="warning" show-icon :closable="false"
          :title="update.error"
          :description="t('system.update.errorDesc')"
        />
        <!-- 判定维度是提交，不是版本号：本项目用 git pull 升级，__version__ 长期不变，
             比版本号只会永远给出「已是最新」 -->
        <el-alert
          v-else-if="update.has_update" type="warning" show-icon :closable="false"
          :title="update.behind_unknown
            ? t('system.update.behindMore', { branch: update.branch, n: update.behind })
            : t('system.update.behind', { n: update.behind, branch: update.branch })"
          :description="t('system.update.behindDesc', {
            local: update.current_commit,
            remote: update.remote_commit,
            time: (update.remote_commit_at || '').slice(0, 10),
          })"
        />
        <el-alert
          v-else type="success" show-icon :closable="false"
          :title="t('system.update.upToDate', { commit: update.remote_commit })"
          :description="t('system.update.upToDateDesc', { checked: update.checked_at })"
        />

        <div v-if="update.has_update && update.commits.length" class="release-block">
          <div class="release-title">
            {{ t('system.update.commitsTitle') }}
            <span v-if="update.behind_unknown" class="text-muted"> · {{ t('system.update.behindUnknown') }}</span>
          </div>
          <ul class="commit-list">
            <li v-for="c in update.commits" :key="c.short">
              <code>{{ c.short }}</code>
              <span class="commit-msg">{{ c.message }}</span>
              <span class="commit-date">{{ (c.date || '').slice(0, 10) }}</span>
            </li>
          </ul>
        </div>

        <div v-if="update.has_update" class="release-block">
          <div class="release-title">{{ t('system.update.upgradeTitle') }}</div>
          <pre class="release-notes">{{ upgradeCmd }}</pre>
          <el-button size="small" @click="copyCmd">{{ t('system.update.copy') }}</el-button>
        </div>
      </div>
    </div>

    <div class="table-card" style="margin-bottom: 16px">
      <h3 style="margin: 0 0 8px; font-size: 14px">{{ t('system.kill.title') }}</h3>
      <p class="text-muted" style="font-size: 12px; margin: 0 0 14px">{{ t('system.kill.desc') }}</p>
      <el-switch v-model="killSwitch" :disabled="store.role !== 'admin'" :active-text="t('system.kill.on')" :inactive-text="t('system.kill.off')" @change="changeKill" />
      <span v-if="store.role !== 'admin'" class="text-muted" style="margin-left: 12px; font-size: 12px">{{ t('system.kill.adminOnly') }}</span>
    </div>

    <div class="table-card" style="margin-bottom: 16px">
      <h3 style="margin: 0 0 8px; font-size: 14px">{{ t('system.guard.title') }}</h3>
      <p class="text-muted" style="font-size: 12px; margin: 0 0 8px">
        {{ t('system.guard.desc1') }}<br>{{ t('system.guard.desc2') }}
      </p>
      <el-form label-width="140px" style="max-width: 600px">
        <el-form-item :label="t('system.guard.enforce')">
          <el-switch v-model="apiGuard.enforce" :disabled="!isAdmin" />
          <span class="text-muted" style="margin-left: 12px; font-size: 12px">
            {{ apiGuard.enforce ? t('system.guard.enabled', { n: apiGuard.count }) : t('system.guard.disabled') }}
          </span>
        </el-form-item>
        <el-form-item :label="t('system.guard.allowLabel')">
          <el-input
            v-model="apiGuard.allowlist" type="textarea" :rows="4" :disabled="!isAdmin"
            :placeholder="t('system.guard.placeholder')"
          />
        </el-form-item>
        <el-form-item>
          <el-button type="primary" :disabled="!isAdmin" @click="saveGuard">{{ t('system.guard.save') }}</el-button>
          <span v-if="!isAdmin" class="text-muted" style="margin-left: 12px; font-size: 12px">{{ t('system.kill.adminOnly') }}</span>
        </el-form-item>
      </el-form>
    </div>

    <div class="table-card" style="margin-bottom: 16px">
      <h3 style="margin: 0 0 8px; font-size: 14px">{{ t('system.verdict.title') }}</h3>
      <p class="text-muted" style="font-size: 12px; margin: 0 0 8px">
        {{ t('system.verdict.desc1') }}<br>{{ t('system.verdict.desc2') }}
      </p>
      <el-form label-width="150px" style="max-width: 680px">
        <el-form-item :label="t('system.verdict.enabled')">
          <div style="width: 100%">
            <el-switch v-model="verdict.enabled" :disabled="!isAdmin" />
            <span class="text-muted" style="margin-left: 12px; font-size: 12px">{{ t('system.verdict.enabledHint') }}</span>
          </div>
        </el-form-item>
        <el-form-item :label="t('system.verdict.trustedLabel')">
          <div style="width: 100%">
            <el-input
              v-model="verdict.trusted_proxies" type="textarea" :rows="4" :disabled="!isAdmin"
              :placeholder="t('system.verdict.trustedPlaceholder')"
            />
            <div class="text-muted" style="font-size: 12px; margin-top: 6px">
              {{ trustedCount ? t('system.verdict.trustedCount', { n: trustedCount }) : t('system.verdict.trustedEmpty') }}
            </div>
            <div class="text-muted" style="font-size: 12px">{{ t('system.verdict.trustedHint') }}</div>
          </div>
        </el-form-item>
        <el-form-item :label="t('system.verdict.spoofedLabel')">
          <div style="width: 100%">
            <el-input
              v-model="verdict.spoofed_ranges" type="textarea" :rows="3" :disabled="!isAdmin"
              :placeholder="t('system.verdict.spoofedPlaceholder')"
            />
            <div class="text-muted" style="font-size: 12px; margin-top: 6px">{{ t('system.verdict.spoofedHint') }}</div>
          </div>
        </el-form-item>
        <el-form-item :label="t('system.verdict.policyLabel')">
          <div style="width: 100%">
            <el-select v-model="verdict.xff_chain_policy" :disabled="!isAdmin" style="width: 100%">
              <el-option v-for="p in CHAIN_POLICIES" :key="p" :label="t(`system.verdict.policy.${p}`)" :value="p" />
            </el-select>
            <div class="text-muted" style="font-size: 12px">{{ t('system.verdict.policyHint') }}</div>
          </div>
        </el-form-item>
        <el-form-item :label="t('system.verdict.unresolvedLabel')">
          <div style="width: 100%">
            <el-select v-model="verdict.on_unresolved" :disabled="!isAdmin" style="width: 100%">
              <el-option v-for="o in ON_UNRESOLVED" :key="o" :label="t(`system.verdict.unresolved.${o}`)" :value="o" />
            </el-select>
            <div class="text-muted" style="font-size: 12px">{{ t('system.verdict.unresolvedHint') }}</div>
          </div>
        </el-form-item>
        <el-form-item>
          <el-button type="primary" :disabled="!isAdmin" @click="saveVerdict">{{ t('system.verdict.save') }}</el-button>
          <el-button :disabled="!isAdmin" :loading="verdict.recalculating" @click="recalcVerdict">
            {{ t('system.verdict.recalc') }}
          </el-button>
          <span class="text-muted" style="margin-left: 12px; font-size: 12px">{{ t('system.verdict.saveHint') }}</span>
        </el-form-item>
      </el-form>
    </div>

    <div class="table-card" style="margin-bottom: 16px">
      <h3 style="margin: 0 0 14px; font-size: 14px">{{ t('system.pwd.title') }}</h3>
      <el-form :model="pwd" label-width="120px" style="max-width: 460px">
        <el-form-item :label="t('system.pwd.old')"><el-input v-model="pwd.old_password" type="password" show-password /></el-form-item>
        <el-form-item :label="t('system.pwd.new')"><el-input v-model="pwd.new_password" type="password" show-password /></el-form-item>
        <el-button type="primary" @click="changePwd">{{ t('system.pwd.submit') }}</el-button>
      </el-form>
    </div>

    <div class="table-card">
      <h3 style="margin: 0 0 14px; font-size: 14px">{{ t('system.users.title') }}</h3>
      <el-table :data="users" size="small" stripe>
        <el-table-column prop="id" :label="t('system.users.id')" width="70" />
        <el-table-column prop="username" :label="t('system.users.username')" width="150" />
        <el-table-column prop="nickname" :label="t('system.users.nickname')" width="150" />
        <el-table-column prop="role_code" :label="t('system.users.role')" width="150">
          <template #default="{ row }">{{ roleLabel(row.role_code) }}</template>
        </el-table-column>
        <el-table-column prop="status" :label="t('system.users.status')" width="100">
          <template #default="{ row }">{{ row.status ? t('system.users.enabled') : t('system.users.disabled') }}</template>
        </el-table-column>
        <el-table-column prop="last_login_at" :label="t('system.users.lastLogin')" min-width="170">
          <template #default="{ row }">{{ fmt(row.last_login_at) }}</template>
        </el-table-column>
      </el-table>
    </div>
      </el-tab-pane>

      <el-tab-pane :label="t('system.tabs.config')" name="config">
        <div class="table-card">
          <div class="config-head">
            <div>
              <h3 style="margin: 0 0 6px; font-size: 14px">{{ t('system.config.title') }}</h3>
              <p class="text-muted" style="margin: 0; font-size: 12px">{{ t('system.config.desc') }}</p>
            </div>
            <div class="config-actions">
              <el-button :disabled="!isAdmin" @click="reloadConfig">{{ t('system.config.reset') }}</el-button>
              <el-button type="primary" :loading="cfgSaving" :disabled="!isAdmin" @click="saveConfig">
                {{ cfgSaving ? t('system.config.saving') : t('system.config.save') }}
              </el-button>
            </div>
          </div>

          <el-alert
            :type="cfg.master_key ? 'success' : 'warning'" :closable="false" show-icon
            style="margin: 14px 0"
            :title="masterKeyTitle"
          >
            <div style="font-size: 12px; line-height: 1.7">
              {{ cfg.master_key ? t('system.config.masterKeyOk') : t('system.config.masterKeyMissing') }}
            </div>
            <!-- 来源是 .env 时不给按钮：环境变量优先级更高，写文件也不会生效 -->
            <div v-if="isAdmin && cfg.master_key_source !== 'env'" style="margin-top: 10px">
              <el-button
                size="small" :type="cfg.master_key ? 'default' : 'primary'"
                :loading="mkLoading" @click="generateMasterKey"
              >
                {{ cfg.master_key ? t('system.config.masterKeyRotate') : t('system.config.masterKeyGen') }}
              </el-button>
              <span class="text-muted" style="font-size: 12px; margin-left: 8px">
                {{ t('system.config.masterKeyGenHint') }}
              </span>
            </div>
            <div
              v-else-if="cfg.master_key_source === 'env'"
              class="text-muted" style="font-size: 12px; margin-top: 8px"
            >
              {{ t('system.config.masterKeyFromEnv') }}
            </div>
          </el-alert>

          <div v-if="!isAdmin" class="text-muted" style="font-size: 12px; margin-bottom: 12px">
            {{ t('system.config.adminOnly') }}
          </div>

          <div v-for="group in cfgGroups" :key="group.key" class="config-group">
            <div class="config-group-title">
              <span>{{ t(`system.config.group.${group.key}`) }}</span>
              <el-button
                v-if="group.key === 'ai'" size="small" :loading="aiTesting"
                :disabled="!isAdmin" @click="testAi"
              >
                {{ aiTesting ? t('system.config.test.running') : t('system.config.test.button') }}
              </el-button>
            </div>

            <el-alert
              v-if="group.key === 'ai' && aiResult" :closable="true" show-icon
              :type="aiResult.ok ? 'success' : (aiResult.status === 'invalid' ? 'warning' : 'error')"
              style="margin: 0 0 14px; max-width: 820px"
              @close="dismissAiResult"
            >
              <template #title>
                <span v-if="aiResult.ok">
                  {{ t('system.config.test.okTitle', { ms: aiResult.duration_ms, model: aiResult.model }) }}
                </span>
                <span v-else-if="aiResult.status === 'invalid'">
                  {{ t('system.config.test.invalidTitle', { reason: aiResult.reason }) }}
                </span>
                <span v-else>{{ t('system.config.test.failTitle', { reason: aiResult.reason }) }}</span>
              </template>
              <div class="ai-test-body">
                <div v-if="aiResult.ok && aiResult.reply_preview" class="ai-test-reply">
                  {{ t('system.config.test.reply', { reply: aiResult.reply_preview }) }}
                </div>
                <div v-if="aiResult.advice">{{ aiResult.advice }}</div>
                <div class="text-muted ai-test-target" v-if="aiResult.endpoint">
                  {{ t('system.config.test.target', {
                    endpoint: aiResult.endpoint,
                    tail: aiResult.key_tail || '-',
                    model: aiResult.model || '-',
                  }) }}
                </div>
                <div
                  v-if="aiResult.source === 'form' && aiResult.status !== 'invalid'"
                  class="text-muted ai-test-target"
                >
                  {{ t('system.config.test.unsaved') }}
                </div>
                <div v-for="(hint, i) in aiResult.hints || []" :key="i" class="ai-test-hint">
                  · {{ hint }}
                </div>
                <div v-if="!aiResult.ok && aiResult.raw_error" class="ai-test-raw">{{ aiResult.raw_error }}</div>
              </div>
            </el-alert>

            <el-form label-width="210px" style="max-width: 820px">
              <el-form-item v-for="item in group.items" :key="item.key" :label="t(`system.config.field.${item.key}`)">
                <div class="config-row">
                  <el-switch
                    v-if="item.kind === 'bool'" v-model="cfgValues[item.key]" :disabled="!isAdmin"
                  />
                  <el-input-number
                    v-else-if="item.kind === 'int' || item.kind === 'float'"
                    v-model="cfgValues[item.key]" :min="item.min ?? undefined" :max="item.max ?? undefined"
                    :step="item.kind === 'float' ? 0.5 : 1" :disabled="!isAdmin"
                    controls-position="right" style="width: 190px"
                  />
                  <el-select
                    v-else-if="item.kind === 'select'" v-model="cfgValues[item.key]"
                    :disabled="!isAdmin" style="width: 280px"
                  >
                    <el-option
                      v-for="choice in item.choices" :key="choice"
                      :label="t(`system.config.choice.${choice}`)" :value="choice"
                    />
                  </el-select>
                  <el-input
                    v-else-if="item.kind === 'secret'" v-model="cfgSecret[item.key]"
                    type="password" show-password :disabled="!isAdmin"
                    :placeholder="t('system.config.secretPlaceholder')" style="max-width: 380px"
                  />
                  <el-input v-else v-model="cfgValues[item.key]" :disabled="!isAdmin" style="max-width: 380px" />

                  <div v-if="item.kind === 'secret'" class="config-state">
                    <el-tag v-if="cfgSecret[item.key]" size="small" type="warning" effect="plain">
                      {{ t('system.config.secretPending') }}
                    </el-tag>
                    <el-tag v-else-if="item.broken" size="small" type="danger">{{ t('system.config.secretBroken') }}</el-tag>
                    <template v-else-if="item.set">
                      <el-tag size="small" type="success" effect="plain">{{ t('system.config.secretSet', { tail: item.tail }) }}</el-tag>
                      <span class="text-muted">{{ item.source === 'env' ? t('system.config.secretFromEnv') : t('system.config.secretFromDb') }}</span>
                      <el-button link type="danger" size="small" :disabled="!isAdmin" @click="clearSecret(item)">{{ t('system.config.clear') }}</el-button>
                    </template>
                    <el-tag v-else size="small" type="info" effect="plain">{{ t('system.config.secretEmpty') }}</el-tag>
                  </div>

                  <div class="config-hint">
                    <el-tag v-if="item.restart" size="small" type="warning" effect="plain">{{ t('system.config.needRestart') }}</el-tag>
                    <el-tag
                      v-if="item.key === 'ai_external_level' && cfgValues.ai_external_level === 'full'"
                      size="small" type="danger" effect="plain"
                    >{{ t('system.config.hint.ai_external_level_full') }}</el-tag>
                    <span v-if="hasHint(item.key)" class="text-muted">{{ t(`system.config.hint.${item.key}`) }}</span>
                  </div>
                </div>
              </el-form-item>
            </el-form>
          </div>
        </div>
      </el-tab-pane>

      <el-tab-pane :label="t('system.tabs.backup')" name="backup">
        <el-alert type="info" :closable="false" show-icon :title="t('backup.desc')" style="margin-bottom: 12px" />
        <el-alert v-if="!isAdmin" type="warning" :closable="false" show-icon :title="t('backup.notAdmin')" style="margin-bottom: 12px" />

        <!-- 导出：范围可勾选，文件永不含密钥 -->
        <div class="table-card" style="margin-bottom: 16px">
          <h3 style="margin: 0 0 10px; font-size: 14px">{{ t('backup.export.title') }}</h3>
          <div class="backup-scopes">
            <el-checkbox v-model="backup.scopes.streams">{{ t('backup.export.streams') }}</el-checkbox>
            <el-checkbox v-model="backup.scopes.patrol">{{ t('backup.export.patrol') }}</el-checkbox>
            <el-checkbox v-model="backup.scopes.rule_whitelist">{{ t('backup.export.rule_whitelist') }}</el-checkbox>
          </div>
          <div class="backup-row" style="margin-top: 12px">
            <el-button type="primary" :loading="backup.exporting" @click="exportBackup">{{ t('backup.export.button') }}</el-button>
            <span class="text-muted" style="margin-left: 10px">{{ t('backup.export.tip') }}</span>
          </div>
        </div>

        <!-- 导入：选文件 → 预览差异 → 确认应用（合并/替换） -->
        <div class="table-card" style="margin-bottom: 16px">
          <h3 style="margin: 0 0 10px; font-size: 14px">{{ t('backup.import.title') }}</h3>
          <div class="backup-row">
            <input ref="backupFileInput" type="file" accept=".json,application/json" style="display: none" @change="onBackupFile" />
            <el-button :disabled="!isAdmin" @click="backupFileInput?.click()">{{ t('backup.import.pick') }}</el-button>
            <span class="mono" style="margin: 0 10px">{{ backup.fileName || t('backup.import.none') }}</span>
          </div>
          <div class="backup-row" style="margin-top: 10px">
            <span class="text-muted" style="margin-right: 8px">{{ t('backup.import.mode') }}：</span>
            <el-radio-group v-model="backup.mode" size="small">
              <el-radio value="merge">{{ t('backup.import.merge') }}</el-radio>
              <el-radio value="replace">{{ t('backup.import.replace') }}</el-radio>
            </el-radio-group>
            <el-checkbox v-model="backup.keepMcpUrl" style="margin-left: 14px">{{ t('backup.import.keepMcpUrl') }}</el-checkbox>
          </div>
          <div class="backup-row" style="margin-top: 12px">
            <el-button :disabled="!isAdmin || !backup.fileObj" :loading="backup.previewing" @click="runBackupPreview">{{ t('backup.import.preview') }}</el-button>
            <el-button type="primary" :disabled="!isAdmin || !backup.preview || !backup.preview.ok" :loading="backup.importing" @click="applyBackupImport">{{ t('backup.import.apply') }}</el-button>
            <el-tag v-if="backup.preview" :type="backup.preview.ok ? (backup.preview.changed ? 'warning' : 'info') : 'danger'" effect="plain" style="margin-left: 10px">
              {{ !backup.preview.ok ? t('backup.import.blocked') : (backup.preview.changed ? t('backup.import.changed') : t('backup.import.noChange')) }}
            </el-tag>
          </div>

          <template v-if="backup.preview">
            <div v-if="backup.preview.errors?.length" class="backup-errors">
              <div class="backup-list-title" style="color: var(--el-color-danger)">{{ t('backup.import.errors') }}</div>
              <div v-for="(e, i) in backup.preview.errors" :key="'e' + i" class="backup-error-item">{{ e }}</div>
            </div>
            <div v-if="backup.preview.warnings?.length" class="backup-warnings">
              <div class="backup-list-title">{{ t('backup.import.warnings') }}</div>
              <div v-for="(w, i) in backup.preview.warnings" :key="'w' + i" class="text-muted">· {{ w }}</div>
            </div>

            <div v-if="(backup.preview.diff?.streams || []).length" class="backup-diff">
              <div class="backup-list-title">{{ t('backup.import.diff.streams') }}</div>
              <div v-for="s in backup.preview.diff.streams" :key="'ds' + s.name" class="backup-diff-row">
                <el-tag size="small" effect="plain" :type="diffActionTag(s.action)">{{ t('backup.import.diff.action.' + s.action) }}</el-tag>
                <b style="margin: 0 8px">{{ s.label || s.name }}</b>
                <span v-for="c in s.changes" :key="c.field" class="backup-change">
                  {{ c.field }}：{{ fmtChange(c.before) }} → {{ fmtChange(c.after) }}
                </span>
              </div>
            </div>

            <div v-if="(backup.preview.diff?.patrol || []).length" class="backup-diff">
              <div class="backup-list-title">{{ t('backup.import.diff.patrol') }}</div>
              <div v-for="d in backup.preview.diff.patrol" :key="'dp' + d.field" class="backup-diff-row">
                {{ d.field }}：{{ fmtChange(d.before) }} → {{ fmtChange(d.after) }}
              </div>
            </div>

            <div v-if="(backup.preview.diff?.thresholds || []).length" class="backup-diff">
              <div class="backup-list-title">{{ t('backup.import.diff.thresholds') }}</div>
              <div v-for="d in backup.preview.diff.thresholds" :key="'dt' + d.rule + d.dim" class="backup-diff-row">
                {{ d.rule }}.{{ d.dim }}：{{ fmtChange(d.before) }} → {{ fmtChange(d.after) }}
              </div>
            </div>

            <div v-if="backup.preview.diff?.rule_whitelist" class="backup-diff">
              <div class="backup-list-title">{{ t('backup.import.diff.rule_whitelist') }}</div>
              <div class="backup-diff-row">
                <span>{{ t('backup.import.diff.whitelistAdded', { n: backup.preview.diff.rule_whitelist.added.length }) }}</span>
                <span class="backup-change">{{ t('backup.import.diff.whitelistUpdated', { n: backup.preview.diff.rule_whitelist.updated.length }) }}</span>
                <span class="backup-change">{{ t('backup.import.diff.whitelistRemoved', { n: backup.preview.diff.rule_whitelist.removed.length }) }}</span>
                <span class="backup-change">{{ t('backup.import.diff.whitelistUnchanged', { n: backup.preview.diff.rule_whitelist.unchanged }) }}</span>
              </div>
            </div>
          </template>
        </div>

        <!-- 快照：导入前自动留底 + 手动保存，支持下载/回滚/删除 -->
        <div class="table-card">
          <h3 style="margin: 0 0 6px; font-size: 14px">{{ t('backup.snapshots.title') }}</h3>
          <div class="text-muted" style="margin-bottom: 10px">{{ t('backup.snapshots.desc', { keep: backup.snapshotKeep }) }}</div>
          <div class="backup-row" style="margin-bottom: 10px">
            <el-input v-model="backup.snapLabel" :placeholder="t('backup.snapshots.labelPlaceholder')" size="small" style="max-width: 260px; margin-right: 10px" />
            <el-button size="small" :disabled="!isAdmin" :loading="backup.snapBusy" @click="createBackupSnapshot">{{ t('backup.snapshots.create') }}</el-button>
          </div>
          <el-table :data="backup.snapshots" size="small" stripe :empty-text="t('backup.snapshots.empty')">
            <el-table-column prop="id" label="#" width="60" />
            <el-table-column :label="t('backup.snapshots.time')" width="170">
              <template #default="{ row }">{{ fmt(row.created_at) }}</template>
            </el-table-column>
            <el-table-column :label="t('backup.snapshots.source')" width="110">
              <template #default="{ row }">
                <el-tag size="small" effect="plain" :type="row.source === 'auto_before_import' ? 'info' : 'success'">
                  {{ t('backup.snapshots.sourceLabel.' + row.source) }}
                </el-tag>
              </template>
            </el-table-column>
            <el-table-column :label="t('backup.snapshots.summary')" min-width="220">
              <template #default="{ row }">
                <span>{{ t('backup.snapshots.summaryText', { streams: row.summary?.streams ?? 0, rules: row.summary?.rules ?? 0, wl: row.summary?.rule_whitelist ?? 0 }) }}</span>
                <span v-if="row.label" class="text-muted" style="margin-left: 8px">{{ row.label }}</span>
              </template>
            </el-table-column>
            <el-table-column prop="created_by" :label="t('backup.snapshots.by')" width="90" />
            <el-table-column label="" width="180">
              <template #default="{ row }">
                <el-button link type="primary" size="small" :disabled="!isAdmin" @click="downloadBackupSnapshot(row)">{{ t('backup.snapshots.download') }}</el-button>
                <el-button link type="warning" size="small" :disabled="!isAdmin" @click="restoreBackupSnapshot(row)">{{ t('backup.snapshots.restore') }}</el-button>
                <el-button link type="danger" size="small" :disabled="!isAdmin" @click="deleteBackupSnapshot(row)">{{ t('backup.snapshots.delete') }}</el-button>
              </template>
            </el-table-column>
          </el-table>
        </div>
      </el-tab-pane>
    </el-tabs>
  </div>
</template>

<script setup>
import { computed, onMounted, reactive, ref, watch } from 'vue'
import { fmtDateTime as fmt } from '../utils/time'
import { useI18n } from 'vue-i18n'
import { ElMessage, ElMessageBox } from 'element-plus'
import { Refresh } from '@element-plus/icons-vue'
import { api } from '../api'
import { clearMustChange, store } from '../store'

const { t, te } = useI18n()
const status = reactive({ version: '-', commit: '', head_commit: '', build_time: '', started_at: '', uptime_hours: 0, needs_restart: false, app_env: '-', database: '-', task_eager: false, plugin_count: 0, kill_switch: false })
const cacheMode = ref('-')
const killSwitch = ref(false)
const users = ref([])
const pwd = reactive({ old_password: '', new_password: '' })
const apiGuard = reactive({ enforce: false, allowlist: '', count: 0 })
const CHAIN_POLICIES = ['skip_trusted', 'rightmost', 'leftmost']
const ON_UNRESOLVED = ['observe_only', 'mark_suspicious']
const verdict = reactive({
  enabled: true,
  trusted_proxies: '',
  spoofed_ranges: '',
  xff_chain_policy: 'skip_trusted',
  on_unresolved: 'observe_only',
  recalculating: false,
})

const activeTab = ref('status')
const cfg = reactive({
  items: [], groups: [], master_key: true,
  // 来源决定页面给不给「生成」按钮：env 只能改 .env，file 才能在页面里换
  master_key_source: '', master_key_file: '', encrypted_count: 0,
})
const cfgValues = reactive({})
const cfgSecret = reactive({})
const cfgSaving = ref(false)
const mkLoading = ref(false)
const aiTesting = ref(false)
const aiResult = ref(null)

// 分组渲染：后端只给 group 名与顺序，字段由 items 过滤，免得前后端各维护一份清单
const cfgGroups = computed(() =>
  (cfg.groups || [])
    .map((key) => ({ key, items: cfg.items.filter((item) => item.group === key) }))
    .filter((group) => group.items.length),
)

function hasHint(key) {
  return te(`system.config.hint.${key}`)
}

// 输入框里的有效条目数（实时），用于告诉用户「实际会生效几条」
function countEntries(text) {
  return (text || '')
    .split(/[\n,;]+/)
    .map((s) => s.trim())
    .filter((s) => s && !s.startsWith('#')).length
}
const trustedCount = computed(() => countEntries(verdict.trusted_proxies))
const isAdmin = computed(() => store.role === 'admin')

// 主密钥的三个状态要分开说：没有 / 来自 .env（只能改 .env） / 来自密钥文件
// （页面可换）。混成一句「已配置」，运维就不知道下一步该改哪儿。
const masterKeyTitle = computed(() => {
  if (!cfg.master_key) return t('system.config.masterKeyMissingTitle')
  return t(cfg.master_key_source === 'env'
    ? 'system.config.masterKeyOkEnv'
    : 'system.config.masterKeyOkFile')
})

// 构建戳由 vite define 注入（见 vite.config.ts）。前端镜像里没有 .git，
// 只有这个值能回答「浏览器里跑的到底是哪一次构建」——页面上的后端 commit
// 只能证明 api 是新的，证明不了界面。
const uiCommit = typeof __AEGIS_UI_COMMIT__ !== 'undefined' ? __AEGIS_UI_COMMIT__ : 'dev'
const uiBuiltAtText = (() => {
  const raw = typeof __AEGIS_UI_BUILT_AT__ !== 'undefined' ? __AEGIS_UI_BUILT_AT__ : ''
  return raw ? raw.slice(0, 19).replace('T', ' ') : ''
})()
const uiStale = computed(() => {
  const api = status.commit
  if (!api || api === 'unknown' || !uiCommit || uiCommit === 'dev') return false
  // 后端给的是 7 位短哈希，构建戳可能更长：互相包含即视为同一次构建
  return !api.startsWith(uiCommit.slice(0, 7)) && !uiCommit.startsWith(api)
})
const update = reactive({
  loading: false, checked: false, has_update: false,
  branch: 'main', current_commit: '', remote_commit: '', remote_commit_at: '',
  behind: 0, behind_unknown: false, commits: [],
  checked_at: '', error: '',
})

function roleLabel(code) {
  if (!code) return '-'
  const key = `common.role.${code}`
  return te(key) ? t(key) : code
}

// 手工升级命令：只给「有新版」时展示，复制即用。刻意不显示一键按钮——
// 让 api 容器去重建自己，等于把 docker.sock 交给 web 进程，风险不对等。
// 命令收成一条 scripts/deploy.sh：以前这里是一串 sed（刷新 .env 的构建戳）——
// 那段之所以存在，是因为 .env 的 AEGIS_GIT_COMMIT 是安装时写死的，pull 之后
// 不刷新它就一直是旧号。现在刷新、重建、自证都进了脚本，页面上不再让人抄五行 shell。
const upgradeCmd = computed(() => [
  '# 先 cd 到部署目录（下例假设 ~/aegis-soc）',
  'cd ~/aegis-soc',
  '# 一条命令：pull → 刷新构建戳 → 重建 api/frontend → 起来 → 三处对齐自证',
  'bash scripts/deploy.sh',
  '# 它当场比对「磁盘 HEAD / api 的 commit / 界面构建戳」，不齐会红字退出并指出是哪层',
  '# 建完在浏览器按一次 Ctrl+Shift+R（只有升级后第一次需要）',
].join('\n'))

async function load() {
  try {
    Object.assign(status, await api.systemStatus())
    const ks = await api.getKillSwitch()
    killSwitch.value = Boolean(ks.enabled)
    store.killSwitch = killSwitch.value
    users.value = (await api.users()).items || []
    if (isAdmin.value) await loadGuard()
    if (isAdmin.value) await loadVerdict()
  } catch (e) { /* 拦截器已提示 */ }
  try {
    const res = await fetch('/api/healthz')
    const body = await res.json()
    cacheMode.value = body?.data?.cache || '-'
  } catch (e) { cacheMode.value = '-' }
}
async function loadGuard() {
  const data = await api.systemSettings()
  apiGuard.enforce = Boolean(data.alert_ip_enforce)
  apiGuard.allowlist = data.alert_ip_allowlist || ''
  apiGuard.count = data.alert_ip_count || 0
}
async function saveGuard() {
  try {
    const data = await api.saveSystemSettings({
      alert_ip_enforce: apiGuard.enforce,
      alert_ip_allowlist: apiGuard.allowlist,
    })
    apiGuard.enforce = Boolean(data.alert_ip_enforce)
    apiGuard.allowlist = data.alert_ip_allowlist || ''
    apiGuard.count = data.alert_ip_count || 0
    ElMessage.success(apiGuard.enforce ? t('system.guard.savedOn', { n: apiGuard.count }) : t('system.guard.savedOff'))
  } catch (e) { /* 拦截器已提示 */ }
}
async function loadVerdict() {
  const data = await api.ipVerdictSettings()
  verdict.enabled = Boolean(data.enabled)
  verdict.trusted_proxies = data.trusted_proxies || ''
  verdict.spoofed_ranges = data.spoofed_ranges || ''
  verdict.xff_chain_policy = data.xff_chain_policy || 'skip_trusted'
  verdict.on_unresolved = data.on_unresolved || 'observe_only'
}
async function saveVerdict() {
  try {
    const data = await api.saveIpVerdictSettings({
      enabled: verdict.enabled,
      trusted_proxies: verdict.trusted_proxies,
      spoofed_ranges: verdict.spoofed_ranges,
      xff_chain_policy: verdict.xff_chain_policy,
      on_unresolved: verdict.on_unresolved,
    })
    // 回填归一后的文本（后端会去重、规范化网段、去掉注释行）
    verdict.trusted_proxies = data.trusted_proxies || ''
    verdict.spoofed_ranges = data.spoofed_ranges || ''
    verdict.enabled = Boolean(data.enabled)
    verdict.xff_chain_policy = data.xff_chain_policy || 'skip_trusted'
    verdict.on_unresolved = data.on_unresolved || 'observe_only'
    ElMessage.success(t('system.verdict.saved'))
  } catch (e) { /* 拦截器已提示 */ }
}
async function recalcVerdict() {
  try {
    await ElMessageBox.confirm(
      t('system.verdict.recalcConfirm'), t('system.verdict.recalcTitle'),
      { type: 'warning', confirmButtonText: t('common.action.confirm'), cancelButtonText: t('common.action.cancel') },
    )
  } catch (e) { return }   // 用户取消
  verdict.recalculating = true
  try {
    const data = await api.recalcIpVerdict()
    ElMessage.success(t('system.verdict.recalcDone', { n: data.deleted_buckets ?? 0 }))
  } catch (e) { /* 拦截器已提示 */ } finally { verdict.recalculating = false }
}
async function runCheck(force = false) {
  update.loading = true
  try {
    const data = await api.checkUpdate(force)
    Object.assign(update, {
      checked: true,
      has_update: Boolean(data.has_update),
      branch: data.branch || 'main',
      current_commit: data.current_commit || '',
      remote_commit: data.remote_commit || '',
      remote_commit_at: data.remote_commit_at || '',
      behind: Number(data.behind || 0),
      behind_unknown: Boolean(data.behind_unknown),
      commits: Array.isArray(data.commits) ? data.commits : [],
      checked_at: data.checked_at || '',
      // 后端返回的错误文案保持原样（多数来自 GitHub 状态码，属技术信息）
      error: data.error || '',
    })
    if (!data.error && !data.has_update) ElMessage.success(t('system.update.upToDateToast'))
    if (data.cached) ElMessage.info(t('system.update.cached'))
  } catch (e) { /* 拦截器已提示 */ } finally { update.loading = false }
}
async function copyCmd() {
  try {
    await navigator.clipboard.writeText(upgradeCmd.value)
    ElMessage.success(t('system.copied'))
  } catch (e) {
    ElMessage.warning(t('system.clipboardDenied'))
  }
}
async function changeKill(value) {
  try {
    await api.setKillSwitch({ enabled: value, reason: t('system.kill.reason') })
    store.killSwitch = value
    ElMessage.success(value ? t('system.kill.enabled') : t('system.kill.disabled'))
  } catch (e) { killSwitch.value = !value }
}
async function changePwd() {
  try {
    await api.changePassword(pwd)
    clearMustChange()
    pwd.old_password = ''
    pwd.new_password = ''
    ElMessage.success(t('system.pwd.updated'))
  } catch (e) { /* 拦截器已提示 */ }
}
function fillConfig(data) {
  cfg.items = data.items || []
  cfg.groups = data.groups || []
  cfg.master_key = Boolean(data.master_key)
  cfg.master_key_source = data.master_key_source || ''
  cfg.master_key_file = data.master_key_file || ''
  cfg.encrypted_count = Number(data.encrypted_count || 0)
  for (const item of cfg.items) {
    if (item.kind === 'secret') {
      // secret 输入框永远留空：回填掩码会让「保存=清空」变成一个随时会踩的坑
      cfgSecret[item.key] = ''
      continue
    }
    cfgValues[item.key] = item.value
  }
}

async function reloadConfig() {
  try {
    fillConfig(await api.systemConfig())
  } catch (e) { /* 拦截器已提示 */ }
}

// 生成主密钥：写进后端密钥卷，立即生效（master_key() 每次现读文件）。
// 已有密文时必须二次确认——换密钥不是升级，是把已存凭据全部作废。
async function generateMasterKey() {
  const rotating = Boolean(cfg.master_key)
  const affected = Number(cfg.encrypted_count || 0)
  const msg = rotating
    ? (affected
        ? t('system.config.masterKeyRotateConfirm', { count: affected })
        : t('system.config.masterKeyRotateConfirmEmpty'))
    : t('system.config.masterKeyGenConfirm')
  try {
    await ElMessageBox.confirm(
      msg,
      t('system.config.masterKeyGenTitle'),
      {
        type: rotating && affected ? 'warning' : 'info',
        confirmButtonText: t('system.config.masterKeyGenOk'),
        cancelButtonText: t('common.action.cancel'),
      },
    )
  } catch {
    return                       // 用户取消，不是错误
  }
  mkLoading.value = true
  try {
    const data = await api.generateMasterKey(rotating && affected > 0)
    cfg.master_key = true
    cfg.master_key_source = data.source || 'file'
    cfg.master_key_file = data.file || ''
    if (data.affected) ElMessage.warning(t('system.config.masterKeyRotated', { count: data.affected }))
    else ElMessage.success(t('system.config.masterKeyDone'))
    await reloadConfig()        // 顺带刷新密文状态与尾号，免得还显示「解不开」
  } catch (e) { /* 拦截器已提示 */ } finally { mkLoading.value = false }
}

async function saveConfig() {
  // 全量档（含 C 档敏感原文）：保存前强制二次确认，防误点
  if (cfgValues.ai_external_level === 'full') {
    try {
      await ElMessageBox.confirm(
        t('ai.config.fullConfirm'),
        t('ai.config.fullConfirmTitle'),
        { type: 'error', confirmButtonText: t('ai.config.fullConfirmOk'),
          cancelButtonText: t('common.action.cancel') },
      )
    } catch (e) { return }
  }
  const values = {}
  for (const item of cfg.items) {
    if (item.kind === 'secret') {
      const typed = (cfgSecret[item.key] || '').trim()
      if (typed) values[item.key] = typed        // 留空 = 不修改
    } else {
      values[item.key] = cfgValues[item.key]
    }
  }
  cfgSaving.value = true
  try {
    fillConfig(await api.saveSystemConfig(values))
    ElMessage.success(t('system.config.saved'))
  } catch (e) { /* 拦截器已提示 */ } finally { cfgSaving.value = false }
}

async function testAi() {
  aiTesting.value = true
  aiResult.value = null
  try {
    // 输入框里的内容一起带上：改完地址/密钥想先验证再保存，比「先存一个可能是错的」自然
    aiResult.value = await api.testAiConnection({
      base_url: (cfgValues.ai_llm_base_url || '').trim() || null,
      model: (cfgValues.ai_llm_model || '').trim() || null,
      api_key: (cfgSecret.ai_llm_api_key || '').trim() || null,
    })
    if (aiResult.value.ok) ElMessage.success(t('system.config.test.okToast'))
  } catch (e) { /* 拦截器已提示 */ } finally { aiTesting.value = false }
}

function dismissAiResult() {
  aiResult.value = null
}

// 改了地址/模型/密钥，上一次的结论就过期了——留着会变成「明明改错了却显示成功」
watch(
  () => [cfgValues.ai_llm_base_url, cfgValues.ai_llm_model, cfgSecret.ai_llm_api_key],
  () => { aiResult.value = null },
)

async function clearSecret(item) {
  try {
    await ElMessageBox.confirm(
      t('system.config.clearConfirm', { key: t(`system.config.field.${item.key}`) }),
      t('system.config.clear'),
      { type: 'warning', confirmButtonText: t('common.action.confirm'), cancelButtonText: t('common.action.cancel') },
    )
  } catch (e) { return }
  try {
    fillConfig(await api.saveSystemConfig({ [item.key]: '__clear__' }))
    ElMessage.success(t('system.config.cleared'))
  } catch (e) { /* 拦截器已提示 */ }
}

// ---------------------------------------------------------------- 配置备份与恢复
const backupFileInput = ref(null)
const backup = reactive({
  scopes: { streams: true, patrol: true, rule_whitelist: true },
  exporting: false,
  fileName: '',
  fileObj: null,
  mode: 'merge',
  keepMcpUrl: false,
  preview: null,
  previewing: false,
  importing: false,
  snapshots: [],
  snapLabel: '',
  snapBusy: false,
  snapshotKeep: 10,
})

function fmtChange(value) {
  if (value === null || value === undefined || value === '') return '—'
  const text = typeof value === 'object' ? JSON.stringify(value) : String(value)
  return text.length > 120 ? text.slice(0, 120) + '…' : text
}

function diffActionTag(action) {
  return { add: 'success', update: 'warning', remove: 'danger', same: 'info' }[action] || 'info'
}

function downloadBlob(blob, filename) {
  const url = URL.createObjectURL(blob)
  const link = document.createElement('a')
  link.href = url
  link.download = filename
  link.click()
  setTimeout(() => URL.revokeObjectURL(url), 1000)
}

function backupStamp() {
  const d = new Date()
  const p = (n) => String(n).padStart(2, '0')
  return `${d.getFullYear()}${p(d.getMonth() + 1)}${p(d.getDate())}-${p(d.getHours())}${p(d.getMinutes())}${p(d.getSeconds())}`
}

async function exportBackup() {
  const selected = Object.entries(backup.scopes).filter(([, on]) => on).map(([key]) => key)
  if (!selected.length) {
    ElMessage.warning(t('backup.export.noScope'))
    return
  }
  backup.exporting = true
  try {
    const blob = await api.configExport(selected.join(','))
    const name = `aegis-config-${backupStamp()}.json`
    downloadBlob(blob, name)
    ElMessage.success(t('backup.export.done', { name }))
  } catch (e) { /* 拦截器已提示 */ } finally { backup.exporting = false }
}

async function onBackupFile(ev) {
  const file = ev.target.files?.[0]
  ev.target.value = ''
  if (!file) return
  backup.preview = null
  backup.fileName = file.name
  backup.fileObj = null
  try {
    const parsed = JSON.parse(await file.text())
    if (!parsed || typeof parsed !== 'object' || !parsed.format || !parsed.payload) {
      ElMessage.error(t('backup.import.badShape'))
      return
    }
    backup.fileObj = parsed
  } catch (e) {
    ElMessage.error(t('backup.import.badJson', { msg: e.message || e }))
  }
}

async function runBackupPreview() {
  if (!backup.fileObj) return
  backup.previewing = true
  try {
    backup.preview = await api.configImportPreview({
      file: backup.fileObj, mode: backup.mode, keep_mcp_url: backup.keepMcpUrl,
    })
  } catch (e) {
    backup.preview = null
  } finally {
    backup.previewing = false
  }
}

async function applyBackupImport() {
  if (!backup.fileObj || !backup.preview?.ok) return
  const modeLabel = t(`backup.import.${backup.mode}`)
  const extra = backup.mode === 'replace' ? ` ${t('backup.import.replaceConfirm')}` : ''
  try {
    await ElMessageBox.confirm(
      `${t('backup.import.applyConfirm', { mode: modeLabel })}${extra}`,
      t('backup.import.apply'),
      {
        type: backup.mode === 'replace' ? 'warning' : 'info',
        confirmButtonText: t('common.action.confirm'),
        cancelButtonText: t('common.action.cancel'),
      },
    )
  } catch { return }
  backup.importing = true
  try {
    const res = await api.configImport({
      file: backup.fileObj, mode: backup.mode, keep_mcp_url: backup.keepMcpUrl,
    })
    if (res.no_change) ElMessage.info(t('backup.import.applyNoChange'))
    else ElMessage.success(t('backup.import.applyDone', { id: res.snapshot_id }))
    backup.preview = null
    backup.fileObj = null
    backup.fileName = ''
    await loadBackupSnapshots()
  } catch (e) { /* 拦截器已提示 */ } finally { backup.importing = false }
}

async function loadBackupSnapshots() {
  if (!isAdmin.value) return
  try {
    const res = await api.configSnapshots()
    backup.snapshots = res.items || []
    backup.snapshotKeep = res.keep || 10
  } catch (e) { /* 拦截器已提示 */ }
}

async function createBackupSnapshot() {
  backup.snapBusy = true
  try {
    await api.configSnapshotCreate({ label: (backup.snapLabel || '').trim() || null })
    backup.snapLabel = ''
    ElMessage.success(t('backup.snapshots.created'))
    await loadBackupSnapshots()
  } catch (e) { /* 拦截器已提示 */ } finally { backup.snapBusy = false }
}

async function downloadBackupSnapshot(row) {
  try {
    const blob = await api.configSnapshotDownload(row.id)
    downloadBlob(blob, `aegis-snapshot-${row.id}.json`)
  } catch (e) { /* 拦截器已提示 */ }
}

async function restoreBackupSnapshot(row) {
  try {
    await ElMessageBox.confirm(
      t('backup.snapshots.restoreConfirm', { id: row.id }),
      t('backup.snapshots.restore'),
      {
        type: 'warning',
        confirmButtonText: t('common.action.confirm'),
        cancelButtonText: t('common.action.cancel'),
      },
    )
  } catch { return }
  backup.snapBusy = true
  try {
    await api.configSnapshotRestore(row.id)
    ElMessage.success(t('backup.snapshots.restoreDone', { id: row.id }))
    await loadBackupSnapshots()
  } catch (e) { /* 拦截器已提示 */ } finally { backup.snapBusy = false }
}

async function deleteBackupSnapshot(row) {
  try {
    await ElMessageBox.confirm(
      t('backup.snapshots.deleteConfirm', { id: row.id }),
      t('backup.snapshots.delete'),
      {
        type: 'warning',
        confirmButtonText: t('common.action.confirm'),
        cancelButtonText: t('common.action.cancel'),
      },
    )
  } catch { return }
  try {
    await api.configSnapshotDelete(row.id)
    ElMessage.success(t('backup.snapshots.deleted'))
    await loadBackupSnapshots()
  } catch (e) { /* 拦截器已提示 */ }
}

watch(activeTab, (tab) => {
  if (tab === 'backup') loadBackupSnapshots()
})

onMounted(async () => {
  await load()
  // 非管理员没有 system:* 权限，跳过以免刷一个 403 提示
  if (isAdmin.value) await reloadConfig()
})
</script>

<style scoped>
.release-block { margin-top: 12px; }
.release-title { font-size: 12px; color: #606266; margin-bottom: 6px; }
/* 远端多出来的提交：短哈希 + 标题 + 日期，标题占满剩余宽度并折行 */
.commit-list { margin: 0 0 8px; padding: 0; list-style: none; }
.commit-list li {
  display: flex; align-items: baseline; gap: 8px;
  padding: 4px 0; border-bottom: 1px dashed var(--el-border-color-lighter);
  font-size: 12px; line-height: 1.5;
}
.commit-list li:last-child { border-bottom: none; }
.commit-list code {
  flex: none; color: var(--el-text-color-secondary);
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
}
.commit-msg { flex: 1; color: var(--el-text-color-primary); word-break: break-word; }
.commit-date { flex: none; color: var(--el-text-color-secondary); }
.release-notes {
  margin: 0 0 8px;
  padding: 10px 12px;
  max-height: 220px;
  overflow: auto;
  background: #f7f8fa;
  border: 1px solid #ebeef5;
  border-radius: 6px;
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  font-size: 12px;
  line-height: 1.6;
  white-space: pre-wrap;
  word-break: break-word;
}
.system-tabs { margin-top: 4px; }
.config-head {
  display: flex; align-items: flex-start; justify-content: space-between;
  gap: 16px; flex-wrap: wrap;
}
.config-actions { display: flex; gap: 8px; }
.config-group { margin-top: 18px; }
.config-group-title {
  display: flex; align-items: center; justify-content: space-between; gap: 12px;
  font-size: 13px; font-weight: 600; color: #303133;
  padding-left: 8px; border-left: 3px solid var(--el-color-primary);
  margin-bottom: 10px;
  /* 和下面表单同宽，按钮才会落在表单右边缘而不是飘到卡片最右边 */
  max-width: 820px;
}
.ai-test-body { display: flex; flex-direction: column; gap: 4px; font-size: 12px; line-height: 1.6; }
.ai-test-reply { word-break: break-word; }
.ai-test-target { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; }
.ai-test-hint { color: var(--el-color-warning-dark-2, #b88230); }
.ai-test-raw {
  margin-top: 2px; padding: 6px 8px; border-radius: 4px; word-break: break-all;
  background: var(--el-fill-color-light); color: var(--el-text-color-secondary);
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
}
.config-row { display: flex; flex-direction: column; gap: 4px; width: 100%; }
.config-state { display: flex; align-items: center; gap: 8px; font-size: 12px; }
.config-hint { display: flex; align-items: center; gap: 8px; font-size: 12px; }
.backup-row { display: flex; align-items: center; flex-wrap: wrap; gap: 6px; }
.backup-scopes { display: flex; flex-direction: column; gap: 2px; }
.backup-errors { margin-top: 12px; }
.backup-warnings { margin-top: 10px; }
.backup-diff { margin-top: 12px; }
.backup-diff-row {
  display: flex; flex-wrap: wrap; gap: 6px 10px; align-items: baseline;
  padding: 3px 0; font-size: 13px;
  border-bottom: 1px dashed var(--el-border-color-lighter);
}
.backup-diff-row:last-child { border-bottom: none; }
.backup-change { color: var(--el-text-color-secondary); font-size: 12px; }
.backup-list-title { font-weight: 500; margin-bottom: 4px; font-size: 13px; }
.backup-error-item { color: var(--el-color-danger); font-size: 13px; line-height: 1.6; }
</style>
