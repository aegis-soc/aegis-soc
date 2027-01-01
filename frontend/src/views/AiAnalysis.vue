<template>
  <div class="page">
    <div class="page-header">
      <div>
        <h2 class="page-title">{{ t('ai.title') }}</h2>
        <p class="page-desc">{{ t('ai.desc') }}</p>
      </div>
      <el-button :loading="loading" @click="load">{{ t('ai.refresh') }}</el-button>
    </div>

    <template v-if="status">
      <div class="stat-grid">
        <div class="stat-card">
          <div class="stat-label">{{ t('ai.card.access') }}</div>
          <div class="stat-value" :style="{ color: status.configured ? 'var(--el-color-success)' : 'var(--el-color-info)' }">
            {{ status.configured ? t('ai.card.connected') : t('ai.card.disconnected') }}
          </div>
          <div class="stat-hint mono">{{ status.model || '—' }}</div>
        </div>
        <div class="stat-card">
          <div class="stat-label">{{ t('ai.card.level') }}</div>
          <div class="stat-value" style="font-size: 20px">{{ t(`ai.level.${status.level}`) }}</div>
          <div class="stat-hint">{{ t(`ai.levelHint.${status.level}`) }}</div>
        </div>
        <div class="stat-card">
          <div class="stat-label">{{ t('ai.card.calls24h') }}</div>
          <div class="stat-value">{{ totalCalls }}</div>
          <div class="stat-hint">
            {{ t('ai.card.callsDetail', { ok: status.stats.ok || 0, failed: status.stats.failed || 0, blocked: status.stats.blocked || 0 }) }}
          </div>
        </div>
        <div class="stat-card">
          <div class="stat-label">{{ t('ai.card.chars') }}</div>
          <div class="stat-value" style="font-size: 20px">{{ charText }}</div>
          <div class="stat-hint">{{ t('ai.card.charsHint') }}</div>
        </div>
      </div>

      <el-alert
        v-for="(note, i) in status.notes" :key="i"
        :type="note.level" :title="note.text" :closable="false" show-icon
        style="margin-bottom: 10px"
      />

      <!-- 接入配置：与「系统 → 运行配置」的 AI 分组读写同一批 key；
           管理员可在这里直接改地址/Key/模型/档位，测试后保存即生效 -->
      <div class="table-card" style="margin-top: 14px">
        <div class="card-title" style="display: flex; align-items: center; justify-content: space-between; gap: 12px; flex-wrap: wrap">
          <span>{{ t('ai.config.title') }}</span>
          <div v-if="isAdmin" class="config-actions">
            <el-button size="small" :loading="aiTesting" :disabled="cfgLoading" @click="testAi">
              {{ aiTesting ? t('system.config.test.running') : t('system.config.test.button') }}
            </el-button>
            <el-button size="small" type="primary" :loading="cfgSaving" :disabled="cfgLoading" @click="saveConfig">
              {{ cfgSaving ? t('system.config.saving') : t('system.config.save') }}
            </el-button>
          </div>
        </div>
        <p class="page-desc" style="margin-bottom: 12px">{{ t('ai.config.desc') }}</p>

        <div v-if="!isAdmin" class="text-muted" style="font-size: 12px">{{ t('ai.config.adminOnly') }}</div>

        <template v-else>
          <el-alert
            v-if="!cfg.master_key" type="warning" :closable="false" show-icon style="margin-bottom: 14px"
            :title="t('system.config.masterKeyMissingTitle')"
          >
            <div style="font-size: 12px; line-height: 1.7">{{ t('system.config.masterKeyMissing') }}</div>
            <div v-if="cfg.master_key_source !== 'env'" style="margin-top: 10px">
              <el-button size="small" type="primary" :loading="mkLoading" @click="generateMasterKey">
                {{ t('system.config.masterKeyGen') }}
              </el-button>
            </div>
            <div v-else class="text-muted" style="font-size: 12px; margin-top: 8px">
              {{ t('system.config.masterKeyFromEnv') }}
            </div>
          </el-alert>

          <el-alert
            v-if="aiResult" :closable="true" show-icon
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
              <div v-if="aiResult.endpoint" class="text-muted ai-test-target">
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

          <el-form label-width="150px" style="max-width: 820px">
            <el-form-item :label="t('system.config.field.ai_llm_base_url')">
              <div class="config-row">
                <el-input
                  v-model="cfgValues.ai_llm_base_url" :disabled="cfgLoading"
                  placeholder="https://ark.cn-beijing.volces.com/api/v3" style="max-width: 520px"
                />
                <div class="config-hint">
                  <span class="text-muted">{{ t('system.config.hint.ai_llm_base_url') }}</span>
                </div>
              </div>
            </el-form-item>
            <el-form-item v-for="key in SECRET_KEYS" :key="key" :label="t(`system.config.field.${key}`)">
              <div class="config-row">
                <el-input
                  v-model="cfgSecret[key]" type="password" show-password :disabled="cfgLoading"
                  :placeholder="t('system.config.secretPlaceholder')" style="max-width: 520px"
                />
                <div class="config-state">
                  <el-tag v-if="cfgSecret[key]" size="small" type="warning" effect="plain">
                    {{ t('system.config.secretPending') }}
                  </el-tag>
                  <el-tag v-else-if="secretMeta[key] && secretMeta[key].broken" size="small" type="danger">
                    {{ t('system.config.secretBroken') }}
                  </el-tag>
                  <template v-else-if="secretMeta[key] && secretMeta[key].set">
                    <el-tag size="small" type="success" effect="plain">
                      {{ t('system.config.secretSet', { tail: secretMeta[key].tail }) }}
                    </el-tag>
                    <span class="text-muted">
                      {{ secretMeta[key].source === 'env' ? t('system.config.secretFromEnv') : t('system.config.secretFromDb') }}
                    </span>
                    <el-button link type="danger" size="small" :disabled="cfgLoading" @click="clearSecret(key)">
                      {{ t('system.config.clear') }}
                    </el-button>
                  </template>
                  <el-tag v-else size="small" type="info" effect="plain">{{ t('system.config.secretEmpty') }}</el-tag>
                  <span v-if="key === 'ai_redact_salt'" class="text-muted">
                    {{ t('system.config.hint.ai_redact_salt') }}
                  </span>
                </div>
              </div>
            </el-form-item>
            <el-form-item :label="t('system.config.field.ai_llm_model')">
              <div class="config-row">
                <el-input
                  v-model="cfgValues.ai_llm_model" :disabled="cfgLoading"
                  placeholder="gpt-4o-mini" style="max-width: 280px"
                />
              </div>
            </el-form-item>
            <el-form-item :label="t('system.config.field.ai_external_level')">
              <div class="config-row">
                <el-select v-model="cfgValues.ai_external_level" :disabled="cfgLoading" style="width: 280px">
                  <el-option
                    v-for="c in levelChoices" :key="c"
                    :label="t(`system.config.choice.${c}`)" :value="c"
                  />
                </el-select>
                <div class="config-hint">
                  <span class="text-muted">{{ t('system.config.hint.ai_external_level') }}</span>
                </div>
              </div>
              <el-alert
                v-if="cfgValues.ai_external_level === 'full'"
                type="error" :closable="false" show-icon style="margin-top: 8px; max-width: 620px"
                :title="t('ai.config.fullWarning')"
              />
            </el-form-item>
            <el-form-item :label="t('system.config.field.ai_credential_review')">
              <div class="config-row">
                <!-- describe() 对 bool 项返回真布尔值（不是 "1"/"0"），开关必须按布尔绑定 -->
                <el-switch v-model="cfgValues.ai_credential_review" :disabled="cfgLoading" />
                <div class="config-hint">
                  <span class="text-muted">{{ t('system.config.hint.ai_credential_review') }}</span>
                </div>
              </div>
            </el-form-item>
          </el-form>
        </template>
      </div>

      <div class="table-card" style="margin-top: 14px">
        <div class="card-title">{{ t('ai.scope.title') }}</div>
        <p class="page-desc" style="margin-bottom: 12px">{{ t('ai.scope.desc') }}</p>
        <div class="scope-row">
          <span class="scope-key">{{ t('ai.scope.safe') }}</span>
          <el-tag v-for="f in status.field_scope.safe" :key="f" size="small" type="success" effect="plain" style="margin: 0 6px 6px 0">{{ f }}</el-tag>
        </div>
        <div class="scope-row">
          <span class="scope-key">{{ t('ai.scope.masked') }}</span>
          <el-tag v-for="f in status.field_scope.masked" :key="f" size="small" type="warning" effect="plain" style="margin: 0 6px 6px 0">{{ f }}</el-tag>
        </div>
        <div class="scope-row">
          <span class="scope-key">{{ t('ai.scope.forbidden') }}</span>
          <span class="text-muted">{{ t('ai.scope.forbiddenText', { n: status.field_scope.forbidden_count }) }}</span>
        </div>
      </div>

      <div class="table-card" style="margin-top: 14px">
        <div class="card-title" style="display: flex; align-items: center; justify-content: space-between">
          <span>{{ t('ai.log.title') }}</span>
          <el-select v-model="limit" size="small" style="width: 110px" @change="loadCalls">
            <el-option :label="t('ai.log.limit', { n: 20 })" :value="20" />
            <el-option :label="t('ai.log.limit', { n: 50 })" :value="50" />
            <el-option :label="t('ai.log.limit', { n: 100 })" :value="100" />
          </el-select>
        </div>
        <p class="page-desc" style="margin-bottom: 12px">{{ t('ai.log.desc') }}</p>

        <el-empty v-if="!calls.length" :description="t('ai.log.empty')" :image-size="80" />
        <el-table v-else :data="calls" size="small" stripe>
          <el-table-column :label="t('ai.col.time')" width="150">
            <template #default="{ row }"><span class="mono">{{ fmtTime(row.created_at) }}</span></template>
          </el-table-column>
          <el-table-column prop="purpose" :label="t('ai.col.purpose')" width="160" show-overflow-tooltip />
          <el-table-column :label="t('ai.col.status')" width="96">
            <template #default="{ row }">
              <el-tag size="small" :type="statusType(row.status)" :effect="row.status === 'ok' ? 'plain' : 'light'">
                {{ t(`ai.status.${row.status}`) }}
              </el-tag>
            </template>
          </el-table-column>
          <el-table-column :label="t('ai.col.model')" min-width="150">
            <template #default="{ row }">
              <div class="mono" style="font-size: 11px">{{ row.model }}</div>
              <div class="text-muted" style="font-size: 11px">{{ row.provider }} · {{ row.level }}</div>
            </template>
          </el-table-column>
          <el-table-column :label="t('ai.col.fields')" min-width="200">
            <template #default="{ row }">
              <el-tag v-for="f in row.fields" :key="f" size="small" effect="plain" style="margin: 0 4px 4px 0">{{ f }}</el-tag>
              <span v-if="!row.fields || !row.fields.length" class="text-muted">—</span>
            </template>
          </el-table-column>
          <el-table-column :label="t('ai.col.chars')" width="120" align="right">
            <template #default="{ row }">
              <span class="mono">{{ row.chars_in }}</span>
              <span class="text-muted"> → </span>
              <span class="mono">{{ row.chars_out }}</span>
            </template>
          </el-table-column>
          <el-table-column :label="t('ai.col.redactions')" width="82" align="right">
            <template #default="{ row }">
              <span v-if="row.redactions" class="mono">{{ row.redactions }}</span>
              <span v-else class="text-muted">—</span>
            </template>
          </el-table-column>
          <el-table-column :label="t('ai.col.duration')" width="86" align="right">
            <template #default="{ row }"><span class="mono">{{ row.duration_ms }}ms</span></template>
          </el-table-column>
          <el-table-column :label="t('ai.col.detail')" min-width="220">
            <template #default="{ row }">
              <span v-if="row.error" style="color: var(--el-color-danger)">{{ row.error }}</span>
              <span
                v-else-if="row.sensitive && row.sensitive.length"
                :style="{ color: row.level === 'full' ? 'var(--el-color-danger)' : 'var(--el-color-warning)' }"
              >
                {{ t(row.level === 'full' ? 'ai.log.sensitiveFull' : 'ai.log.sensitive', { items: row.sensitive.join('、') }) }}
              </span>
              <span v-else class="text-muted">{{ t('ai.log.hash', { n: row.prompt_hash || '—' }) }}</span>
            </template>
          </el-table-column>
        </el-table>
      </div>
    </template>
  </div>
</template>

<script setup>
import { computed, onMounted, reactive, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import { ElMessage, ElMessageBox } from 'element-plus'
import { api } from '../api'
import { store } from '../store'
import { fmtDateTime as fmtTime } from '../utils/time'

const { t } = useI18n()
const status = ref(null)
const calls = ref([])
const loading = ref(false)
const limit = ref(20)
const isAdmin = computed(() => store.role === 'admin')

// 接入配置：复用 /system/config（需要 system:*），与「系统 → 运行配置」的
// AI 分组是同一批 key；本页只读写 AI 这几项，交给后端加密落库与校验。
const PLAIN_KEYS = ['ai_llm_base_url', 'ai_llm_model', 'ai_external_level', 'ai_credential_review']
const SECRET_KEYS = ['ai_llm_api_key', 'ai_redact_salt']
const cfg = reactive({ master_key: true, master_key_source: '' })
const cfgValues = reactive({
  ai_llm_base_url: '',
  ai_llm_model: 'gpt-4o-mini',
  ai_external_level: 'summary',
  ai_credential_review: false,
})
const cfgSecret = reactive({ ai_llm_api_key: '', ai_redact_salt: '' })
const secretMeta = reactive({
  ai_llm_api_key: { set: false, source: '', tail: '', broken: false },
  ai_redact_salt: { set: false, source: '', tail: '', broken: false },
})
const levelChoices = ref(['none', 'summary', 'feature', 'full'])
const cfgLoading = ref(false)
const cfgSaving = ref(false)
const mkLoading = ref(false)
const aiTesting = ref(false)
const aiResult = ref(null)

const totalCalls = computed(() => {
  const s = status.value?.stats || {}
  return (s.ok || 0) + (s.failed || 0) + (s.blocked || 0)
})

const charText = computed(() => {
  const inChars = status.value?.chars_in || 0
  const outChars = status.value?.chars_out || 0
  if (!inChars && !outChars) return '—'
  return `${inChars} / ${outChars}`
})

// blocked 不是成功：它表示出口复检拦下了一次带敏感内容的请求，说明上游脱敏漏了
const TYPE_MAP = { ok: 'success', blocked: 'warning', failed: 'danger' }
function statusType(key) { return TYPE_MAP[key] || 'info' }

function fillConfig(data) {
  cfg.master_key = Boolean(data.master_key)
  cfg.master_key_source = data.master_key_source || ''
  for (const item of data.items || []) {
    if (item.group !== 'ai') continue
    if (SECRET_KEYS.includes(item.key)) {
      secretMeta[item.key] = {
        set: Boolean(item.set), source: item.source || '',
        tail: item.tail || '', broken: Boolean(item.broken),
      }
      cfgSecret[item.key] = ''
    } else if (PLAIN_KEYS.includes(item.key)) {
      cfgValues[item.key] = item.value
      if (item.key === 'ai_external_level' && Array.isArray(item.choices) && item.choices.length) {
        levelChoices.value = item.choices
      }
    }
  }
}

async function loadConfig() {
  if (!isAdmin.value) return
  cfgLoading.value = true
  try {
    fillConfig(await api.systemConfig())
  } catch (e) { /* 拦截器已提示 */ } finally { cfgLoading.value = false }
}

async function saveConfig() {
  // 全量档（含 C 档敏感原文）：每次保存都二次确认，防误点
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
  for (const key of PLAIN_KEYS) values[key] = cfgValues[key]
  for (const key of SECRET_KEYS) {
    const typed = (cfgSecret[key] || '').trim()
    if (typed) values[key] = typed      // 留空 = 不修改
  }
  cfgSaving.value = true
  try {
    fillConfig(await api.saveSystemConfig(values))
    ElMessage.success(t('system.config.saved'))
    await load()
  } catch (e) { /* 拦截器已提示 */ } finally { cfgSaving.value = false }
}

async function clearSecret(key) {
  try {
    await ElMessageBox.confirm(
      t('system.config.clearConfirm', { key: t(`system.config.field.${key}`) }),
      t('system.config.clear'),
      { type: 'warning', confirmButtonText: t('common.action.confirm'), cancelButtonText: t('common.action.cancel') },
    )
  } catch (e) { return }
  try {
    fillConfig(await api.saveSystemConfig({ [key]: '__clear__' }))
    ElMessage.success(t('system.config.cleared'))
    await load()
  } catch (e) { /* 拦截器已提示 */ }
}

async function generateMasterKey() {
  try {
    await ElMessageBox.confirm(
      t('system.config.masterKeyGenConfirm'), t('system.config.masterKeyGenTitle'),
      { confirmButtonText: t('system.config.masterKeyGenOk'), cancelButtonText: t('common.action.cancel') },
    )
  } catch (e) { return }
  mkLoading.value = true
  try {
    await api.generateMasterKey(false)
    ElMessage.success(t('system.config.masterKeyDone'))
    await loadConfig()
  } catch (e) { /* 拦截器已提示 */ } finally { mkLoading.value = false }
}

async function testAi() {
  aiTesting.value = true
  aiResult.value = null
  try {
    // 输入框里的值一起带上：改完先测、通了再保存；Key 留空则沿用已保存的那把
    aiResult.value = await api.testAiConnection({
      base_url: (cfgValues.ai_llm_base_url || '').trim() || null,
      model: (cfgValues.ai_llm_model || '').trim() || null,
      api_key: (cfgSecret.ai_llm_api_key || '').trim() || null,
    })
    if (aiResult.value.ok) ElMessage.success(t('system.config.test.okToast'))
    await load()      // 测试也会写一条外发记录与 24h 统计，顺手刷新
  } catch (e) { /* 拦截器已提示 */ } finally { aiTesting.value = false }
}

function dismissAiResult() {
  aiResult.value = null
}

// 改了地址/模型/密钥，上一次测试结论就过期了——留着会变成「明明改错了却显示成功」
watch(
  () => [cfgValues.ai_llm_base_url, cfgValues.ai_llm_model, cfgSecret.ai_llm_api_key],
  () => { aiResult.value = null },
)

async function loadCalls() {
  const res = await api.aiCalls({ limit: limit.value })
  calls.value = res?.items || []
}

async function load() {
  loading.value = true
  try {
    status.value = await api.aiStatus()
    await loadCalls()
  } finally {
    loading.value = false
  }
}

onMounted(async () => {
  await load()
  // 非管理员没有 system:* 权限，跳过配置读取以免刷一个 403 提示
  if (isAdmin.value) await loadConfig()
})
</script>

<style scoped>
.scope-row {
  display: flex;
  align-items: flex-start;
  gap: 8px;
  margin-bottom: 8px;
  flex-wrap: wrap;
}
.scope-key {
  flex: 0 0 96px;
  font-size: 12px;
  color: #606266;
  line-height: 24px;
}
.card-title { font-weight: 600; margin-bottom: 4px; }
.config-actions { display: flex; gap: 8px; }
.config-row { display: flex; flex-direction: column; gap: 4px; width: 100%; }
.config-state { display: flex; align-items: center; gap: 8px; font-size: 12px; flex-wrap: wrap; }
.config-hint { display: flex; align-items: center; gap: 8px; font-size: 12px; }
.ai-test-body { display: flex; flex-direction: column; gap: 4px; font-size: 12px; line-height: 1.6; }
.ai-test-reply { word-break: break-word; }
.ai-test-target { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; }
.ai-test-hint { color: var(--el-color-warning-dark-2, #b88230); }
.ai-test-raw {
  margin-top: 2px; padding: 6px 8px; border-radius: 4px; word-break: break-all;
  background: var(--el-fill-color-light); color: var(--el-text-color-secondary);
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
}
</style>
