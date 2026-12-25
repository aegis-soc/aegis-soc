export default {
  title: 'AI access',
  desc: 'This is not a chat with AI — it is what AI sent out. Every model call logs one row: who received it, which field groups were sent, how many characters, how many values were redacted. Administrators can edit the endpoint, key, model and egress level under "Access configuration" below; changes take effect on save.',
  refresh: 'Refresh',

  config: {
    title: 'Access configuration',
    desc: 'Changes take effect immediately on save; secrets are encrypted in the database and only the last 4 characters are shown. You can test unsaved values with "Test connection" before saving.',
    adminOnly: 'Only administrators can edit access configuration (also available under System → Runtime config → AI & callback credentials).',
    fullWarning: 'Full level (incl. tier C): every AI call will send internal IPs, raw accounts, cookies / credentials, payloads and raw errors as-is; the outbound rescan records hits without blocking. Only use when compliance allows and the model is trusted.',
    fullConfirmTitle: 'Switch egress level to Full?',
    fullConfirm: 'In Full level, tiers A / B / C are sent as-is, including internal IPs, raw accounts, cookies / credentials, raw payloads and errors; outbound rescan hits are recorded but not blocked. Only use when compliance allows and the model is trusted, and switch back to Summary or Summary + features as soon as possible.',
    fullConfirmOk: 'Confirm Full level',
  },

  card: {
    access: 'Connection',
    connected: 'Connected',
    disconnected: 'Not configured',
    level: 'Level',
    calls24h: 'Calls (24h)',
    callsDetail: 'ok {ok} · failed {failed} · blocked {blocked}',
    chars: 'Chars (24h, in / out)',
    charsHint: 'Bytes sent vs returned',
  },

  level: {
    none: 'No egress',
    summary: 'Summary only',
    feature: 'Summary + features',
    full: 'Full (incl. tier C)',
  },
  levelHint: {
    none: 'Fully offline, rules only',
    summary: 'Rule name, action, counts',
    feature: 'Adds masked URL and account alias',
    full: 'Sends tiers A+B+C as-is, including sensitive raw data — use with caution',
  },

  scope: {
    title: 'Field scope',
    desc: 'Allow-list only: a field can leave only if listed below; anything unlisted is dropped. The unit is the field, not the log type — in one WAF record the rule name may go out while cookies and login accounts may not.',
    safe: 'Tier A · sendable',
    masked: 'Tier B · masked',
    forbidden: 'Tier C · off by default (Full only, with caution)',
    forbiddenText: '{n} field groups are outside the first three allow-lists: internal IPs and CIDRs, attacked targets, cookies / JWT, credentials, raw payloads, employee identity, device fingerprints, config files, database URLs. They abort the send except in Full level, which sends them as-is and records rescan hits in the audit log.',
  },

  log: {
    title: 'Egress log',
    desc: 'Stores logical field names only, never values — the audit table must not become a second leak. "Blocked" means the outbound rescan caught sensitive content and refused to send; the upstream redaction needs fixing.',
    empty: 'No egress records yet. Once the endpoint is configured, run AI inspection (rounds with candidates are analyzed automatically) or Platform health check and the first row appears here.',
    limit: 'Latest {n}',
    sensitive: 'Outbound rescan hit: {items}',
    sensitiveFull: 'Outbound rescan hit: {items} (allowed in Full level)',
    hash: 'prompt {n}',
  },

  col: {
    time: 'Time',
    purpose: 'Purpose',
    status: 'Status',
    model: 'Model / provider',
    fields: 'Fields sent',
    chars: 'Chars in→out',
    redactions: 'Masked',
    duration: 'Duration',
    detail: 'Detail',
  },

  status: {
    ok: 'OK',
    blocked: 'Blocked',
    failed: 'Failed',
  },
}
