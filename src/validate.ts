// /api/send のリクエスト検証。worker-mailer はヘッダー値や宛先をそのまま SMTP に流すため、
// CR/LF や引用符が混ざるとヘッダーインジェクションになる。ここで必ず弾くか除去する。

export interface Address {
  name?: string
  email: string
}

export interface SmtpConfig {
  host: string
  port: number
  /** tls: 接続直後から TLS（465）／ starttls: 平文で接続して STARTTLS で昇格（587）。平文のままは許さない */
  security: 'tls' | 'starttls'
  username?: string
  password?: string
}

export interface Attachment {
  filename: string
  /** base64（改行なし） */
  content: string
  mimeType?: string
}

export interface MailPayload {
  from: Address
  to: Address[]
  cc: Address[]
  bcc: Address[]
  replyTo?: Address
  subject: string
  text?: string
  html?: string
  headers: Record<string, string>
  attachments: Attachment[]
}

export interface SendRequest {
  smtp: SmtpConfig
  email: MailPayload
}

export class ValidationError extends Error {}

export const LIMITS = {
  recipients: 50,
  attachments: 20,
  attachmentBytes: 20 * 1024 * 1024,
  bodyChars: 5 * 1024 * 1024,
  requestChars: 32 * 1024 * 1024,
}

const ALLOWED_PORTS = new Set([465, 587, 2465, 2525])
const EMAIL_RE = /^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]{1,64}@[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$/
const MESSAGE_ID_RE = /^<[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]{1,200}@[A-Za-z0-9.-]{1,255}>$/
const HOST_RE = /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/
// eslint-disable-next-line no-control-regex
const CONTROL_RE = /[\u0000-\u001f\u007f]/
const BASE64_RE = /^[A-Za-z0-9+/]*={0,2}$/

function fail(message: string): never {
  throw new ValidationError(message)
}

function obj(value: unknown, what: string): Record<string, unknown> {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) fail(`${what} が不正です`)
  return value as Record<string, unknown>
}

function str(value: unknown, what: string, max: number): string {
  if (typeof value !== 'string') fail(`${what} は文字列で指定してください`)
  if (value.length > max) fail(`${what} が長すぎます`)
  return value
}

/** SMTP の接続先として許す host か。IP リテラルや内部向けの名前は拒否する（SSRF 対策） */
export function validateHost(raw: unknown): string {
  const host = str(raw, 'smtp.host', 253).trim().toLowerCase().replace(/\.$/, '')
  if (!HOST_RE.test(host)) fail('smtp.host は FQDN で指定してください（IP アドレスは不可）')
  if (/(^|\.)(localhost|local|internal|localdomain|lan|home|corp)$/.test(host)) fail('smtp.host に内部向けの名前は使えません')
  return host
}

export function validateSmtp(raw: unknown, opts: { allowAnyHost?: boolean } = {}): SmtpConfig {
  const o = obj(raw, 'smtp')
  const host = opts.allowAnyHost ? str(o.host, 'smtp.host', 253) : validateHost(o.host)
  const port = o.port
  if (typeof port !== 'number' || !Number.isInteger(port) || !ALLOWED_PORTS.has(port)) {
    fail('smtp.port は 465 / 587 / 2465 / 2525 のいずれかにしてください')
  }
  if (o.security !== 'tls' && o.security !== 'starttls') fail("smtp.security は 'tls' か 'starttls' にしてください")
  const cfg: SmtpConfig = { host, port, security: o.security }
  if (o.username !== undefined || o.password !== undefined) {
    const username = str(o.username, 'smtp.username', 512)
    const password = str(o.password, 'smtp.password', 512)
    if (!username || CONTROL_RE.test(username) || CONTROL_RE.test(password)) fail('smtp の認証情報が不正です')
    cfg.username = username
    cfg.password = password
  }
  return cfg
}

export function validateAddress(raw: unknown, what: string): Address {
  const o = obj(raw, what)
  const email = str(o.email, `${what}.email`, 254)
  if (!EMAIL_RE.test(email)) fail(`${what} のメールアドレスが不正です`)
  const addr: Address = { email }
  if (o.name !== undefined && o.name !== '') {
    // worker-mailer は表示名を "..." で囲むだけなので、引用符・山括弧・制御文字は落とす
    // eslint-disable-next-line no-control-regex
    const name = str(o.name, `${what}.name`, 200).replace(/[\u0000-\u001f\u007f"\\<>]/g, '').trim()
    if (name) addr.name = name
  }
  return addr
}

function addressList(raw: unknown, what: string): Address[] {
  if (raw === undefined) return []
  if (!Array.isArray(raw)) fail(`${what} は配列で指定してください`)
  return raw.map((a, i) => validateAddress(a, `${what}[${i}]`))
}

function validateHeaders(raw: unknown): Record<string, string> {
  if (raw === undefined) return {}
  const o = obj(raw, 'email.headers')
  const out: Record<string, string> = {}
  for (const key of Object.keys(o)) {
    const value = str(o[key], `headers.${key}`, 2000)
    if (key === 'Message-ID' || key === 'In-Reply-To') {
      if (!MESSAGE_ID_RE.test(value)) fail(`${key} の形式が不正です`)
      out[key] = value
    } else if (key === 'References') {
      const ids = value.split(' ').filter(Boolean)
      if (ids.length === 0 || ids.length > 30 || !ids.every((id) => MESSAGE_ID_RE.test(id))) fail('References の形式が不正です')
      out[key] = ids.join(' ')
    } else {
      fail(`headers.${key} は指定できません`)
    }
  }
  return out
}

function validateAttachments(raw: unknown): Attachment[] {
  if (raw === undefined) return []
  if (!Array.isArray(raw) || raw.length > LIMITS.attachments) fail('attachments が不正です')
  let total = 0
  return raw.map((a, i) => {
    const o = obj(a, `attachments[${i}]`)
    const filename = str(o.filename, 'attachments.filename', 255)
    if (!filename || CONTROL_RE.test(filename) || /["\\/]/.test(filename)) fail('添付ファイル名が不正です')
    const content = str(o.content, 'attachments.content', LIMITS.attachmentBytes * 2)
    if (!BASE64_RE.test(content) || content.length % 4 !== 0) fail('添付ファイルは base64 で指定してください')
    total += (content.length / 4) * 3
    if (total > LIMITS.attachmentBytes) fail('添付ファイルの合計が大きすぎます')
    const att: Attachment = { filename, content }
    if (o.mimeType !== undefined) {
      const mimeType = str(o.mimeType, 'attachments.mimeType', 127)
      if (!/^[A-Za-z0-9!#$&^_.+-]+\/[A-Za-z0-9!#$&^_.+-]+$/.test(mimeType)) fail('添付ファイルの MIME タイプが不正です')
      att.mimeType = mimeType
    }
    return att
  })
}

export function validateEmail(raw: unknown): MailPayload {
  const o = obj(raw, 'email')
  const to = addressList(o.to, 'email.to')
  const cc = addressList(o.cc, 'email.cc')
  const bcc = addressList(o.bcc, 'email.bcc')
  const count = to.length + cc.length + bcc.length
  if (to.length === 0 && cc.length === 0 && bcc.length === 0) fail('宛先がありません')
  if (count > LIMITS.recipients) fail(`宛先は ${LIMITS.recipients} 件までです`)
  const subject = str(o.subject ?? '', 'email.subject', 998)
  if (CONTROL_RE.test(subject)) fail('件名に改行や制御文字は使えません')
  const text = o.text === undefined ? undefined : str(o.text, 'email.text', LIMITS.bodyChars)
  const html = o.html === undefined ? undefined : str(o.html, 'email.html', LIMITS.bodyChars)
  // worker-mailer は text/html のどちらかが必須。空本文でも送れるよう text を補う
  const mail: MailPayload = {
    from: validateAddress(o.from, 'email.from'),
    to,
    cc,
    bcc,
    subject,
    text: text === undefined && html === undefined ? '' : text,
    html,
    headers: validateHeaders(o.headers),
    attachments: validateAttachments(o.attachments),
  }
  if (o.replyTo !== undefined) mail.replyTo = validateAddress(o.replyTo, 'email.replyTo')
  return mail
}

export function validateSendRequest(raw: unknown, opts: { allowAnyHost?: boolean } = {}): SendRequest {
  const o = obj(raw, 'リクエスト')
  return { smtp: validateSmtp(o.smtp, opts), email: validateEmail(o.email) }
}
