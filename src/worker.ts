import { WorkerMailer } from 'worker-mailer'
import { AuthError, authenticate, type AuthEnv } from './auth.ts'
import { LIMITS, ValidationError, validateSendRequest, type SendRequest } from './validate.ts'

interface Env extends AuthEnv {
  /** 開発専用。true にすると SMTP の接続先に IP や localhost を許す。本番では絶対に設定しない */
  DEV_ALLOW_ANY_SMTP_HOST?: string
}

const SEND_TIMEOUT_MS = 45_000

// --- worker-mailer の平文ダウングレード対策 ---------------------------------
// worker-mailer は startTls が有効でもサーバーが STARTTLS を広告しないと平文のまま AUTH へ進む。
// 中間者が STARTTLS 広告を消すだけで SMTP パスワードが平文で流れるので、TLS になっていない
// 接続では認証させない。
type Patchable = { auth: () => Promise<void>; tls: () => Promise<void>; secure: boolean; __upgraded?: boolean }
const proto = WorkerMailer.prototype as unknown as Patchable
const originalTls = proto.tls
const originalAuth = proto.auth
// worker-mailer の更新で内部の構造が変わったら、パッチが効かないまま動くより起動を失敗させる
if (typeof originalTls !== 'function' || typeof originalAuth !== 'function') {
  throw new Error('worker-mailer の内部構造が想定と異なります。TLS ダウングレード対策を見直してください')
}
proto.tls = async function (this: Patchable) {
  await originalTls.call(this)
  this.__upgraded = true
}
proto.auth = async function (this: Patchable) {
  if (!this.secure && !this.__upgraded) {
    throw new Error('SMTP サーバーが STARTTLS に対応していないため、平文での認証を拒否しました')
  }
  await originalAuth.call(this)
}

// --- 簡易レート制限（isolate 単位のベストエフォート） ------------------------
const RATE_WINDOW_MS = 10 * 60_000
const RATE_MAX = 30
const sent = new Map<string, number[]>()

function rateLimited(email: string): boolean {
  const now = Date.now()
  const recent = (sent.get(email) ?? []).filter((t) => now - t < RATE_WINDOW_MS)
  if (recent.length >= RATE_MAX) {
    sent.set(email, recent)
    return true
  }
  recent.push(now)
  sent.set(email, recent)
  return false
}

// --- 応答ヘルパー ------------------------------------------------------------
function json(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' },
  })
}

function redact(message: string, secrets: (string | undefined)[]): string {
  let out = message
  for (const s of secrets) if (s && s.length >= 4) out = out.split(s).join('***')
  return out.slice(0, 300)
}

async function send(req: SendRequest): Promise<void> {
  const { smtp, email } = req
  const mailer = await WorkerMailer.connect({
    host: smtp.host,
    port: smtp.port,
    secure: smtp.security === 'tls',
    startTls: smtp.security === 'starttls',
    credentials: smtp.username ? { username: smtp.username, password: smtp.password ?? '' } : undefined,
    authType: ['plain', 'login'],
    socketTimeoutMs: 30_000,
    responseTimeoutMs: 30_000,
    logLevel: 3,
  })
  try {
    await mailer.send({
      from: email.from,
      to: email.to,
      cc: email.cc.length ? email.cc : undefined,
      bcc: email.bcc.length ? email.bcc : undefined,
      reply: email.replyTo,
      subject: email.subject,
      text: email.text,
      html: email.html,
      headers: email.headers,
      attachments: email.attachments.length ? email.attachments : undefined,
    })
  } finally {
    await mailer.close().catch(() => {})
  }
}

async function handleSend(request: Request, env: Env): Promise<Response> {
  let account: string
  try {
    account = await authenticate(request, env)
  } catch (e) {
    if (e instanceof AuthError) return json({ error: e.message }, e.status)
    throw e
  }

  const length = Number(request.headers.get('Content-Length') ?? 0)
  if (length > LIMITS.requestChars) return json({ error: 'リクエストが大きすぎます' }, 413)
  const text = await request.text()
  if (text.length > LIMITS.requestChars) return json({ error: 'リクエストが大きすぎます' }, 413)

  let parsed: SendRequest
  try {
    parsed = validateSendRequest(JSON.parse(text), { allowAnyHost: env.DEV_ALLOW_ANY_SMTP_HOST === 'true' })
  } catch (e) {
    if (e instanceof ValidationError) return json({ error: e.message }, 400)
    if (e instanceof SyntaxError) return json({ error: 'JSON として読めません' }, 400)
    throw e
  }

  if (rateLimited(account)) return json({ error: '送信が多すぎます。しばらく待ってください' }, 429)

  try {
    await Promise.race([
      send(parsed),
      new Promise<never>((_, reject) => setTimeout(() => reject(new Error('SMTP 送信がタイムアウトしました')), SEND_TIMEOUT_MS)),
    ])
  } catch (e) {
    const message = e instanceof Error ? e.message : String(e)
    return json({ error: `SMTP 送信に失敗: ${redact(message, [parsed.smtp.password])}` }, 502)
  }
  return json({ ok: true })
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const url = new URL(request.url)
    if (url.pathname === '/api/config' && request.method === 'GET') {
      return json({ clientId: env.GOOGLE_CLIENT_ID })
    }
    if (url.pathname === '/api/send') {
      if (request.method !== 'POST') return json({ error: 'Method Not Allowed' }, 405)
      return handleSend(request, env)
    }
    return json({ error: 'Not Found' }, 404)
  },
} satisfies ExportedHandler<Env>
