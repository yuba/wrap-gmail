// Google のアクセストークンを検証し、/api/send を使ってよい本人かを確かめる。
// SPA は GIS のトークンモデルで 1 時間有効なアクセストークンを持つだけなので、
// Worker は Google の tokeninfo に問い合わせて「自分のアプリ宛で」「許可リストのアカウント」かを確認する。

export interface AuthEnv {
  GOOGLE_CLIENT_ID: string
  ALLOWED_EMAILS: string
  /** テスト用。通常は未設定（Google の本物の URL を使う） */
  TOKENINFO_URL?: string
}

export class AuthError extends Error {
  constructor(
    message: string,
    readonly status: 401 | 403 | 503,
  ) {
    super(message)
  }
}

const TOKENINFO_URL = 'https://oauth2.googleapis.com/tokeninfo'
const GMAIL_SCOPE = 'https://www.googleapis.com/auth/gmail.modify'
const CACHE_MAX_SECONDS = 300

const cache = new Map<string, { email: string; until: number }>()

async function sha256Hex(s: string): Promise<string> {
  const buf = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(s))
  return [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, '0')).join('')
}

export function allowedEmails(env: AuthEnv): Set<string> {
  return new Set(
    (env.ALLOWED_EMAILS ?? '')
      .split(',')
      .map((s) => s.trim().toLowerCase())
      .filter(Boolean),
  )
}

/** 検証に成功したらメールアドレス（小文字）を返す。失敗は AuthError */
export async function authenticate(request: Request, env: AuthEnv): Promise<string> {
  if (!env.GOOGLE_CLIENT_ID) throw new AuthError('GOOGLE_CLIENT_ID が未設定です', 503)
  const allowed = allowedEmails(env)
  if (allowed.size === 0) throw new AuthError('ALLOWED_EMAILS が未設定です（全員拒否）', 503)

  const m = /^Bearer ([A-Za-z0-9._~+/-]{10,4096})$/.exec(request.headers.get('Authorization') ?? '')
  if (!m) throw new AuthError('Authorization ヘッダーがありません', 401)
  const token = m[1]

  const key = await sha256Hex(token)
  const now = Date.now()
  const hit = cache.get(key)
  let email: string
  if (hit && hit.until > now) {
    email = hit.email
  } else {
    // トークンを URL に載せないよう POST ボディで渡す
    const res = await fetch(env.TOKENINFO_URL ?? TOKENINFO_URL, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ access_token: token }),
    })
    if (!res.ok) throw new AuthError('トークンが無効か期限切れです', 401)
    const info = (await res.json()) as Record<string, string>
    if (info.aud !== env.GOOGLE_CLIENT_ID) throw new AuthError('このアプリ向けのトークンではありません', 401)
    if (!(info.scope ?? '').split(' ').includes(GMAIL_SCOPE)) throw new AuthError('スコープが足りません', 401)
    if (info.email_verified !== 'true' || !info.email) throw new AuthError('メールアドレスを確認できません', 401)
    email = info.email.toLowerCase()
    const ttl = Math.min(Number(info.expires_in) || 0, CACHE_MAX_SECONDS)
    if (ttl > 0) cache.set(key, { email, until: now + ttl * 1000 })
    if (cache.size > 500) for (const [k, v] of cache) if (v.until <= now) cache.delete(k)
  }
  if (!allowed.has(email)) throw new AuthError('このアカウントは許可されていません', 403)
  return email
}
