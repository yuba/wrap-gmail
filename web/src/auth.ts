// Google Identity Services のトークンモデル。アクセストークン（約 1 時間）をメモリにだけ持つ。
// リフレッシュトークンは持たない（client secret が要るため）。期限が切れたら再度トークンを要求する。

// eslint-disable-next-line @typescript-eslint/no-explicit-any
declare const google: any

const SCOPE = 'openid email https://www.googleapis.com/auth/gmail.modify'
const HINT_KEY = 'wrap-gmail:signed-in'

let clientId = ''
let tokenClient: { requestAccessToken: (o?: { prompt?: string }) => void } | null = null
let token: { value: string; expiresAt: number } | null = null
let pending: Promise<string> | null = null
let settle: { ok: (t: string) => void; ng: (e: Error) => void } | null = null

export async function loadClientId(): Promise<string> {
  const res = await fetch('/api/config')
  if (!res.ok) throw new Error('/api/config を取得できません')
  clientId = ((await res.json()) as { clientId: string }).clientId
  return clientId
}

function loadGis(): Promise<void> {
  if (typeof google !== 'undefined' && google.accounts) return Promise.resolve()
  return new Promise((resolve, reject) => {
    const s = document.createElement('script')
    s.src = 'https://accounts.google.com/gsi/client'
    s.async = true
    s.onload = () => resolve()
    s.onerror = () => reject(new Error('Google のスクリプトを読み込めません'))
    document.head.appendChild(s)
  })
}

async function ensureClient(): Promise<void> {
  if (tokenClient) return
  await loadGis()
  tokenClient = google.accounts.oauth2.initTokenClient({
    client_id: clientId,
    scope: SCOPE,
    callback: (res: { access_token?: string; expires_in?: number; error?: string }) => {
      if (res.error || !res.access_token) return settle?.ng(new Error(res.error ?? 'サインインに失敗しました'))
      token = { value: res.access_token, expiresAt: Date.now() + (res.expires_in ?? 3600) * 1000 }
      try {
        localStorage.setItem(HINT_KEY, '1')
      } catch {}
      settle?.ok(token.value)
    },
    error_callback: (err: { type?: string }) => settle?.ng(new Error(err.type ?? 'サインインがキャンセルされました')),
  })
}

/** interactive=true はボタン操作から呼ぶ（ポップアップが許可される）。false は静かに再取得を試みる */
export function signIn(interactive: boolean): Promise<string> {
  if (pending) return pending
  pending = (async () => {
    await ensureClient()
    return new Promise<string>((ok, ng) => {
      settle = { ok, ng }
      tokenClient!.requestAccessToken({ prompt: interactive ? 'select_account' : '' })
    })
  })().finally(() => {
    pending = null
  })
  return pending
}

export async function getToken(): Promise<string> {
  if (token && token.expiresAt - 60_000 > Date.now()) return token.value
  return signIn(false)
}

export function invalidateToken(): void {
  token = null
}

export function hasSignedInBefore(): boolean {
  try {
    return localStorage.getItem(HINT_KEY) === '1'
  } catch {
    return false
  }
}

export function signOut(): void {
  const t = token?.value
  token = null
  try {
    localStorage.removeItem(HINT_KEY)
  } catch {}
  if (t && typeof google !== 'undefined') google.accounts.oauth2.revoke(t, () => {})
}
