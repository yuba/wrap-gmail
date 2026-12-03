// SMTP の接続情報（パスワードを含む）の保存。
// AES-GCM の鍵を「取り出せない鍵」として IndexedDB に置き、暗号文だけを localStorage に書く。
// 端末のストレージを丸ごと持ち出されても平文のパスワードは読めない。ただし同一オリジンで
// スクリプトが動く（XSS）場合は復号を呼べてしまうため、外部スクリプトを増やさないこと。

export interface SmtpSettings {
  host: string
  port: number
  security: 'tls' | 'starttls'
  username: string
  password: string
  fromName: string
  fromEmail: string
}

const DB = 'wrap-gmail'
const STORE = 'keys'
const KEY_ID = 'smtp-settings'
const LS_KEY = 'wrap-gmail:smtp'

function openDb(): Promise<IDBDatabase> {
  return new Promise((resolve, reject) => {
    const req = indexedDB.open(DB, 1)
    req.onupgradeneeded = () => req.result.createObjectStore(STORE)
    req.onsuccess = () => resolve(req.result)
    req.onerror = () => reject(req.error)
  })
}

async function idb<T>(mode: IDBTransactionMode, fn: (s: IDBObjectStore) => IDBRequest<T>): Promise<T> {
  const db = await openDb()
  return new Promise((resolve, reject) => {
    const req = fn(db.transaction(STORE, mode).objectStore(STORE))
    req.onsuccess = () => resolve(req.result)
    req.onerror = () => reject(req.error)
  })
}

async function getKey(create: boolean): Promise<CryptoKey | null> {
  const existing = await idb<CryptoKey | undefined>('readonly', (s) => s.get(KEY_ID))
  if (existing) return existing
  if (!create) return null
  const key = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt'])
  await idb('readwrite', (s) => s.put(key, KEY_ID))
  return key
}

function b64(bytes: Uint8Array): string {
  return btoa(String.fromCharCode(...bytes))
}
function unb64(s: string): Uint8Array<ArrayBuffer> {
  return Uint8Array.from(atob(s), (c) => c.charCodeAt(0))
}

export async function saveSettings(settings: SmtpSettings): Promise<void> {
  const key = (await getKey(true))!
  const iv = crypto.getRandomValues(new Uint8Array(12))
  const data = new TextEncoder().encode(JSON.stringify(settings))
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, data))
  localStorage.setItem(LS_KEY, JSON.stringify({ iv: b64(iv), ct: b64(ct) }))
}

export async function loadSettings(): Promise<SmtpSettings | null> {
  try {
    const raw = localStorage.getItem(LS_KEY)
    if (!raw) return null
    const key = await getKey(false)
    if (!key) return null
    const { iv, ct } = JSON.parse(raw) as { iv: string; ct: string }
    const plain = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: unb64(iv) }, key, unb64(ct))
    return JSON.parse(new TextDecoder().decode(plain)) as SmtpSettings
  } catch {
    return null
  }
}

export async function clearSettings(): Promise<void> {
  localStorage.removeItem(LS_KEY)
  await idb('readwrite', (s) => s.delete(KEY_ID)).catch(() => {})
}
