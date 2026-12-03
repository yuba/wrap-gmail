import { getToken, invalidateToken } from './auth.ts'

const BASE = 'https://gmail.googleapis.com/gmail/v1/users/me'

export interface Label {
  id: string
  name: string
  type: 'system' | 'user'
}

export interface MessageSummary {
  id: string
  threadId: string
  labelIds: string[]
  snippet: string
  from: string
  subject: string
  date: string
}

export function toBase64Url(bytes: Uint8Array): string {
  let bin = ''
  for (let i = 0; i < bytes.length; i += 0x8000) bin += String.fromCharCode(...bytes.subarray(i, i + 0x8000))
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')
}

export function fromBase64Url(s: string): Uint8Array {
  const bin = atob(s.replace(/-/g, '+').replace(/_/g, '/'))
  const out = new Uint8Array(bin.length)
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i)
  return out
}

async function api<T>(path: string, init: RequestInit = {}, retry = true): Promise<T> {
  const res = await fetch(BASE + path, {
    ...init,
    headers: {
      ...init.headers,
      Authorization: `Bearer ${await getToken()}`,
      ...(init.body ? { 'Content-Type': 'application/json' } : {}),
    },
  })
  if (res.status === 401 && retry) {
    invalidateToken()
    return api<T>(path, init, false)
  }
  if (!res.ok) {
    const detail = await res.text().catch(() => '')
    throw new Error(`Gmail API ${res.status}: ${detail.slice(0, 200)}`)
  }
  return res.status === 204 ? (undefined as T) : ((await res.json()) as T)
}

export async function getProfile(): Promise<{ emailAddress: string }> {
  return api('/profile')
}

export async function listLabels(): Promise<Label[]> {
  const r = await api<{ labels: Label[] }>('/labels')
  return r.labels
}

export async function listMessages(
  labelId: string,
  opts: { pageToken?: string; q?: string } = {},
): Promise<{ messages: MessageSummary[]; nextPageToken?: string }> {
  const p = new URLSearchParams({ labelIds: labelId, maxResults: '25' })
  if (opts.pageToken) p.set('pageToken', opts.pageToken)
  if (opts.q) p.set('q', opts.q)
  const list = await api<{ messages?: { id: string }[]; nextPageToken?: string }>(`/messages?${p}`)
  const messages = await Promise.all(
    (list.messages ?? []).map(async ({ id }): Promise<MessageSummary> => {
      const m = await api<{
        id: string
        threadId: string
        labelIds?: string[]
        snippet: string
        payload: { headers: { name: string; value: string }[] }
      }>(`/messages/${id}?format=metadata&metadataHeaders=From&metadataHeaders=Subject&metadataHeaders=Date`)
      const h = (n: string) => m.payload.headers.find((x) => x.name.toLowerCase() === n)?.value ?? ''
      return {
        id: m.id,
        threadId: m.threadId,
        labelIds: m.labelIds ?? [],
        snippet: m.snippet,
        from: h('from'),
        subject: h('subject'),
        date: h('date'),
      }
    }),
  )
  return { messages, nextPageToken: list.nextPageToken }
}

export async function getRaw(id: string): Promise<Uint8Array> {
  const m = await api<{ raw: string }>(`/messages/${id}?format=raw`)
  return fromBase64Url(m.raw)
}

export async function modifyLabels(id: string, add: string[], remove: string[]): Promise<void> {
  await api(`/messages/${id}/modify`, {
    method: 'POST',
    body: JSON.stringify({ addLabelIds: add, removeLabelIds: remove }),
  })
}

export async function trash(id: string): Promise<void> {
  await api(`/messages/${id}/trash`, { method: 'POST' })
}

/** 配送せずにメールボックスへ入れる（SMTP で送った控えを「送信済み」に残すために使う） */
export async function insertSent(raw: Uint8Array): Promise<void> {
  await api('/messages?internalDateSource=dateHeader', {
    method: 'POST',
    body: JSON.stringify({ raw: toBase64Url(raw), labelIds: ['SENT'] }),
  })
}
