import DOMPurify from 'dompurify'
import PostalMime, { type Email } from 'postal-mime'
import { getToken, hasSignedInBefore, loadClientId, signIn, signOut } from './auth.ts'
import * as gmail from './gmail.ts'
import type { Label, MessageSummary } from './gmail.ts'
import { buildMime } from './mime.ts'
import { clearSettings, loadSettings, saveSettings, type SmtpSettings } from './smtp-store.ts'

// ---------------------------------------------------------------- 共通 ----
const app = document.getElementById('app')!

const esc = (s: unknown): string =>
  String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]!)

const MESSAGE_ID_RE = /^<[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]{1,200}@[A-Za-z0-9.-]{1,255}>$/
const MAX_ATTACH_BYTES = 18 * 1024 * 1024

function fmtDate(s: string | Date | undefined): string {
  if (!s) return ''
  const d = new Date(s)
  return Number.isNaN(d.getTime()) ? String(s) : d.toLocaleString('ja-JP', { dateStyle: 'short', timeStyle: 'short' })
}

function b64(bytes: Uint8Array): string {
  let bin = ''
  for (let i = 0; i < bytes.length; i += 0x8000) bin += String.fromCharCode(...bytes.subarray(i, i + 0x8000))
  return btoa(bin)
}

const bytesOf = (c: ArrayBuffer | Uint8Array | string): Uint8Array =>
  typeof c === 'string' ? new TextEncoder().encode(c) : c instanceof Uint8Array ? c : new Uint8Array(c)

function showError(e: unknown): void {
  const msg = e instanceof Error ? e.message : String(e)
  let el = document.getElementById('toast-error')
  if (!el) {
    el = document.createElement('div')
    el.id = 'toast-error'
    el.className = 'error banner'
    el.style.cssText = 'position:fixed;top:8px;left:50%;transform:translateX(-50%);z-index:10;max-width:90vw;cursor:pointer'
    el.title = 'クリックで閉じる'
    el.onclick = () => el!.remove()
    document.body.appendChild(el)
  }
  el.textContent = msg
}

// ---------------------------------------------------------------- 状態 ----
interface Opened {
  id: string
  mail: Email
  allowImages: boolean
  attachmentUrls: { name: string; url: string }[]
}

let me = ''
let smtp: SmtpSettings | null = null
let labels: Label[] = []
let labelId = 'INBOX'
let query = ''
let messages: MessageSummary[] = []
let nextPage: string | undefined
let opened: Opened | null = null

const SYSTEM_LABELS: [string, string][] = [
  ['INBOX', '受信トレイ'],
  ['STARRED', 'スター付き'],
  ['SENT', '送信済み'],
  ['DRAFT', '下書き'],
  ['SPAM', '迷惑メール'],
  ['TRASH', 'ゴミ箱'],
]

// ---------------------------------------------------------- ログイン画面 ----
function renderLogin(clientId: string, note = ''): void {
  app.innerHTML = `
    <div class="center">
      <h1>wrap-gmail</h1>
      <p>Google アカウントで Gmail を読み書きし、送信は登録した SMTP サーバーから行う Web メールです。</p>
      ${clientId ? '<button class="primary" data-action="login">Google でサインイン</button>' : '<p class="error">GOOGLE_CLIENT_ID が設定されていません（README を参照）。</p>'}
      ${note ? `<p class="error">${esc(note)}</p>` : ''}
    </div>`
}

// ---------------------------------------------------------- メイン画面 ----
function renderShell(): void {
  app.innerHTML = `
    <div class="layout">
      <nav class="pane side" id="side"></nav>
      <section class="pane" id="list"></section>
      <section class="pane reader" id="reader"></section>
    </div>`
  renderSide()
  renderList()
  renderReader()
}

function renderSide(): void {
  const user = labels.filter((l) => l.type === 'user').sort((a, b) => a.name.localeCompare(b.name))
  const btn = (id: string, name: string) =>
    `<button class="label ${id === labelId ? 'active' : ''}" data-action="label" data-id="${esc(id)}">${esc(name)}</button>`
  document.getElementById('side')!.innerHTML = `
    <h1>wrap-gmail</h1>
    <button class="primary" data-action="compose" style="width:100%;margin-bottom:12px">作成</button>
    ${SYSTEM_LABELS.map(([id, name]) => btn(id, name)).join('')}
    ${user.length ? '<hr>' : ''}
    ${user.map((l) => btn(l.id, l.name)).join('')}
    <hr>
    <button class="label" data-action="settings">SMTP 設定${smtp ? '' : '（未設定）'}</button>
    <button class="label" data-action="logout">サインアウト</button>
    <div class="me">${esc(me)}</div>`
}

function renderList(): void {
  const rows = messages
    .map((m) => {
      const unread = m.labelIds.includes('UNREAD')
      return `<div class="row ${unread ? 'unread' : ''} ${opened?.id === m.id ? 'active' : ''}" data-action="open" data-id="${esc(m.id)}">
        <div class="from">${esc(m.from)}</div>
        <div class="subject">${esc(m.subject || '(件名なし)')}</div>
        <div class="snippet">${esc(m.snippet)}</div>
        <div class="date">${esc(fmtDate(m.date))}</div>
      </div>`
    })
    .join('')
  document.getElementById('list')!.innerHTML = `
    <form class="search" data-form="search"><input name="q" placeholder="検索（Gmail の検索構文）" value="${esc(query)}" /></form>
    ${rows || '<p class="meta" style="padding:12px">メールがありません</p>'}
    ${nextPage ? '<div style="padding:8px"><button data-action="more">さらに読み込む</button></div>' : ''}`
}

// ---------------------------------------------------------- メール表示 ----
function htmlToText(html: string): string {
  return new DOMParser().parseFromString(html, 'text/html').body.textContent ?? ''
}

const textOf = (m: Email): string => m.text ?? (m.html ? htmlToText(m.html) : '')

function bodyDocument(o: Opened): { doc: string; blockedImages: boolean } {
  let html = o.mail.html
  if (!html) {
    return {
      doc: `<!doctype html><meta charset="utf-8"><style>body{font:14px/1.6 system-ui,sans-serif;white-space:pre-wrap;word-wrap:break-word;margin:8px}</style>${esc(o.mail.text ?? '')}`,
      blockedImages: false,
    }
  }
  // cid: の埋め込み画像は data: に置き換える（外部通信を伴わない）
  for (const a of o.mail.attachments) {
    if (!a.contentId) continue
    const cid = a.contentId.replace(/^<|>$/g, '')
    html = html.split(`cid:${cid}`).join(`data:${a.mimeType};base64,${b64(bytesOf(a.content))}`)
  }
  const clean = DOMPurify.sanitize(html, {
    FORBID_TAGS: ['form', 'input', 'button', 'select', 'textarea', 'meta', 'link', 'base', 'iframe', 'object', 'embed'],
    FORBID_ATTR: ['srcset', 'ping'],
  })
  const blockedImages = /(?:src|background)\s*=\s*["']?https?:|url\(\s*["']?https?:/i.test(clean)
  const img = o.allowImages ? 'data: https:' : 'data:'
  const csp = `default-src 'none'; img-src ${img}; style-src 'unsafe-inline'`
  return {
    doc: `<!doctype html><meta charset="utf-8"><meta http-equiv="Content-Security-Policy" content="${csp}"><base target="_blank"><style>body{font:14px/1.5 system-ui,sans-serif;word-wrap:break-word;margin:8px;color:#1f2328}img{max-width:100%;height:auto}</style>${clean}`,
    blockedImages,
  }
}

function renderReader(): void {
  const el = document.getElementById('reader')!
  if (!opened) {
    el.innerHTML = '<p class="meta">メールを選択してください</p>'
    return
  }
  const { mail } = opened
  const { doc, blockedImages } = bodyDocument(opened)
  const who = (a?: { name?: string; address?: string }[]) => (a ?? []).map((x) => (x.name ? `${x.name} <${x.address}>` : x.address)).join(', ')
  const from = mail.from ? (mail.from.name ? `${mail.from.name} <${mail.from.address}>` : mail.from.address) : ''
  el.innerHTML = `
    <h2>${esc(mail.subject || '(件名なし)')}</h2>
    <div class="meta">${esc(from)} → ${esc(who(mail.to))}${mail.cc?.length ? ` / Cc: ${esc(who(mail.cc))}` : ''}<br>${esc(fmtDate(mail.date))}</div>
    <div class="toolbar">
      <button data-action="reply">返信</button>
      <button data-action="reply-all">全員に返信</button>
      <button data-action="archive">アーカイブ</button>
      <button data-action="trash">削除</button>
    </div>
    ${blockedImages && !opened.allowImages ? '<div class="banner">外部画像をブロックしました。 <button data-action="show-images">表示する</button></div>' : ''}
    ${opened.attachmentUrls.length ? `<div class="atts">${opened.attachmentUrls.map((a) => `<a href="${esc(a.url)}" download="${esc(a.name)}">📎 ${esc(a.name)}</a>`).join('')}</div>` : ''}
    <iframe class="body" sandbox="allow-same-origin allow-popups allow-popups-to-escape-sandbox" referrerpolicy="no-referrer"></iframe>`
  // スクリプトは sandbox で動かない。同一オリジンにしているのは高さを測るためだけ
  const frame = el.querySelector('iframe')!
  frame.onload = () => {
    const h = frame.contentDocument?.documentElement.scrollHeight
    if (h) frame.style.height = `${Math.min(h + 16, 20000)}px`
  }
  frame.srcdoc = doc
}

async function openMessage(id: string): Promise<void> {
  const raw = await gmail.getRaw(id)
  const mail = await new PostalMime().parse(raw)
  opened?.attachmentUrls.forEach((a) => URL.revokeObjectURL(a.url))
  opened = {
    id,
    mail,
    allowImages: false,
    attachmentUrls: mail.attachments
      .filter((a) => a.disposition !== 'inline' || !a.contentId)
      .map((a, i) => ({
        name: a.filename || `attachment-${i + 1}`,
        url: URL.createObjectURL(new Blob([bytesOf(a.content) as BlobPart], { type: a.mimeType })),
      })),
  }
  const summary = messages.find((m) => m.id === id)
  if (summary?.labelIds.includes('UNREAD')) {
    summary.labelIds = summary.labelIds.filter((l) => l !== 'UNREAD')
    gmail.modifyLabels(id, [], ['UNREAD']).catch(showError)
  }
  renderList()
  renderReader()
}

// ------------------------------------------------------------ 一覧読込 ----
async function reload(): Promise<void> {
  const r = await gmail.listMessages(labelId, { q: query || undefined })
  messages = r.messages
  nextPage = r.nextPageToken
  opened = null
  renderSide()
  renderList()
  renderReader()
}

async function loadMore(): Promise<void> {
  if (!nextPage) return
  const r = await gmail.listMessages(labelId, { q: query || undefined, pageToken: nextPage })
  messages = messages.concat(r.messages)
  nextPage = r.nextPageToken
  renderList()
}

// ------------------------------------------------------------ 作成・送信 ----
interface Draft {
  to: string
  cc: string
  bcc: string
  subject: string
  body: string
  inReplyTo?: string
  references?: string
  files: { name: string; type: string; content: string; size: number }[]
}

interface Addr {
  name?: string
  email: string
}

function parseAddrs(s: string): Addr[] {
  return s
    .split(/[,;\n]/)
    .map((x) => x.trim())
    .filter(Boolean)
    .map((x) => {
      const m = /^(.*)<([^<>]+)>$/.exec(x)
      return m ? { name: m[1].trim().replace(/^"|"$/g, ''), email: m[2].trim() } : { email: x }
    })
}

const fmtAddr = (a: Addr): string => (a.name ? `"${a.name}" <${a.email}>` : a.email)

function modal(html: string): HTMLElement {
  document.getElementById('modal')?.remove()
  const el = document.createElement('div')
  el.id = 'modal'
  el.className = 'modal'
  el.innerHTML = `<div class="dialog">${html}</div>`
  document.body.appendChild(el)
  return el
}

const closeModal = (): void => document.getElementById('modal')?.remove()

function openCompose(draft: Draft): void {
  if (!smtp) {
    showError(new Error('先に SMTP 設定を登録してください'))
    return openSettings()
  }
  const el = modal(`
    <h3>メール作成</h3>
    <div class="meta">差出人: ${esc(fmtAddr({ name: smtp.fromName, email: smtp.fromEmail }))}</div>
    <label>To</label><input name="to" value="${esc(draft.to)}" />
    <label>Cc</label><input name="cc" value="${esc(draft.cc)}" />
    <label>Bcc</label><input name="bcc" value="${esc(draft.bcc)}" />
    <label>件名</label><input name="subject" value="${esc(draft.subject)}" />
    <label>本文</label><textarea name="body">${esc(draft.body)}</textarea>
    <label>添付ファイル</label><input type="file" name="files" multiple />
    <div class="meta" id="file-list"></div>
    <div class="error" id="compose-error"></div>
    <div class="actions">
      <button data-action="close">キャンセル</button>
      <button class="primary" data-action="send">送信</button>
    </div>`)
  const field = (n: string) => el.querySelector<HTMLInputElement | HTMLTextAreaElement>(`[name=${n}]`)!
  const list = el.querySelector('#file-list')!
  const showFiles = () => (list.textContent = draft.files.map((f) => `${f.name} (${Math.ceil(f.size / 1024)} KB)`).join(' / '))
  showFiles()
  field('files').addEventListener('change', async (ev) => {
    for (const f of Array.from((ev.target as HTMLInputElement).files ?? [])) {
      if (draft.files.reduce((n, x) => n + x.size, 0) + f.size > MAX_ATTACH_BYTES) {
        el.querySelector('#compose-error')!.textContent = '添付ファイルの合計が大きすぎます（18MB まで）'
        break
      }
      draft.files.push({ name: f.name, type: f.type, size: f.size, content: b64(new Uint8Array(await f.arrayBuffer())) })
    }
    ;(ev.target as HTMLInputElement).value = ''
    showFiles()
  })
  el.querySelector('[data-action=send]')!.addEventListener('click', async (ev) => {
    const btn = ev.currentTarget as HTMLButtonElement
    const err = el.querySelector('#compose-error')!
    err.textContent = ''
    btn.disabled = true
    btn.textContent = '送信中…'
    try {
      const copyFailed = await sendMail(
        { ...draft, to: field('to').value, cc: field('cc').value, bcc: field('bcc').value, subject: field('subject').value, body: field('body').value },
        smtp!,
      )
      closeModal()
      if (copyFailed) showError(new Error('送信しました。ただし Gmail の「送信済み」への保存に失敗しました'))
      if (labelId === 'SENT') await reload()
    } catch (e) {
      err.textContent = e instanceof Error ? e.message : String(e)
      btn.disabled = false
      btn.textContent = '送信'
    }
  })
}

/** 戻り値: Gmail の「送信済み」への保存に失敗したか */
async function sendMail(d: Draft, s: SmtpSettings): Promise<boolean> {
  const to = parseAddrs(d.to)
  const cc = parseAddrs(d.cc)
  const bcc = parseAddrs(d.bcc)
  if (to.length + cc.length + bcc.length === 0) throw new Error('宛先を入力してください')
  const messageId = `<${crypto.randomUUID()}@${s.fromEmail.split('@')[1] ?? 'localhost'}>`
  const headers: Record<string, string> = { 'Message-ID': messageId }
  if (d.inReplyTo && MESSAGE_ID_RE.test(d.inReplyTo)) headers['In-Reply-To'] = d.inReplyTo
  const refs = (d.references ?? '').split(/\s+/).filter((r) => MESSAGE_ID_RE.test(r)).slice(-20)
  if (refs.length) headers['References'] = refs.join(' ')

  const res = await fetch('/api/send', {
    method: 'POST',
    headers: { Authorization: `Bearer ${await getToken()}`, 'Content-Type': 'application/json' },
    body: JSON.stringify({
      smtp: {
        host: s.host,
        port: s.port,
        security: s.security,
        ...(s.username ? { username: s.username, password: s.password } : {}),
      },
      email: {
        from: { name: s.fromName, email: s.fromEmail },
        to,
        cc,
        bcc,
        subject: d.subject,
        text: d.body,
        headers,
        attachments: d.files.map((f) => ({ filename: f.name, content: f.content, mimeType: f.type || undefined })),
      },
    }),
  })
  if (!res.ok) {
    const body = (await res.json().catch(() => ({}))) as { error?: string }
    throw new Error(body.error ?? `送信に失敗しました（HTTP ${res.status}）`)
  }
  try {
    await gmail.insertSent(
      buildMime({
        from: fmtAddr({ name: s.fromName, email: s.fromEmail }),
        to: to.map(fmtAddr),
        cc: cc.map(fmtAddr),
        subject: d.subject,
        text: d.body,
        messageId,
        inReplyTo: headers['In-Reply-To'],
        references: headers['References'],
        attachments: d.files.map((f) => ({ filename: f.name, mimeType: f.type, content: f.content })),
      }),
    )
    return false
  } catch (e) {
    console.error(e)
    return true
  }
}

function replyDraft(all: boolean): Draft {
  const m = opened!.mail
  const mine = (smtp?.fromEmail ?? '').toLowerCase()
  const first = m.replyTo?.[0] ?? m.from
  const toList: Addr[] = first?.address ? [{ name: first.name, email: first.address }] : []
  const ccList: Addr[] = []
  if (all) {
    for (const a of [...(m.to ?? []), ...(m.cc ?? [])]) {
      if (!a.address || a.address.toLowerCase() === mine || a.address.toLowerCase() === me.toLowerCase()) continue
      if (toList.some((t) => t.email.toLowerCase() === a.address!.toLowerCase())) continue
      ccList.push({ name: a.name, email: a.address })
    }
  }
  const quote = textOf(m)
    .split('\n')
    .map((l) => `> ${l}`)
    .join('\n')
  const subject = /^re:/i.test(m.subject ?? '') ? m.subject! : `Re: ${m.subject ?? ''}`
  return {
    to: toList.map(fmtAddr).join(', '),
    cc: ccList.map(fmtAddr).join(', '),
    bcc: '',
    subject,
    body: `\n\n${fmtDate(m.date)} ${m.from?.name ?? m.from?.address ?? ''} さんのメール:\n${quote}`,
    inReplyTo: m.messageId,
    references: [m.references, m.messageId].filter(Boolean).join(' '),
    files: [],
  }
}

// ---------------------------------------------------------------- 設定 ----
function openSettings(): void {
  const s: SmtpSettings = smtp ?? { host: '', port: 587, security: 'starttls', username: '', password: '', fromName: '', fromEmail: '' }
  const el = modal(`
    <h3>SMTP 設定</h3>
    <p class="meta">パスワードはこのブラウザ内で暗号化して保存します。送信のたびに Worker 経由で SMTP サーバーへ渡されますが、Worker には保存されません。差出人のドメインは、この SMTP サーバーから送信が許可されている（SPF/DKIM が通る）ものにしてください。</p>
    <div class="grid2">
      <div><label>SMTP ホスト</label><input name="host" value="${esc(s.host)}" placeholder="smtp.example.com" /></div>
      <div><label>ポート / 暗号化</label>
        <select name="mode">
          <option value="587:starttls" ${s.security === 'starttls' && s.port === 587 ? 'selected' : ''}>587 STARTTLS</option>
          <option value="465:tls" ${s.security === 'tls' && s.port === 465 ? 'selected' : ''}>465 SSL/TLS</option>
          <option value="2525:starttls" ${s.port === 2525 ? 'selected' : ''}>2525 STARTTLS</option>
        </select></div>
      <div><label>ユーザー名</label><input name="username" value="${esc(s.username)}" autocomplete="off" /></div>
      <div><label>パスワード</label><input name="password" type="password" value="${esc(s.password)}" autocomplete="off" /></div>
      <div><label>差出人の名前</label><input name="fromName" value="${esc(s.fromName)}" /></div>
      <div><label>差出人のメールアドレス</label><input name="fromEmail" value="${esc(s.fromEmail)}" placeholder="you@example.com" /></div>
    </div>
    <div class="error" id="settings-error"></div>
    <div class="actions">
      <button data-action="clear-settings">削除</button>
      <button data-action="close">閉じる</button>
      <button class="primary" data-action="save-settings">保存</button>
    </div>`)
  el.querySelector('[data-action=save-settings]')!.addEventListener('click', async () => {
    const v = (n: string) => el.querySelector<HTMLInputElement>(`[name=${n}]`)!.value.trim()
    const [port, security] = v('mode').split(':')
    const next: SmtpSettings = {
      host: v('host'),
      port: Number(port),
      security: security as 'tls' | 'starttls',
      username: v('username'),
      password: el.querySelector<HTMLInputElement>('[name=password]')!.value,
      fromName: v('fromName'),
      fromEmail: v('fromEmail'),
    }
    if (!next.host || !/^[^\s@]+@[^\s@]+$/.test(next.fromEmail)) {
      el.querySelector('#settings-error')!.textContent = 'ホストと差出人のメールアドレスは必須です'
      return
    }
    await saveSettings(next)
    smtp = next
    renderSide()
    closeModal()
  })
}

// ------------------------------------------------------ イベント振り分け ----
async function act(action: string, target: HTMLElement): Promise<void> {
  switch (action) {
    case 'login':
      await signIn(true)
      await start()
      break
    case 'logout':
      signOut()
      location.reload()
      break
    case 'label':
      labelId = target.dataset.id!
      await reload()
      break
    case 'open':
      await openMessage(target.dataset.id!)
      break
    case 'more':
      await loadMore()
      break
    case 'compose':
      openCompose({ to: '', cc: '', bcc: '', subject: '', body: '', files: [] })
      break
    case 'reply':
      if (opened) openCompose(replyDraft(false))
      break
    case 'reply-all':
      if (opened) openCompose(replyDraft(true))
      break
    case 'show-images':
      if (opened) {
        opened.allowImages = true
        renderReader()
      }
      break
    case 'archive':
    case 'trash':
      if (!opened) break
      if (action === 'archive') await gmail.modifyLabels(opened.id, [], ['INBOX'])
      else await gmail.trash(opened.id)
      messages = messages.filter((m) => m.id !== opened!.id)
      opened = null
      renderList()
      renderReader()
      break
    case 'settings':
      openSettings()
      break
    case 'clear-settings':
      await clearSettings()
      smtp = null
      renderSide()
      closeModal()
      break
    case 'close':
      closeModal()
      break
  }
}

app.addEventListener('click', (ev) => {
  const t = (ev.target as HTMLElement).closest<HTMLElement>('[data-action]')
  if (t) act(t.dataset.action!, t).catch(showError)
})
document.body.addEventListener('click', (ev) => {
  const t = (ev.target as HTMLElement).closest<HTMLElement>('#modal [data-action=close]')
  if (t) closeModal()
  else if ((ev.target as HTMLElement).id === 'modal') closeModal()
})
app.addEventListener('submit', (ev) => {
  const form = ev.target as HTMLFormElement
  if (form.dataset.form !== 'search') return
  ev.preventDefault()
  query = new FormData(form).get('q')?.toString().trim() ?? ''
  reload().catch(showError)
})

// ------------------------------------------------------------------ 起動 ----
async function start(): Promise<void> {
  const [profile, allLabels, saved] = await Promise.all([gmail.getProfile(), gmail.listLabels(), loadSettings()])
  me = profile.emailAddress
  labels = allLabels
  smtp = saved
  renderShell()
  await reload()
}

async function main(): Promise<void> {
  let clientId = ''
  try {
    clientId = await loadClientId()
  } catch (e) {
    return renderLogin('', e instanceof Error ? e.message : String(e))
  }
  if (!clientId) return renderLogin('')
  if (hasSignedInBefore()) {
    try {
      await signIn(false)
      return await start()
    } catch {
      // 静かな再取得に失敗したらログイン画面へ
    }
  }
  renderLogin(clientId)
}

main().catch(showError)
