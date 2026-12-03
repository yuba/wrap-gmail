// 「送信済み」に残す控え用の MIME を組み立てる。実際の配送は Worker（worker-mailer）が別に組み立てて行うので、
// Message-ID などヘッダーだけを揃えている。

export interface MimeAttachment {
  filename: string
  mimeType: string
  /** base64（改行なし） */
  content: string
}

export interface MimeInput {
  from: string
  to: string[]
  cc: string[]
  subject: string
  text: string
  messageId: string
  inReplyTo?: string
  references?: string
  attachments: MimeAttachment[]
}

const enc = new TextEncoder()

function b64(bytes: Uint8Array): string {
  let bin = ''
  for (let i = 0; i < bytes.length; i += 0x8000) bin += String.fromCharCode(...bytes.subarray(i, i + 0x8000))
  return btoa(bin)
}

function wrap76(s: string): string {
  return s.replace(/(.{76})/g, '$1\r\n').replace(/\r\n$/, '')
}

/** RFC 2047 の B エンコード。非 ASCII を含むときだけ。1 語 45 バイトを超えないよう分割 */
export function encodeHeader(value: string): string {
  // eslint-disable-next-line no-control-regex
  if (/^[\x20-\x7e]*$/.test(value)) return value
  const words: string[] = []
  let chunk = ''
  for (const ch of value) {
    if (enc.encode(chunk + ch).length > 45) {
      words.push(chunk)
      chunk = ''
    }
    chunk += ch
  }
  if (chunk) words.push(chunk)
  return words.map((w) => `=?UTF-8?B?${b64(enc.encode(w))}?=`).join('\r\n ')
}

/** 表示名付きアドレス "Name <a@b>" の表示名部分だけを必要に応じてエンコードする */
function encodeAddress(addr: string): string {
  const m = /^\s*(.*?)\s*<([^<>]+)>\s*$/.exec(addr)
  if (!m || !m[1]) return addr.trim()
  const name = m[1].replace(/^"|"$/g, '')
  // 非 ASCII は encoded-word（引用符で囲まない）、ASCII は引用符付き
  // eslint-disable-next-line no-control-regex
  const shown = /^[\x20-\x7e]*$/.test(name) ? `"${name.replace(/["\\]/g, '')}"` : encodeHeader(name)
  return `${shown} <${m[2]}>`
}

export function buildMime(input: MimeInput): Uint8Array {
  const boundary = `=_wrap_${crypto.randomUUID().replace(/-/g, '')}`
  const head: string[] = [
    'MIME-Version: 1.0',
    `Date: ${new Date().toUTCString().replace('GMT', '+0000')}`,
    `Message-ID: ${input.messageId}`,
    `From: ${encodeAddress(input.from)}`,
    `To: ${input.to.map(encodeAddress).join(', ')}`,
  ]
  if (input.cc.length) head.push(`Cc: ${input.cc.map(encodeAddress).join(', ')}`)
  head.push(`Subject: ${encodeHeader(input.subject)}`)
  if (input.inReplyTo) head.push(`In-Reply-To: ${input.inReplyTo}`)
  if (input.references) head.push(`References: ${input.references}`)
  head.push(`Content-Type: multipart/mixed; boundary="${boundary}"`)

  const parts: string[] = [
    `--${boundary}`,
    'Content-Type: text/plain; charset=UTF-8',
    'Content-Transfer-Encoding: base64',
    '',
    wrap76(b64(enc.encode(input.text))),
  ]
  for (const a of input.attachments) {
    const name = encodeHeader(a.filename).replace(/"/g, '')
    parts.push(
      `--${boundary}`,
      `Content-Type: ${a.mimeType || 'application/octet-stream'}; name="${name}"`,
      'Content-Transfer-Encoding: base64',
      `Content-Disposition: attachment; filename="${name}"`,
      '',
      wrap76(a.content),
    )
  }
  parts.push(`--${boundary}--`, '')
  return enc.encode(head.join('\r\n') + '\r\n\r\n' + parts.join('\r\n'))
}
