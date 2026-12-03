import assert from 'node:assert/strict'
import { test } from 'node:test'
import { ValidationError, validateHost, validateSendRequest } from '../src/validate.ts'

const base = () => ({
  smtp: { host: 'smtp.example.com', port: 587, security: 'starttls', username: 'u', password: 'p' },
  email: { from: { email: 'me@example.com' }, to: [{ email: 'you@example.org' }], subject: 'hi', text: 'body' },
})

test('正常なリクエストを受け付ける', () => {
  const r = validateSendRequest(base())
  assert.equal(r.smtp.host, 'smtp.example.com')
  assert.equal(r.email.to[0].email, 'you@example.org')
})

test('SMTP の接続先に IP・内部名・不正ポートを許さない', () => {
  for (const host of ['127.0.0.1', '10.0.0.1', '[::1]', 'localhost', 'db.internal', 'foo.local', 'nodots', 'a b.example.com']) {
    assert.throws(() => validateHost(host), ValidationError, host)
  }
  const r = base()
  r.smtp.port = 25
  assert.throws(() => validateSendRequest(r), ValidationError)
  const p = base()
  ;(p.smtp as { security: string }).security = 'none'
  assert.throws(() => validateSendRequest(p), ValidationError)
})

test('件名・宛先・ヘッダーへの CRLF 注入を拒否する', () => {
  const a = base()
  a.email.subject = 'hi\r\nBcc: evil@example.com'
  assert.throws(() => validateSendRequest(a), ValidationError)

  const b = base()
  b.email.to = [{ email: 'you@example.org\r\nBcc: evil@example.com' }]
  assert.throws(() => validateSendRequest(b), ValidationError)

  const c = base() as ReturnType<typeof base> & { email: { headers?: unknown } }
  c.email.headers = { 'Message-ID': '<a@b.c>\r\nBcc: evil@example.com' }
  assert.throws(() => validateSendRequest(c), ValidationError)

  const d = base() as ReturnType<typeof base> & { email: { headers?: unknown } }
  d.email.headers = { Bcc: 'evil@example.com' }
  assert.throws(() => validateSendRequest(d), ValidationError)
})

test('表示名の引用符・制御文字は除去する', () => {
  const r = base()
  r.email.from = { email: 'me@example.com', name: 'A"B\r\n<C>' } as never
  assert.equal(validateSendRequest(r).email.from.name, 'ABC')
})

test('宛先なし・多すぎる宛先・不正な添付を拒否する', () => {
  const none = base()
  none.email.to = []
  assert.throws(() => validateSendRequest(none), ValidationError)

  const many = base()
  many.email.to = Array.from({ length: 51 }, (_, i) => ({ email: `u${i}@example.org` }))
  assert.throws(() => validateSendRequest(many), ValidationError)

  const att = base() as ReturnType<typeof base> & { email: { attachments?: unknown } }
  att.email.attachments = [{ filename: 'a"b.txt', content: 'aGk=' }]
  assert.throws(() => validateSendRequest(att), ValidationError)
  att.email.attachments = [{ filename: 'a.txt', content: 'not base64!' }]
  assert.throws(() => validateSendRequest(att), ValidationError)
  att.email.attachments = [{ filename: 'a.txt', content: 'aGk=' }]
  assert.equal(validateSendRequest(att).email.attachments.length, 1)
})
