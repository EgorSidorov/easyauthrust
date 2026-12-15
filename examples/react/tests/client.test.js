import test from 'node:test'
import assert from 'node:assert/strict'
import { EasyAuth } from '../src/client.js'

function mock(t, handler) {
  const calls = []
  t.mock.method(globalThis, 'fetch', async (path, options) => {
    calls.push({ path, ...options })
    return handler(path, options, calls.length)
  })
  return calls
}

test('cookie credentials and CSRF stay on same-origin requests', async (t) => {
  const client = new EasyAuth()
  const calls = mock(t, () => new Response('{}', { headers: { 'X-EasyAuth-CSRF': 'example' } }))
  await client.login('sample', 'synthetic')
  await client.save({ nickName: 'Sample' })
  await client.api('/api/notes', { method: 'POST' })
  assert.equal(calls[0].credentials, 'same-origin')
  assert.equal(calls[1].headers.get('X-EasyAuth-CSRF'), 'example')
  assert.equal(calls[2].headers.get('X-EasyAuth-Request'), '1')
  assert.throws(() => new EasyAuth('//other.test'))
  await assert.rejects(client.api('https://other.example.test/api/'))
  await assert.rejects(client.api('/api/../internal/health'))
  assert.equal(calls.length, 3)
})

test('coalesces expired reads, retries once, and accepts an empty refresh body', async (t) => {
  const client = new EasyAuth()
  const calls = mock(t, (path, opts, count) =>
    count <= 2
      ? new Response('', { status: 401 })
      : path.endsWith('refresh_token')
        ? new Response(null, { status: 204 })
        : new Response('{"nickName":"Sample"}'),
  )
  const results = await Promise.all([client.profile(), client.profile()])
  assert.equal(results[1].nickName, 'Sample')
  assert.equal(calls.filter((c) => c.path.endsWith('refresh_token')).length, 1)
})

test('does not retry rejected credentials or replay writes to the app', async (t) => {
  const client = new EasyAuth()
  const calls = mock(t, () => new Response('', { status: 401 }))
  await assert.rejects(client.login('sample', 'invalid'), { status: 401 })
  await client.api('/api/notes', { method: 'POST' })
  assert.equal(calls.length, 2)
})
