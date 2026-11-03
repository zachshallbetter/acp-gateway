import test from 'node:test'
import assert from 'node:assert/strict'
import {ApiResponseError, readJsonResponse} from './http.js'

test('empty API response produces a useful status-aware error', async () => {
  await assert.rejects(
    readJsonResponse(new Response('', {status: 502, headers: {'content-type': 'application/json'}})),
    error => error instanceof ApiResponseError && error.kind === 'empty'
      && error.message.includes('HTTP 502') && error.message.includes('API deployment'),
  )
})

test('HTML response is identified as non-JSON instead of leaking JSON.parse details', async () => {
  await assert.rejects(
    readJsonResponse(new Response('<html>upstream error</html>', {
      status: 502, headers: {'content-type': 'text/html'},
    })),
    error => error.kind === 'invalid-json' && error.message.includes('non-JSON response'),
  )
})

test('malformed JSON response is reported with its HTTP status', async () => {
  await assert.rejects(
    readJsonResponse(new Response('{"error":', {
      status: 503, headers: {'content-type': 'application/json'},
    })),
    error => error.kind === 'invalid-json' && error.message.includes('malformed JSON')
      && error.message.includes('HTTP 503'),
  )
})

test('valid API error uses the server detail', async () => {
  await assert.rejects(
    readJsonResponse(new Response('{"detail":"The policy registry is unavailable."}', {
      status: 503, headers: {'content-type': 'application/json'},
    })),
    error => error.kind === 'api-error' && error.message === 'The policy registry is unavailable.',
  )
})

test('valid JSON object is returned', async () => {
  assert.deepEqual(await readJsonResponse(new Response('{"status":"ready"}', {
    status: 200, headers: {'content-type': 'application/json'},
  })), {status: 'ready'})
})

test('oversized response is rejected before JSON parsing', async () => {
  const size = 1_048_577
  const body = new ReadableStream({
    start(controller) {
      controller.enqueue(new Uint8Array(size))
      controller.close()
    },
  })
  await assert.rejects(
    readJsonResponse(new Response(body, {status: 200, headers: {'content-type': 'application/json'}})),
    error => error instanceof ApiResponseError && error.kind === 'too-large',
  )
})
