export class ApiResponseError extends Error {
  constructor(message, status, kind) {
    super(message)
    this.name = 'ApiResponseError'
    this.status = status
    this.kind = kind
  }
}

const MAX_API_RESPONSE_BYTES = 1_048_576

async function readBoundedText(response) {
  const declared = Number(response.headers.get('content-length'))
  if (Number.isFinite(declared) && declared > MAX_API_RESPONSE_BYTES) {
    throw new ApiResponseError(`ACP response exceeds the ${MAX_API_RESPONSE_BYTES} byte limit.`, response.status, 'too-large')
  }
  if (!response.body) return ''
  const reader = response.body.getReader()
  const chunks = []
  let length = 0
  try {
    while (true) {
      const {done, value} = await reader.read()
      if (done) break
      length += value.byteLength
      if (length > MAX_API_RESPONSE_BYTES) {
        await reader.cancel()
        throw new ApiResponseError(`ACP response exceeds the ${MAX_API_RESPONSE_BYTES} byte limit.`, response.status, 'too-large')
      }
      chunks.push(value)
    }
  } finally {
    reader.releaseLock()
  }
  const bytes = new Uint8Array(length)
  let offset = 0
  for (const chunk of chunks) {
    bytes.set(chunk, offset)
    offset += chunk.byteLength
  }
  try {
    return new TextDecoder('utf-8', {fatal: true}).decode(bytes)
  } catch {
    throw new ApiResponseError(`ACP returned invalid UTF-8 (HTTP ${response.status}).`, response.status, 'invalid-encoding')
  }
}

export async function readJsonResponse(response) {
  const contentType = response.headers.get('content-type') || ''
  const text = await readBoundedText(response)
  if (!text.trim()) {
    throw new ApiResponseError(
      `ACP returned an empty response (HTTP ${response.status}). Check that the API deployment is healthy.`,
      response.status,
      'empty',
    )
  }

  let body
  try {
    body = JSON.parse(text)
  } catch {
    const format = contentType.toLowerCase().includes('json') ? 'malformed JSON' : 'a non-JSON response'
    throw new ApiResponseError(
      `ACP returned ${format} (HTTP ${response.status}). Check the API route and deployment logs.`,
      response.status,
      'invalid-json',
    )
  }

  if (!response.ok) {
    const reason = typeof body.detail === 'string' ? body.detail
      : typeof body.remedy === 'string' ? body.remedy
        : typeof body.error === 'string' ? body.error
          : `ACP returned HTTP ${response.status}`
    throw new ApiResponseError(reason, response.status, 'api-error')
  }
  if (body === null || typeof body !== 'object' || Array.isArray(body)) {
    throw new ApiResponseError(
      `ACP returned an invalid JSON response (HTTP ${response.status}).`,
      response.status,
      'invalid-shape',
    )
  }
  return body
}

export async function apiFetch(path, init) {
  const response = await fetch(path, {
    credentials: 'same-origin',
    headers: {Accept: 'application/json', ...init?.headers},
    ...init,
  })
  return readJsonResponse(response)
}
