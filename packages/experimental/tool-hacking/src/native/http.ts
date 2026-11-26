/**
 * Native HTTP surface analysis: one request fingerprint, and a bounded path fuzz
 * against a caller-supplied wordlist.
 *
 * Both helpers use the platform `fetch` with an explicit deadline and a response
 * body cap, because a hung target or a multi-gigabyte body must not stall a turn.
 * @module @deepseek-ai/dsh-tool-hacking/native/http
 */

/** Default per-request deadline in milliseconds. */
export const DEFAULT_HTTP_TIMEOUT_MS = 15_000

/** Default response body cap in bytes. */
export const DEFAULT_MAX_BODY_BYTES = 262_144

/** One probe result. */
export interface ProbeResult {
  /** Final URL after redirects. */
  readonly url: string
  /** HTTP status code. */
  readonly status: number
  /** Reason phrase reported by the server, when any. */
  readonly statusText: string
  /** Response headers as a flat name/value record. */
  readonly headers: Readonly<Record<string, string>>
  /** Document title, when the body is HTML and carries one. */
  readonly title?: string
  /** Server banner, when present. */
  readonly server?: string
  /** Frameworks, languages, and CDNs inferred from headers and body. */
  readonly technologies: readonly string[]
  /** Whether the body exceeded the cap. */
  readonly bodyTruncated: boolean
  /** Wall-clock duration in milliseconds. */
  readonly durationMs: number
}

/** Header or body signals mapped to a technology name. */
const TECHNOLOGY_SIGNALS: readonly { name: string; test: (headers: Record<string, string>, body: string) => boolean }[] = [
  { name: 'php', test: (headers, body) => headers['x-powered-by']?.toLowerCase().includes('php') === true || body.includes('PHPSESSID') },
  { name: 'aspnet', test: headers => headers['x-aspnet-version'] !== undefined || headers['x-powered-by']?.toLowerCase().includes('asp.net') === true },
  { name: 'express', test: headers => headers['x-powered-by']?.toLowerCase().includes('express') === true },
  { name: 'nginx', test: headers => headers.server?.toLowerCase().includes('nginx') === true },
  { name: 'apache', test: headers => headers.server?.toLowerCase().includes('apache') === true },
  { name: 'iis', test: headers => headers.server?.toLowerCase().includes('microsoft-iis') === true },
  { name: 'cloudflare', test: headers => headers['cf-ray'] !== undefined || headers.server?.toLowerCase().includes('cloudflare') === true },
  { name: 'wordpress', test: (_headers, body) => body.includes('/wp-content/') || body.includes('/wp-includes/') },
  { name: 'react', test: (_headers, body) => body.includes('data-reactroot') || body.includes('__NEXT_DATA__') },
  { name: 'nextjs', test: headers => headers['x-nextjs-cache'] !== undefined || headers['x-powered-by']?.toLowerCase() === 'next.js' },
  { name: 'laravel', test: headers => headers['set-cookie']?.toLowerCase().includes('laravel_session') === true },
  { name: 'django', test: headers => headers['set-cookie']?.toLowerCase().includes('csrftoken') === true },
  { name: 'spring', test: headers => headers['x-application-context'] !== undefined },
  { name: 'tomcat', test: headers => headers.server?.toLowerCase().includes('tomcat') === true },
]

/**
 * Read a response body up to a byte cap.
 *
 * @param response - the fetch response whose body to read.
 * @param cap - maximum bytes accepted.
 * @returns the decoded text and whether the cap cut it.
 */
async function readBody(response: Response, cap: number): Promise<{ text: string; truncated: boolean }> {
  const body = response.body
  if (body === null) return { text: '', truncated: false }
  const reader = body.getReader()
  const chunks: Uint8Array[] = []
  let total = 0
  let truncated = false
  for (;;) {
    const { done, value } = await reader.read()
    if (done) break
    if (value === undefined) continue
    const room = cap - total
    if (room <= 0) {
      truncated = true
      await reader.cancel()
      break
    }
    if (value.length > room) {
      chunks.push(value.subarray(0, room))
      total = cap
      truncated = true
      await reader.cancel()
      break
    }
    chunks.push(value)
    total += value.length
  }
  const merged = new Uint8Array(total)
  let offset = 0
  for (const chunk of chunks) {
    merged.set(chunk, offset)
    offset += chunk.length
  }
  return { text: new TextDecoder('utf-8', { fatal: false }).decode(merged), truncated }
}

/**
 * Flatten response headers into a lower-cased record.
 *
 * @param headers - the response header list.
 * @returns header values keyed by lower-cased name.
 */
function flatHeaders(headers: Headers): Record<string, string> {
  const flat: Record<string, string> = {}
  for (const [name, value] of headers.entries()) flat[name.toLowerCase()] = value
  return flat
}

/**
 * Fingerprint one URL.
 *
 * @param url - absolute http or https URL.
 * @param options - deadline, body cap, and caller cancellation.
 * @returns the probe result; redirects are followed by the platform fetcher.
 */
export async function probeUrl(
  url: string,
  options: { timeoutMs?: number | undefined; maxBodyBytes?: number | undefined; signal?: AbortSignal | undefined },
): Promise<ProbeResult> {
  const timeoutMs = Math.max(1_000, options.timeoutMs ?? DEFAULT_HTTP_TIMEOUT_MS)
  const cap = Math.max(1_024, options.maxBodyBytes ?? DEFAULT_MAX_BODY_BYTES)
  const startedAt = Date.now()
  const signals = [AbortSignal.timeout(timeoutMs)]
  if (options.signal !== undefined) signals.push(options.signal)
  const response = await fetch(url, {
    redirect: 'follow',
    signal: AbortSignal.any(signals),
    headers: { 'user-agent': 'Mozilla/5.0 (compatible; dsh-tool-hacking/1.0)' },
  })
  const { text, truncated } = await readBody(response, cap)
  const headers = flatHeaders(response.headers)
  const title = /<title[^>]*>([^<]{1,300})<\/title>/iu.exec(text)?.[1]?.trim()
  const technologies = TECHNOLOGY_SIGNALS
    .filter(signal => signal.test(headers, text))
    .map(signal => signal.name)
  return {
    url: response.url,
    status: response.status,
    statusText: response.statusText,
    headers,
    ...title === undefined || title.length === 0 ? {} : { title },
    ...headers.server === undefined ? {} : { server: headers.server },
    technologies,
    bodyTruncated: truncated,
    durationMs: Date.now() - startedAt,
  }
}

/** One fuzzed path result. */
export interface FuzzHit {
  /** Requested path. */
  readonly path: string
  /** HTTP status code. */
  readonly status: number
  /** Response body length in bytes. */
  readonly length: number
  /** Redirect target when the status is a 3xx. */
  readonly location?: string
}

/**
 * Request each wordlist entry under a base URL and report the non-404 answers.
 *
 * Round-robin concurrency keeps the request count bounded by `concurrency`
 * regardless of wordlist size, and every entry observes the caller's signal.
 *
 * @param baseUrl - absolute base URL ending in a slash.
 * @param words - wordlist entries; paths are appended verbatim.
 * @param options - concurrency, deadline, and cancellation.
 * @returns hits in wordlist order, excluding 404 and network failures.
 */
export async function fuzzPaths(
  baseUrl: string,
  words: readonly string[],
  options: { concurrency?: number | undefined; timeoutMs?: number | undefined; signal?: AbortSignal | undefined },
): Promise<FuzzHit[]> {
  const concurrency = Math.max(1, Math.min(options.concurrency ?? 16, 64))
  const timeoutMs = Math.max(1_000, options.timeoutMs ?? DEFAULT_HTTP_TIMEOUT_MS)
  const hits: FuzzHit[] = []
  const position = new Map<string, number>()
  words.forEach((word, index) => { position.set(word, index) })
  let cursor = 0

  const worker = async (): Promise<void> => {
    for (;;) {
      const index = cursor++
      if (index >= words.length || options.signal?.aborted === true) return
      const word = words[index] as string
      const url = `${baseUrl}${word.replace(/^\/+/u, '')}`
      const signals = [AbortSignal.timeout(timeoutMs)]
      if (options.signal !== undefined) signals.push(options.signal)
      try {
        const response = await fetch(url, {
          redirect: 'manual',
          signal: AbortSignal.any(signals),
          headers: { 'user-agent': 'Mozilla/5.0 (compatible; dsh-tool-hacking/1.0)' },
        })
        const body = await readBody(response, 4_096)
        await response.body?.cancel().catch(() => undefined)
        if (response.status === 404) continue
        const location = response.headers.get('location')
        hits.push({
          path: word,
          status: response.status,
          length: body.text.length,
          ...location === null ? {} : { location },
        })
      } catch {
        // A refused or timed-out probe is not a finding; the scan continues.
        continue
      }
    }
  }

  await Promise.all(Array.from({ length: Math.min(concurrency, words.length) }, worker))
  return hits.sort((left, right) => (position.get(left.path) ?? 0) - (position.get(right.path) ?? 0))
}
