/**
 * Native hashing and encoding helpers: identify a digest by shape, crack one
 * against a wordlist, and transform payloads between the encodings an exploit
 * routinely needs.
 * @module @deepseek-ai/dsh-tool-hacking/native/crypto
 */

import { createHash, timingSafeEqual } from 'node:crypto'
import { readFile } from 'node:fs/promises'
import { gzipSync } from 'node:zlib'

/** A digest algorithm this package can compute and compare. */
export type HashAlgorithm = 'md5' | 'sha1' | 'sha256' | 'sha512'

/** Algorithms in the order identification prefers for equal-length candidates. */
const ALGORITHMS: readonly HashAlgorithm[] = ['md5', 'sha1', 'sha256', 'sha512']

/**
 * Identify plausible algorithms for a digest string.
 *
 * Length alone cannot separate every format, so the answer is a candidate list
 * ordered from most to least likely; a caller that needs certainty must crack it.
 *
 * @param digest - hexadecimal digest, with or without a `hash:salt` split.
 * @returns candidate algorithms and the digest length.
 */
export function identifyHash(digest: string): { length: number; candidates: readonly HashAlgorithm[] } {
  const value = digest.split(':', 1)[0] ?? ''
  const length = value.length
  // A non-hex string of the right length is not one of these digests.
  if (!/^[0-9a-f]+$/iu.test(value)) return { length, candidates: [] }
  const byLength: Record<number, readonly HashAlgorithm[]> = {
    32: ['md5'],
    40: ['sha1'],
    64: ['sha256'],
    128: ['sha512'],
  }
  const candidates = (byLength[length] ?? []).filter(candidate => ALGORITHMS.includes(candidate))
  return { length, candidates }
}

/**
 * Compute one digest.
 *
 * @param algorithm - digest algorithm.
 * @param value - input bytes interpreted as UTF-8.
 * @returns lower-case hexadecimal digest.
 */
function hashOf(algorithm: HashAlgorithm, value: string): string {
  return createHash(algorithm).update(value, 'utf8').digest('hex')
}

/**
 * Compare two hexadecimal digests without leaking a mismatch position.
 *
 * @param left - computed digest.
 * @param right - candidate digest.
 * @returns true when the digests are byte-identical.
 */
function digestEquals(left: string, right: string): boolean {
  const leftBytes = Buffer.from(left, 'hex')
  const rightBytes = Buffer.from(right, 'hex')
  if (leftBytes.length !== rightBytes.length) return false
  return timingSafeEqual(leftBytes, rightBytes)
}

/** Outcome of one dictionary attack. */
export interface CrackResult {
  /** Digest algorithm used. */
  readonly algorithm: HashAlgorithm
  /** The recovered plaintext, when found. */
  readonly plaintext?: string
  /** How many candidates were tested. */
  readonly attempts: number
  /** True when the wordlist ran out before a match. */
  readonly exhausted: boolean
  /** Wall-clock duration in milliseconds. */
  readonly durationMs: number
}

/**
 * Load candidate words from an inline list plus an optional file.
 *
 * A wordlist file is read whole and split on newlines; blank lines are dropped.
 *
 * @param words - inline candidates.
 * @param wordlistPath - optional path to a newline-delimited wordlist.
 * @returns deduplicated candidates in first-seen order.
 */
async function loadCandidates(words: readonly string[], wordlistPath?: string): Promise<string[]> {
  const collected = [...words]
  if (wordlistPath !== undefined && wordlistPath.length > 0) {
    const content = await readFile(wordlistPath, 'utf8')
    for (const line of content.split(/\r?\n/u)) collected.push(line)
  }
  return [...new Set(collected.filter(word => word.length > 0))]
}

/**
 * Run a dictionary attack against one digest.
 *
 * @param target - hexadecimal digest to match.
 * @param options - algorithm, inline words, optional wordlist path, and cancellation.
 * @returns the recovered plaintext when a candidate matches.
 */
export async function crackHash(
  target: string,
  options: {
    algorithm: HashAlgorithm
    words?: readonly string[]
    wordlistPath?: string | undefined
    signal?: AbortSignal
  },
): Promise<CrackResult> {
  const startedAt = Date.now()
  const candidates = await loadCandidates(options.words ?? [], options.wordlistPath)
  const expected = target.trim().toLowerCase()
  let attempts = 0
  for (const candidate of candidates) {
    if (options.signal?.aborted === true) {
      return { algorithm: options.algorithm, attempts, exhausted: false, durationMs: Date.now() - startedAt }
    }
    attempts++
    if (digestEquals(hashOf(options.algorithm, candidate), expected)) {
      return { algorithm: options.algorithm, plaintext: candidate, attempts, exhausted: false, durationMs: Date.now() - startedAt }
    }
  }
  return { algorithm: options.algorithm, attempts, exhausted: true, durationMs: Date.now() - startedAt }
}

/** A supported payload transform. */
export type Encoding = 'base64' | 'base64url' | 'hex' | 'url' | 'urlall' | 'rot13' | 'gzip-base64' | 'powershell-base64'

/**
 * Apply one transform.
 *
 * @param input - source text.
 * @param encoding - requested transform.
 * @returns transformed text.
 */
export function encodePayload(input: string, encoding: Encoding): string {
  switch (encoding) {
    case 'base64':
      return Buffer.from(input, 'utf8').toString('base64')
    case 'base64url':
      return Buffer.from(input, 'utf8').toString('base64url')
    case 'hex':
      return Buffer.from(input, 'utf8').toString('hex')
    case 'url':
      return encodeURIComponent(input)
    case 'urlall':
      return [...Buffer.from(input, 'utf8')]
        .map(byte => `%${byte.toString(16).padStart(2, '0').toUpperCase()}`)
        .join('')
    case 'rot13':
      return input.replace(/[a-z]/giu, (character) => {
        const base = character <= 'Z' ? 65 : 97
        return String.fromCharCode(((character.charCodeAt(0) - base + 13) % 26) + base)
      })
    case 'gzip-base64':
      return gzipSync(Buffer.from(input, 'utf8')).toString('base64')
    case 'powershell-base64':
      // PowerShell's -EncodedCommand expects UTF-16LE bytes, not UTF-8.
      return Buffer.from(input, 'utf16le').toString('base64')
    default:
      return assertNever(encoding)
  }
}

/**
 * Exhaustive check for the encoding union.
 *
 * @param value - the unreachable value.
 * @returns never; throws.
 */
function assertNever(value: never): never {
  throw new Error(`unsupported encoding: ${String(value)}`)
}
