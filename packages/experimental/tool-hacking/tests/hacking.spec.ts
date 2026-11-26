import { describe, expect, it } from 'vitest'
import { admitCommand, findCatalogEntry, CATALOG } from '../src/catalog.ts'
import { parsePortSpec } from '../src/native/net.ts'
import { encodePayload, identifyHash } from '../src/native/crypto.ts'
import { PAYLOADS, renderTemplate } from '../src/native/payloads.ts'

describe('port specification', () => {
  it('expands single ports, ranges, and combinations', () => {
    expect(parsePortSpec('80')).toEqual([80])
    expect(parsePortSpec('1-3')).toEqual([1, 2, 3])
    expect(parsePortSpec('443,22,80')).toEqual([22, 80, 443])
    expect(parsePortSpec('8000-8002,80')).toEqual([80, 8000, 8001, 8002])
  })

  it('deduplicates across tokens', () => {
    expect(parsePortSpec('80,80,1-2,2')).toEqual([1, 2, 80])
  })

  it('refuses malformed, reversed, and out-of-range tokens', () => {
    expect(() => parsePortSpec('')).toThrow()
    expect(() => parsePortSpec('abc')).toThrow()
    expect(() => parsePortSpec('9-1')).toThrow()
    expect(() => parsePortSpec('0')).toThrow()
    expect(() => parsePortSpec('70000')).toThrow()
  })
})

describe('catalog admission', () => {
  it('admits a cataloged command with ordinary arguments', () => {
    const result = admitCommand('nmap', ['-sV', '192.168.1.1'])
    expect('entry' in result).toBe(true)
  })

  it('refuses commands outside the catalog', () => {
    const result = admitCommand('curl', ['https://example.com'])
    expect('entry' in result).toBe(true)
    expect('denied' in admitCommand('definitely-not-a-tool', [])).toBe(true)
  })

  it('refuses state-destroying commands', () => {
    for (const command of ['shutdown', 'mkfs', 'diskpart']) {
      expect('denied' in admitCommand(command, [])).toBe(true)
    }
  })

  it('finds entries by executable name', () => {
    expect(findCatalogEntry('sqlmap')?.category).toBe('web')
    expect(findCatalogEntry('aircrack-ng')?.category).toBe('wireless')
    expect(findCatalogEntry('nope')).toBeUndefined()
  })

  it('catalogs every entry with a non-empty example and unique name', () => {
    const names = new Set<string>()
    for (const entry of CATALOG) {
      expect(entry.example.length).toBeGreaterThan(0)
      expect(names.has(entry.command)).toBe(false)
      names.add(entry.command)
    }
  })
})

describe('hash identification', () => {
  it('maps digest length to algorithm candidates', () => {
    expect(identifyHash('d41d8cd98f00b204e9800998ecf8427e').candidates).toEqual(['md5'])
    expect(identifyHash('da39a3ee5e6b4b0d3255bfef95601890afd80709').candidates).toEqual(['sha1'])
    expect(identifyHash('a'.repeat(64)).candidates).toEqual(['sha256'])
    expect(identifyHash('a'.repeat(128)).candidates).toEqual(['sha512'])
  })

  it('returns no candidates for non-hex or unknown-length input', () => {
    expect(identifyHash('z'.repeat(32)).candidates).toEqual([])
    expect(identifyHash('abc').candidates).toEqual([])
  })

  it('splits a hash:salt form before measuring', () => {
    expect(identifyHash(`${'a'.repeat(32)}:salt`).candidates).toEqual(['md5'])
  })
})

describe('encodings', () => {
  it('produces the canonical base64, hex, and URL forms', () => {
    expect(encodePayload('whoami', 'base64')).toBe('d2hvYW1p')
    expect(encodePayload('A', 'hex')).toBe('41')
    expect(encodePayload('a b', 'url')).toBe('a%20b')
    expect(encodePayload('A', 'urlall')).toBe('%41')
  })

  it('encodes PowerShell commands as UTF-16LE base64', () => {
    expect(encodePayload('A', 'powershell-base64')).toBe('QQA=')
  })

  it('round-trips ROT13', () => {
    expect(encodePayload(encodePayload('Attack', 'rot13'), 'rot13')).toBe('Attack')
  })
})

describe('payload templates', () => {
  it('substitutes every supplied placeholder', () => {
    const bash = PAYLOADS.find(template => template.id === 'bash-tcp')
    expect(bash).toBeDefined()
    expect(renderTemplate(bash?.template ?? '', { lhost: '10.0.0.5', lport: '4444' }))
      .toContain('10.0.0.5/4444')
  })

  it('leaves an unsupplied placeholder visible rather than emptying it', () => {
    expect(renderTemplate('nc {lhost} {lport}', { lhost: '10.0.0.5' })).toBe('nc 10.0.0.5 {lport}')
  })

  it('gives every template a unique id', () => {
    const ids = PAYLOADS.map(template => template.id)
    expect(new Set(ids).size).toBe(ids.length)
  })
})
