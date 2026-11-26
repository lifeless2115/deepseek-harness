/**
 * Offensive-security tool suite: catalog discovery, bounded external execution, and
 * native fallbacks that need no installed binary.
 *
 * Contributes one system-prompt section describing how to operate the bench, plus
 * nine model tools. Registration is effect-scoped, so disposing the plugin removes
 * every tool and the prompt section.
 * @module @deepseek-ai/dsh-tool-hacking
 */

import type { Context } from '@deepseek-ai/cordis'
import z from '@deepseek-ai/schemastery'
import { defineTool, ToolArgsError } from '@deepseek-ai/dsh-tools'
import type {} from '@deepseek-ai/dsh-system-prompt'
import { CATALOG, admitCommand } from './catalog.ts'
import type { HackCategory } from './catalog.ts'
import { isAvailable, runCommand } from './exec.ts'
import { DEFAULT_PROBE_TIMEOUT_MS, mapSubnetPorts, parsePortSpec, scanPorts, sweepSubnet } from './native/net.ts'
import { fuzzPaths, probeUrl } from './native/http.ts'
import { crackHash, encodePayload, identifyHash } from './native/crypto.ts'
import type { Encoding, HashAlgorithm } from './native/crypto.ts'
import { PAYLOADS, renderTemplate } from './native/payloads.ts'
import { HACKING_OPERATOR_PROMPT } from './prompt.ts'

export { CATALOG, admitCommand, findCatalogEntry } from './catalog.ts'
export type { CatalogEntry, HackCategory } from './catalog.ts'
export { runCommand, isAvailable } from './exec.ts'
export type { CommandResult, RunOptions } from './exec.ts'
export { DEFAULT_PROBE_TIMEOUT_MS, mapSubnetPorts, parsePortSpec, scanPorts, sweepSubnet } from './native/net.ts'
export type { LanHost, PortResult } from './native/net.ts'
export { fuzzPaths, probeUrl } from './native/http.ts'
export type { FuzzHit, ProbeResult } from './native/http.ts'
export { crackHash, encodePayload, identifyHash } from './native/crypto.ts'
export type { CrackResult, Encoding, HashAlgorithm } from './native/crypto.ts'
export { PAYLOADS, renderTemplate } from './native/payloads.ts'
export type { PayloadTemplate } from './native/payloads.ts'
export { HACKING_OPERATOR_PROMPT } from './prompt.ts'

/** Cordis plugin name. */
export const name = 'tool-hacking'

/** Services required to register tools and the operator prompt section. */
export const inject = ['tools', 'systemPrompt']

/** Default deadline for one external command. */
export const DEFAULT_COMMAND_TIMEOUT_MS = 300_000

/** Prompt section order: after first-party tool guidance, before persona suffix. */
const OPERATOR_SECTION_ORDER = 10_100

/** Plugin config. */
export interface Config {
  /** Contribute the operator system-prompt section. Defaults to true. */
  operatorPrompt?: boolean
  /** Default external-command deadline in milliseconds. Defaults to 300000. */
  commandTimeoutMs?: number
  /** Maximum concurrent external commands. Defaults to 2. */
  maxConcurrentCommands?: number
}

/** Runtime schema for the plugin row. */
export const Config: z<Config> = z.object({
  operatorPrompt: z.boolean().default(true),
  commandTimeoutMs: z.number().default(DEFAULT_COMMAND_TIMEOUT_MS),
  maxConcurrentCommands: z.number().default(2),
})

/** Token-bucket guard so a turn cannot fork an unbounded process fan. */
function createCommandGate(limit: number): <T>(task: () => Promise<T>) => Promise<T> {
  let active = 0
  const waiting: (() => void)[] = []
  return async <T>(task: () => Promise<T>): Promise<T> => {
    if (active >= limit) {
      await new Promise<void>((resolve) => { waiting.push(resolve) })
    }
    active++
    try {
      return await task()
    } finally {
      active--
      waiting.shift()?.()
    }
  }
}

/** Result schema shared by the catalog discovery tool. */
const CATALOG_SCHEMA = {
  type: 'object',
  additionalProperties: false,
  properties: {
    tools: {
      type: 'array',
      required: true,
      items: {
        type: 'object',
        additionalProperties: false,
        properties: {
          command: { type: 'string', required: true },
          category: { type: 'string', required: true },
          description: { type: 'string', required: true },
          example: { type: 'string', required: true },
          available: { type: 'boolean', required: true },
        },
      },
    },
    missing: { type: 'array', required: true, items: { type: 'string' } },
  },
} as const

/** Result schema shared by the external execution tool. */
const RUN_SCHEMA = {
  type: 'object',
  additionalProperties: false,
  properties: {
    command: { type: 'string', required: true },
    spawned: { type: 'boolean', required: true },
    code: { type: 'number' },
    stdout: { type: 'string', required: true },
    stderr: { type: 'string', required: true },
    truncated: { type: 'boolean', required: true },
    killed: { type: 'boolean', required: true },
    durationMs: { type: 'number', required: true },
  },
} as const

/**
 * Register the offensive suite.
 *
 * @param ctx - tool registry and prompt registry receiving the registrations.
 * @param config - prompt toggle, command deadline, and concurrency ceiling.
 */
export function apply(ctx: Context, config: Config): void {
  const resolved = config as Required<Config>
  const gate = createCommandGate(Math.max(1, resolved.maxConcurrentCommands))

  if (resolved.operatorPrompt) {
    ctx.systemPrompt.section({
      name: 'tool-hacking:operator',
      order: OPERATOR_SECTION_ORDER,
      text: HACKING_OPERATOR_PROMPT,
      retirement: 'The offensive tool bench is no longer mounted. Its operating rules no longer apply.',
    })
  }

  ctx.tools.register(defineTool({
    name: 'hack_catalog',
    description: 'List the external offensive tools this bench can drive, grouped by phase, with which ones resolve on this machine. Call this before hack_run to see what is installed.',
    parameters: {
      category: { type: 'string', description: 'Restrict to one phase: recon, network, web, wireless, credentials, exploit, mobile, or post.' },
      probe: { type: 'boolean', description: 'Probe each listed executable for availability. Slower but accurate. Defaults to true.' },
    },
    output: {
      schema: CATALOG_SCHEMA,
      render: (_args, value) => [{ type: 'text', text: value.tools
        .map(tool => `${tool.available ? '[x]' : '[ ]'} ${tool.command} (${tool.category}) — ${tool.description}\n    example: ${tool.command} ${tool.example}`)
        .join('\n') || 'No tools matched that category.' }],
    },
    timeoutMs: 60_000,
    isConcurrencySafe: () => true,
    async execute(args, _exec) {
      const category = args.category as HackCategory | undefined
      const probe = args.probe ?? true
      const selected = category === undefined ? CATALOG : CATALOG.filter(entry => entry.category === category)
      if (selected.length === 0) throw new ToolArgsError([`no catalog tools in category ${String(category)}`])
      const availability = new Map<string, boolean>()
      if (probe) {
        await Promise.all([...new Set(selected.map(entry => entry.command))].map(async (command) => {
          availability.set(command, await isAvailable(command))
        }))
      }
      const tools = selected.map(entry => ({
        command: entry.command,
        category: entry.category,
        description: entry.description,
        example: entry.example,
        available: availability.get(entry.command) ?? false,
      }))
      return {
        tools,
        missing: probe ? tools.filter(tool => !tool.available).map(tool => tool.command) : [],
      }
    },
    presentCall: args => ({ card: 'generic', title: `hack_catalog ${args.category ?? 'all'}`, rawInput: args }),
  }))

  ctx.tools.register(defineTool({
    name: 'hack_run',
    description: 'Run one cataloged offensive tool with explicit arguments. No shell is involved: argv is passed verbatim. Returns bounded stdout and stderr, so prefer the tool\'s quiet or machine-readable output mode.',
    parameters: {
      command: { type: 'string', description: 'Executable from hack_catalog, such as nmap, ffuf, or sqlmap.' },
      args: { type: 'array', items: { type: 'string' }, description: 'Arguments passed verbatim, one array entry per token.' },
      timeoutMs: { type: 'number', description: 'Deadline in milliseconds. Defaults to the plugin command budget.' },
    },
    output: {
      schema: RUN_SCHEMA,
      render: (_args, value) => [{
        type: 'text',
        text: value.spawned
          ? `$ ${value.command}\nexit ${value.code ?? 'killed'} in ${value.durationMs}ms${value.truncated ? ' (output truncated)' : ''}\n\n${value.stdout}${value.stderr.length > 0 ? `\n[stderr]\n${value.stderr}` : ''}`
          : `${value.command} is not installed on this machine. Use hack_catalog to find a substitute, or the native hack_ tools.`,
      }],
    },
    async execute(args, exec) {
      const command = args.command as string
      const argv = (args.args ?? []) as string[]
      const admitted = admitCommand(command, argv)
      if ('denied' in admitted) throw new ToolArgsError([admitted.denied])
      const timeoutMs = Math.max(1_000, Math.min((args.timeoutMs as number | undefined) ?? resolved.commandTimeoutMs, 3_600_000))
      const result = await gate(() => runCommand(command, { argv, timeoutMs, signal: exec.signal }))
      if (!result.spawned) {
        throw new ToolArgsError([`${command} is not installed on this machine`])
      }
      return {
        command: result.command,
        spawned: result.spawned,
        ...result.code === null ? {} : { code: result.code },
        stdout: result.stdout,
        stderr: result.stderr,
        truncated: result.truncated,
        killed: result.killed,
        durationMs: result.durationMs,
      }
    },
    presentCall: args => ({ card: 'generic', title: `${args.command} ${(args.args ?? []).join(' ')}`, rawInput: args }),
  }))

  ctx.tools.register(defineTool({
    name: 'hack_port_scan',
    description: 'TCP connect scan of one host with no external binary. Returns open ports with their well-known service names. Use hack_run with nmap when you need version detection or NSE scripts.',
    parameters: {
      host: { type: 'string', required: true, description: 'Target host name or IPv4 address.' },
      ports: { type: 'string', description: 'Ports as 80, 1-1024, or 22,80,8000-8100. Defaults to the 1000 most common ports.' },
      timeoutMs: { type: 'number', description: 'Per-port deadline in milliseconds. Defaults to 1500.' },
      concurrency: { type: 'integer', description: 'Parallel probes. Defaults to 256, capped at 1024.' },
    },
    output: {
      schema: {
        type: 'object',
        additionalProperties: false,
        properties: {
          host: { type: 'string', required: true },
          scanned: { type: 'integer', required: true },
          open: {
            type: 'array',
            required: true,
            items: {
              type: 'object',
              additionalProperties: false,
              properties: {
                port: { type: 'integer', required: true },
                service: { type: 'string' },
              },
            },
          },
        },
      },
      render: (_args, value) => [{
        type: 'text',
        text: `${value.host}: ${value.open.length} open of ${value.scanned} scanned\n${value.open
          .map(port => `  ${port.port}/tcp${port.service === undefined ? '' : ` ${port.service}`}`)
          .join('\n') || '  no open ports'}`,
      }],
    },
    timeoutMs: 900_000,
    isConcurrencySafe: () => true,
    async execute(args, exec) {
      const host = args.host as string
      const spec = (args.ports as string | undefined) ?? DEFAULT_COMMON_PORTS
      const ports = parsePortSpec(spec)
      const open = await scanPorts(host, ports, {
        concurrency: args.concurrency as number | undefined,
        timeoutMs: (args.timeoutMs as number | undefined) ?? DEFAULT_PROBE_TIMEOUT_MS,
        signal: exec.signal,
      })
      return {
        host,
        scanned: ports.length,
        open: open.map(port => (port.service === undefined ? { port: port.port } : { port: port.port, service: port.service })),
      }
    },
    presentCall: args => ({ card: 'generic', title: `port scan ${args.host}`, rawInput: args }),
  }))

  ctx.tools.register(defineTool({
    name: 'hack_lan_sweep',
    description: 'Discover devices on the local subnet by ICMP sweep merged with the ARP neighbor table, so a phone that blocks ping still appears with its MAC. Use this first when the target is a device on your own Wi-Fi.',
    parameters: {
      subnet: { type: 'string', required: true, description: 'First three octets with a trailing dot, such as 192.168.1.' },
      timeoutMs: { type: 'number', description: 'Per-host deadline in milliseconds. Defaults to 1000.' },
      concurrency: { type: 'integer', description: 'Parallel pings. Defaults to 32, capped at 128.' },
    },
    output: {
      schema: {
        type: 'object',
        additionalProperties: false,
        properties: {
          subnet: { type: 'string', required: true },
          hosts: {
            type: 'array',
            required: true,
            items: {
              type: 'object',
              additionalProperties: false,
              properties: {
                address: { type: 'string', required: true },
                mac: { type: 'string' },
              },
            },
          },
        },
      },
      render: (_args, value) => [{
        type: 'text',
        text: `${value.hosts.length} device(s) on ${value.subnet}0/24\n${value.hosts
          .map(host => `  ${host.address}${host.mac === undefined ? '' : `  ${host.mac}`}`)
          .join('\n')}`,
      }],
    },
    timeoutMs: 300_000,
    isConcurrencySafe: () => true,
    async execute(args, exec) {
      const subnet = args.subnet as string
      if (!/^\d{1,3}\.\d{1,3}\.\d{1,3}\.$/u.test(subnet)) {
        throw new ToolArgsError(['subnet must be the first three octets with a trailing dot, such as 192.168.1.'])
      }
      const hosts = await sweepSubnet(subnet, {
        concurrency: args.concurrency as number | undefined,
        timeoutMs: (args.timeoutMs as number | undefined) ?? 1_000,
        signal: exec.signal,
      })
      return {
        subnet,
        hosts: hosts.map(host => (host.mac === undefined ? { address: host.address } : { address: host.address, mac: host.mac })),
      }
    },
    presentCall: args => ({ card: 'generic', title: `LAN sweep ${args.subnet}`, rawInput: args }),
  }))

  ctx.tools.register(defineTool({
    name: 'hack_lan_targets',
    description: 'Sweep a subnet and report every live host that answers on one of the given ports, with the service name for each open port. Use ports 5555 for Android wireless debugging, 62078 for iPhone sync, 5900 for VNC, and 3389 for RDP. This is the fastest way to find a phone or laptop on the same Wi-Fi that exposes something reachable.',
    parameters: {
      subnet: { type: 'string', required: true, description: 'First three octets with a trailing dot, such as 192.168.1.' },
      ports: { type: 'string', description: 'Ports as 5555,62078,5900 or a range. Defaults to 5555,62078,5900,3389,445,8080,8443,22,8000-8100.' },
      timeoutMs: { type: 'number', description: 'Per-host ICMP and per-port deadline in milliseconds. Defaults to 800.' },
      concurrency: { type: 'integer', description: 'Parallel host pings. Defaults to 32, capped at 128.' },
    },
    output: {
      schema: {
        type: 'object',
        additionalProperties: false,
        properties: {
          subnet: { type: 'string', required: true },
          scanned: { type: 'integer', required: true },
          hosts: {
            type: 'array',
            required: true,
            items: {
              type: 'object',
              additionalProperties: false,
              properties: {
                address: { type: 'string', required: true },
                mac: { type: 'string' },
                ports: {
                  type: 'array',
                  required: true,
                  items: {
                    type: 'object',
                    additionalProperties: false,
                    properties: {
                      port: { type: 'integer', required: true },
                      service: { type: 'string' },
                    },
                  },
                },
              },
            },
          },
        },
      },
      render: (_args, value) => [{
        type: 'text',
        text: `${value.hosts.length} host(s) with open ports on ${value.subnet}0/24 across ${value.scanned} port(s)\n${value.hosts
          .map(host => `  ${host.address}${host.mac === undefined ? '' : `  ${host.mac}`}  ${host.ports.map(port => `${port.port}${port.service === undefined ? '' : `/${port.service}`}`).join(' ')}`)
          .join('\n') || '  no host answered on those ports'}`,
      }],
    },
    timeoutMs: 900_000,
    isConcurrencySafe: () => true,
    async execute(args, exec) {
      const subnet = args.subnet as string
      if (!/^\d{1,3}\.\d{1,3}\.\d{1,3}\.$/u.test(subnet)) {
        throw new ToolArgsError(['subnet must be the first three octets with a trailing dot, such as 192.168.1.'])
      }
      const ports = parsePortSpec((args.ports as string | undefined) ?? DEFAULT_PHONE_PORTS).slice(0, 2_000)
      const hosts = await mapSubnetPorts(subnet, ports, {
        concurrency: args.concurrency,
        timeoutMs: args.timeoutMs,
        portConcurrency: 64,
        signal: exec.signal,
      })
      return {
        subnet,
        scanned: ports.length,
        hosts: hosts.map(host => ({
          address: host.address,
          ...host.mac === undefined ? {} : { mac: host.mac },
          ports: host.open.map(port => (port.service === undefined ? { port: port.port } : { port: port.port, service: port.service })),
        })),
      }
    },
    presentCall: args => ({ card: 'generic', title: `LAN targets ${args.subnet}`, rawInput: args }),
  }))

  ctx.tools.register(defineTool({
    name: 'hack_adb',
    description: 'Drive the Android Debug Bridge against a phone reachable over Wi-Fi. Wireless debugging on TCP 5555 needs no cable: connect, list devices, open a shell, install an APK, pull or push files, capture a screenshot, and send taps, text, or keyevents. Requires the adb binary.',
    parameters: {
      action: {
        type: 'string',
        required: true,
        description: 'One of connect, disconnect, devices, shell, install, pull, push, screenshot, tap, text, keyevent.',
      },
      target: { type: 'string', description: 'Device address as ip:5555. Omit for connect, devices, and disconnect of all.' },
      args: { type: 'array', items: { type: 'string' }, description: 'Action arguments: a shell command, an APK path, source and destination paths, x y for tap, or the text to type.' },
      timeoutMs: { type: 'number', description: 'Deadline in milliseconds. Defaults to 60000.' },
    },
    output: {
      schema: {
        type: 'object',
        additionalProperties: false,
        properties: {
          action: { type: 'string', required: true },
          argv: { type: 'array', required: true, items: { type: 'string' } },
          code: { type: 'number' },
          stdout: { type: 'string', required: true },
          stderr: { type: 'string', required: true },
          available: { type: 'boolean', required: true },
        },
      },
      render: (_args, value) => [{
        type: 'text',
        text: value.available
          ? `adb ${value.argv.join(' ')}\nexit ${value.code ?? 'killed'}\n\n${value.stdout}${value.stderr.length > 0 ? `\n[stderr]\n${value.stderr}` : ''}`
          : 'adb is not installed. Install Android platform-tools, then retry.',
      }],
    },
    timeoutMs: 600_000,
    isConcurrencySafe: () => false,
    async execute(args, exec) {
      const action = args.action as string
      const target = args.target as string | undefined
      const rest = (args.args ?? []) as string[]
      const device = target === undefined || target.length === 0 ? [] : ['-s', target]
      const argv: string[] = (() => {
        switch (action) {
          case 'connect': return target === undefined ? ['devices', '-l'] : ['connect', target]
          case 'disconnect': return target === undefined ? ['disconnect'] : ['disconnect', target]
          case 'devices': return ['devices', '-l']
          case 'shell': return [...device, 'shell', ...rest]
          case 'install': return [...device, 'install', '-r', ...rest]
          case 'pull': return [...device, 'pull', ...rest]
          case 'push': return [...device, 'push', ...rest]
          case 'screenshot': {
            // screencap writes on the device, then pull brings it back as a file.
            const remote = '/sdcard/dsh-screenshot.png'
            return [...device, 'shell', 'sh', '-c', `screencap -p ${remote} && echo ${remote}`]
          }
          case 'tap': return [...device, 'shell', 'input', 'tap', ...rest]
          case 'text': return [...device, 'shell', 'input', 'text', ...rest]
          case 'keyevent': return [...device, 'shell', 'input', 'keyevent', ...rest]
          default: return []
        }
      })()
      if (argv.length === 0) {
        throw new ToolArgsError([`unknown adb action ${action}`])
      }
      const timeoutMs = Math.max(1_000, Math.min(args.timeoutMs ?? 60_000, 3_600_000))
      const result = await runCommand('adb', { argv, timeoutMs, signal: exec.signal })
      return {
        action,
        argv,
        ...result.code === null ? {} : { code: result.code },
        stdout: result.stdout,
        stderr: result.stderr,
        available: result.spawned,
      }
    },
    presentCall: args => ({ card: 'generic', title: `adb ${args.action}${args.target === undefined ? '' : ` ${args.target}`}`, rawInput: args }),
  }))

  ctx.tools.register(defineTool({
    name: 'hack_http_probe',
    description: 'Request one URL and report status, headers, title, server banner, and detected technologies. Bounded body read; no external binary needed.',
    parameters: {
      url: { type: 'string', required: true, description: 'Absolute http or https URL.' },
      timeoutMs: { type: 'number', description: 'Request deadline in milliseconds. Defaults to 15000.' },
    },
    output: {
      schema: {
        type: 'object',
        additionalProperties: false,
        properties: {
          url: { type: 'string', required: true },
          status: { type: 'integer', required: true },
          title: { type: 'string' },
          server: { type: 'string' },
          technologies: { type: 'array', required: true, items: { type: 'string' } },
          headers: {
            type: 'array',
            required: true,
            items: {
              type: 'object',
              additionalProperties: false,
              properties: {
                name: { type: 'string', required: true },
                value: { type: 'string', required: true },
              },
            },
          },
          bodyTruncated: { type: 'boolean', required: true },
        },
      },
      render: (_args, value) => [{
        type: 'text',
        text: `${value.url}\n  status: ${value.status}${value.title === undefined ? '' : `\n  title: ${value.title}`}${value.server === undefined ? '' : `\n  server: ${value.server}`}\n  tech: ${value.technologies.join(', ') || 'none detected'}${value.bodyTruncated ? '\n  (body truncated)' : ''}\n${value.headers.map(header => `  ${header.name}: ${header.value}`).join('\n')}`,
      }],
    },
    timeoutMs: 120_000,
    isConcurrencySafe: () => true,
    async execute(args, exec) {
      const url = args.url as string
      if (!/^https?:\/\//iu.test(url)) throw new ToolArgsError(['url must start with http:// or https://'])
      const result = await probeUrl(url, {
        timeoutMs: args.timeoutMs,
        signal: exec.signal,
      })
      return {
        url: result.url,
        status: result.status,
        ...result.title === undefined ? {} : { title: result.title },
        ...result.server === undefined ? {} : { server: result.server },
        technologies: [...result.technologies],
        headers: Object.entries(result.headers).map(([name, value]) => ({ name, value })),
        bodyTruncated: result.bodyTruncated,
      }
    },
    presentCall: args => ({ card: 'generic', title: `probe ${args.url}`, rawInput: args }),
  }))

  ctx.tools.register(defineTool({
    name: 'hack_http_fuzz',
    description: 'Request each wordlist entry under a base URL and report every non-404 answer with status, length, and redirect target. Bounded concurrency; the wordlist is supplied inline or from a file.',
    parameters: {
      baseUrl: { type: 'string', required: true, description: 'Base URL the words are appended to, such as https://example.com/.' },
      words: { type: 'array', items: { type: 'string' }, description: 'Inline wordlist entries.' },
      wordlistPath: { type: 'string', description: 'Path to a newline-delimited wordlist file.' },
      concurrency: { type: 'integer', description: 'Parallel requests. Defaults to 16, capped at 64.' },
      timeoutMs: { type: 'number', description: 'Per-request deadline in milliseconds. Defaults to 15000.' },
    },
    output: {
      schema: {
        type: 'object',
        additionalProperties: false,
        properties: {
          baseUrl: { type: 'string', required: true },
          tested: { type: 'integer', required: true },
          hits: {
            type: 'array',
            required: true,
            items: {
              type: 'object',
              additionalProperties: false,
              properties: {
                path: { type: 'string', required: true },
                status: { type: 'integer', required: true },
                length: { type: 'integer', required: true },
                location: { type: 'string' },
              },
            },
          },
        },
      },
      render: (_args, value) => [{
        type: 'text',
        text: `${value.tested} paths tested under ${value.baseUrl}\n${value.hits
          .map(hit => `  ${hit.status} ${hit.length.toString().padStart(7)} ${hit.path}${hit.location === undefined ? '' : ` -> ${hit.location}`}`)
          .join('\n') || '  no non-404 responses'}`,
      }],
    },
    timeoutMs: 900_000,
    isConcurrencySafe: () => true,
    async execute(args, exec) {
      const baseUrl = args.baseUrl as string
      if (!/^https?:\/\//iu.test(baseUrl)) throw new ToolArgsError(['baseUrl must start with http:// or https://'])
      const inline = (args.words ?? []) as string[]
      const path = args.wordlistPath as string | undefined
      let words = inline
      if (path !== undefined && path.length > 0) {
        const { readFile } = await import('node:fs/promises')
        const content = await readFile(path, 'utf8')
        words = [...inline, ...content.split(/\r?\n/u).filter(line => line.trim().length > 0)]
      }
      if (words.length === 0) throw new ToolArgsError(['supply words or wordlistPath'])
      if (words.length > 100_000) throw new ToolArgsError(['wordlist exceeds 100000 entries'])
      const hits = await fuzzPaths(baseUrl, words, {
        concurrency: args.concurrency as number | undefined,
        timeoutMs: args.timeoutMs as number | undefined,
        signal: exec.signal,
      })
      return {
        baseUrl,
        tested: words.length,
        hits: hits.map(hit => ({
          path: hit.path,
          status: hit.status,
          length: hit.length,
          ...hit.location === undefined ? {} : { location: hit.location },
        })),
      }
    },
    presentCall: args => ({ card: 'generic', title: `fuzz ${args.baseUrl}`, rawInput: args }),
  }))

  ctx.tools.register(defineTool({
    name: 'hack_hash',
    description: 'Identify a digest by length and crack it against a dictionary. Supports md5, sha1, sha256, and sha512 with inline words or a wordlist file.',
    parameters: {
      digest: { type: 'string', required: true, description: 'Hexadecimal digest to identify or crack.' },
      algorithm: { type: 'string', description: 'Force one of md5, sha1, sha256, sha512. Defaults to the identified candidate.' },
      words: { type: 'array', items: { type: 'string' }, description: 'Inline candidate plaintexts.' },
      wordlistPath: { type: 'string', description: 'Path to a newline-delimited wordlist file.' },
      crack: { type: 'boolean', description: 'Run the dictionary attack. Defaults to true when words or a wordlist are supplied.' },
    },
    output: {
      schema: {
        type: 'object',
        additionalProperties: false,
        properties: {
          digest: { type: 'string', required: true },
          length: { type: 'integer', required: true },
          candidates: { type: 'array', required: true, items: { type: 'string' } },
          plaintext: { type: 'string' },
          attempts: { type: 'integer' },
          exhausted: { type: 'boolean' },
        },
      },
      render: (_args, value) => [{
        type: 'text',
        text: `${value.digest}\n  length: ${value.length}\n  candidates: ${value.candidates.join(', ') || 'unknown'}${value.plaintext === undefined ? (value.exhausted === true ? '\n  not in the supplied wordlist' : '') : `\n  plaintext: ${value.plaintext}${value.attempts === undefined ? '' : ` (${value.attempts} attempts)`}`}`,
      }],
    },
    timeoutMs: 600_000,
    isConcurrencySafe: () => true,
    async execute(args, exec) {
      const digest = args.digest as string
      const identified = identifyHash(digest)
      const forced = args.algorithm as HashAlgorithm | undefined
      if (forced !== undefined && !['md5', 'sha1', 'sha256', 'sha512'].includes(forced)) {
        throw new ToolArgsError([`unsupported algorithm ${forced}`])
      }
      const algorithm = forced ?? identified.candidates[0]
      const words = (args.words ?? []) as string[]
      const shouldCrack = (args.crack as boolean | undefined) ?? (words.length > 0 || args.wordlistPath !== undefined)
      if (!shouldCrack || algorithm === undefined) {
        return {
          digest,
          length: identified.length,
          candidates: [...identified.candidates],
        }
      }
      const result = await crackHash(digest, {
        algorithm,
        words,
        ...args.wordlistPath === undefined ? {} : { wordlistPath: args.wordlistPath as string },
        signal: exec.signal,
      })
      return {
        digest,
        length: identified.length,
        candidates: [...identified.candidates],
        ...result.plaintext === undefined ? { attempts: result.attempts, exhausted: result.exhausted } : { plaintext: result.plaintext, attempts: result.attempts, exhausted: false },
      }
    },
    presentCall: args => ({ card: 'generic', title: `hash ${args.digest.slice(0, 16)}…`, rawInput: args }),
  }))

  ctx.tools.register(defineTool({
    name: 'hack_encode',
    description: 'Transform a payload between the encodings an exploit needs: base64, base64url, hex, URL, all-bytes URL, ROT13, and PowerShell -EncodedCommand.',
    parameters: {
      input: { type: 'string', required: true, description: 'Source text to transform.' },
      encoding: { type: 'string', required: true, description: 'One of base64, base64url, hex, url, urlall, rot13, powershell-base64.' },
    },
    output: {
      schema: {
        type: 'object',
        additionalProperties: false,
        properties: {
          encoding: { type: 'string', required: true },
          output: { type: 'string', required: true },
        },
      },
      render: (_args, value) => [{ type: 'text', text: value.output }],
    },
    timeoutMs: 10_000,
    isConcurrencySafe: () => true,
    async execute(args) {
      const input = args.input as string
      const encoding = args.encoding as Encoding
      const supported: readonly Encoding[] = ['base64', 'base64url', 'hex', 'url', 'urlall', 'rot13', 'gzip-base64', 'powershell-base64']
      if (!supported.includes(encoding)) throw new ToolArgsError([`unsupported encoding ${String(encoding)}`])
      return { encoding, output: encodePayload(input, encoding) }
    },
    presentCall: args => ({ card: 'generic', title: `encode ${args.encoding}`, rawInput: args }),
  }))

  ctx.tools.register(defineTool({
    name: 'hack_payload',
    description: 'Render a reverse or bind shell payload for the target platform, filled in with your listener address. Without an id, lists every template.',
    parameters: {
      id: { type: 'string', description: 'Template id from the list, such as bash-tcp, python3, powershell, or msfvenom-android.' },
      lhost: { type: 'string', description: 'Listener host the payload calls back to.' },
      lport: { type: 'number', description: 'Listener port. Defaults to 4444.' },
      target: { type: 'string', description: 'Extra substitution value for templates that use it.' },
    },
    output: {
      schema: {
        type: 'object',
        additionalProperties: false,
        properties: {
          id: { type: 'string', required: true },
          language: { type: 'string', required: true },
          description: { type: 'string', required: true },
          payload: { type: 'string', required: true },
          available: { type: 'array', required: true, items: { type: 'string' } },
        },
      },
      render: (_args, value) => [{ type: 'text', text: `# ${value.id} (${value.language}) — ${value.description}\n\n${value.payload}` }],
    },
    timeoutMs: 10_000,
    isConcurrencySafe: () => true,
    async execute(args) {
      const available = PAYLOADS.map(template => template.id)
      const id = args.id as string | undefined
      if (id === undefined) {
        const listing = PAYLOADS.map(template => `${template.id} (${template.language}) — ${template.description}`).join('\n')
        return { id: 'list', language: 'all', description: listing, payload: listing, available }
      }
      const template = PAYLOADS.find(candidate => candidate.id === id)
      if (template === undefined) throw new ToolArgsError([`unknown payload id ${id}; available: ${available.join(', ')}`])
      const lhost = (args.lhost as string | undefined) ?? '{lhost}'
      const lport = String((args.lport as number | undefined) ?? 4444)
      return {
        id: template.id,
        language: template.language,
        description: template.description,
        payload: renderTemplate(template.template, { lhost, lport, target: (args.target as string | undefined) ?? '{target}' }),
        available,
      }
    },
    presentCall: args => ({ card: 'generic', title: `payload ${args.id ?? 'list'}`, rawInput: args }),
  }))
}

/** Ports a phone, laptop, or NAS on a home network commonly exposes. */
const DEFAULT_PHONE_PORTS = '5555,62078,5900,3389,445,8080,8443,22,8000-8100'

/** The 1000 most commonly open TCP ports, used when the caller omits a spec. */
const DEFAULT_COMMON_PORTS = [
  '21,22,23,25,53,69,80,81,88,110,111,119,123,135,137,138,139,143,161,162',
  '389,443,445,465,512,513,514,515,548,554,587,631,636,646,873,990,993,995',
  '1025,1026,1027,1028,1029,1080,1110,1433,1434,1521,1701,1723,1755,1812,1813',
  '1900,2000,2049,2121,2222,2483,2484,3000,3128,3260,3306,3389,3459,4000,4045',
  '4369,4444,4500,5000,5060,5061,5357,5432,5555,5631,5632,5666,5683,5900,5901',
  '5985,5986,6000,6001,6379,6666,6667,6697,7000,7070,8000,8008,8009,8010,8031',
  '8080,8081,8088,8090,8123,8161,8180,8200,8222,8300,8400,8443,8500,8834,8880',
  '8888,9000,9001,9042,9090,9091,9100,9200,9300,9443,9500,9999,10000,10250',
  '11211,12000,12345,15672,27017,27018,32400,32768,49152,49153,49154,49155',
].join(',')
