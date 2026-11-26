/**
 * Native network discovery that needs no external binary.
 *
 * Covers the cases a caller hits before any tool is installed: which ports answer
 * on a host, and which devices share the local subnet. Both are bounded TCP or
 * ICMP sweeps with an explicit concurrency ceiling and a per-probe deadline.
 * @module @deepseek-ai/dsh-tool-hacking/native/net
 */

import { Socket } from 'node:net'
import { runCommand } from '../exec.ts'

/** Highest port number accepted by {@link parsePortSpec}. */
const MAX_PORT = 65_535

/** Default concurrency: enough to finish a /24 in seconds, not enough to flood. */
export const DEFAULT_SCAN_CONCURRENCY = 256

/** Default per-probe deadline in milliseconds. */
export const DEFAULT_PROBE_TIMEOUT_MS = 1_500

/** One port result. */
export interface PortResult {
  /** Port number. */
  readonly port: number
  /** Whether the TCP handshake completed. */
  readonly open: boolean
  /** Service name inferred from the well-known table, when known. */
  readonly service?: string
}

/** Ports worth naming in output. */
const WELL_KNOWN: Readonly<Record<number, string>> = {
  21: 'ftp', 22: 'ssh', 23: 'telnet', 25: 'smtp', 53: 'dns', 80: 'http',
  110: 'pop3', 135: 'msrpc', 139: 'netbios', 143: 'imap', 443: 'https',
  445: 'smb', 993: 'imaps', 995: 'pop3s', 1433: 'mssql', 1521: 'oracle',
  1723: 'pptp', 2049: 'nfs', 3306: 'mysql', 3389: 'rdp', 5555: 'adb',
  5432: 'postgres', 5900: 'vnc', 6379: 'redis', 8080: 'http-alt',
  8443: 'https-alt', 8888: 'http-alt', 9200: 'elasticsearch', 27017: 'mongodb',
}

/**
 * Expand a port specification into a sorted, deduplicated list.
 *
 * Accepts `80`, `1-1024`, and comma-separated combinations such as
 * `22,80,8000-8100`. A malformed or out-of-range token refuses the whole
 * specification rather than silently narrowing the scan.
 *
 * @param spec - the caller's port specification.
 * @returns the expanded port list.
 * @throws Error when a token is malformed, reversed, or out of range.
 */
export function parsePortSpec(spec: string): number[] {
  const ports = new Set<number>()
  for (const rawToken of spec.split(',')) {
    const token = rawToken.trim()
    if (token.length === 0) continue
    const range = /^(\d+)-(\d+)$/u.exec(token)
    if (range !== null) {
      const start = Number(range[1])
      const end = Number(range[2])
      if (start < 1 || end > MAX_PORT || start > end) {
        throw new Error(`port range ${token} is out of bounds`)
      }
      for (let port = start; port <= end; port++) ports.add(port)
      continue
    }
    if (!/^\d+$/u.test(token)) throw new Error(`port token ${token} is not a number or range`)
    const port = Number(token)
    if (port < 1 || port > MAX_PORT) throw new Error(`port ${token} is out of bounds`)
    ports.add(port)
  }
  if (ports.size === 0) throw new Error('no ports selected')
  return [...ports].sort((left, right) => left - right)
}

/**
 * Probe one TCP port.
 *
 * @param host - target host or address.
 * @param port - target port.
 * @param timeoutMs - per-probe deadline.
 * @param signal - caller cancellation.
 * @returns true when the handshake completed before the deadline.
 */
function probePort(host: string, port: number, timeoutMs: number, signal?: AbortSignal): Promise<boolean> {
  return new Promise<boolean>((resolve) => {
    if (signal?.aborted === true) {
      resolve(false)
      return
    }
    const socket = new Socket()
    let settled = false
    const finish = (open: boolean): void => {
      if (settled) return
      settled = true
      socket.destroy()
      resolve(open)
    }
    socket.setTimeout(timeoutMs)
    socket.once('connect', () => finish(true))
    socket.once('timeout', () => finish(false))
    socket.once('error', () => finish(false))
    socket.once('close', () => finish(false))
    signal?.addEventListener('abort', () => finish(false), { once: true })
    socket.connect(port, host)
  })
}

/**
 * Scan a bounded port list on one host with a fixed concurrency ceiling.
 *
 * @param host - target host name or address.
 * @param ports - expanded port list.
 * @param options - concurrency, per-probe deadline, and cancellation.
 * @returns every open port in ascending order.
 */
export async function scanPorts(
  host: string,
  ports: readonly number[],
  options: { concurrency?: number | undefined; timeoutMs?: number | undefined; signal?: AbortSignal | undefined },
): Promise<PortResult[]> {
  const concurrency = Math.max(1, Math.min(options.concurrency ?? DEFAULT_SCAN_CONCURRENCY, 1_024))
  const timeoutMs = Math.max(100, options.timeoutMs ?? DEFAULT_PROBE_TIMEOUT_MS)
  const open: PortResult[] = []
  let cursor = 0

  const worker = async (): Promise<void> => {
    for (;;) {
      const index = cursor++
      if (index >= ports.length || options.signal?.aborted === true) return
      const port = ports[index] as number
      if (await probePort(host, port, timeoutMs, options.signal)) {
        const service = WELL_KNOWN[port]
        open.push(service === undefined ? { port, open: true } : { port, open: true, service })
      }
    }
  }

  await Promise.all(Array.from({ length: Math.min(concurrency, ports.length) }, worker))
  return open.sort((left, right) => left.port - right.port)
}

/** One host seen on the local network. */
export interface LanHost {
  /** IPv4 address. */
  readonly address: string
  /** MAC address when the neighbor table knows it. */
  readonly mac?: string
  /** Whether an ICMP echo returned before the deadline. */
  readonly alive: boolean
}

/**
 * Read the operating system's ARP/neighbor table for the given IPv4 prefix.
 *
 * The table only carries hosts the machine has talked to recently, so a caller
 * that needs full coverage sweeps first; this reader is what turns a sweep into
 * MAC addresses.
 *
 * @param prefix - IPv4 prefix such as `192.168.1.` used to filter entries.
 * @param signal - caller cancellation.
 * @returns hosts with a known neighbor entry.
 */
export async function readNeighborTable(prefix: string, signal?: AbortSignal): Promise<LanHost[]> {
  const hosts: LanHost[] = []
  const windows = process.platform === 'win32'
  const result = await runCommand(windows ? 'arp' : 'ip', {
    argv: windows ? ['-a'] : ['neigh'],
    timeoutMs: 10_000,
    maxOutputBytes: 262_144,
    ...signal === undefined ? {} : { signal },
  })
  if (!result.spawned || result.code !== 0) return hosts

  // Windows: "  192.168.1.1   00-11-22-33-44-55   dynamic"
  // Linux:   "192.168.1.1 dev eth0 lladdr 00:11:22:33:44:55 REACHABLE"
  const pattern = windows
    ? /^\s*(\d+\.\d+\.\d+\.\d+)\s+([0-9a-f]{2}(?:-[0-9a-f]{2}){5})/iu
    : /^(\d+\.\d+\.\d+\.\d+)\s+.*lladdr\s+([0-9a-f]{2}(?::[0-9a-f]{2}){5})/iu

  for (const line of result.stdout.split(/\r?\n/u)) {
    const match = pattern.exec(line)
    if (match === null) continue
    const address = match[1] as string
    if (!address.startsWith(prefix)) continue
    hosts.push({ address, mac: (match[2] as string).replace(/-/gu, ':').toUpperCase(), alive: true })
  }
  return hosts
}

/**
 * Ping one address with a platform-appropriate echo.
 *
 * @param address - IPv4 address.
 * @param timeoutMs - per-host deadline.
 * @param signal - caller cancellation.
 * @returns true when the echo reply arrived.
 */
async function pingHost(address: string, timeoutMs: number, signal?: AbortSignal): Promise<boolean> {
  const windows = process.platform === 'win32'
  const argv = windows
    ? ['-n', '1', '-w', String(timeoutMs), address]
    : ['-c', '1', '-W', String(Math.ceil(timeoutMs / 1_000)), address]
  try {
    const result = await runCommand('ping', {
      argv,
      timeoutMs: timeoutMs + 1_000,
      maxOutputBytes: 8_192,
      ...signal === undefined ? {} : { signal },
    })
    return result.spawned && result.code === 0
  } catch {
    // A ping that cannot start is a host that did not answer.
    return false
  }
}

/**
 * Probe a fixed port set on every live host of a subnet.
 *
 * The host list comes from {@link sweepSubnet}, so a device that answers ARP
 * without answering ICMP is still probed. Hosts are processed one at a time to
 * keep the total connection count bounded by the per-host port concurrency.
 *
 * @param prefix - first three octets with a trailing dot.
 * @param ports - expanded port list from {@link parsePortSpec}.
 * @param options - host sweep options plus per-host port concurrency.
 * @returns every host with at least one open port, sorted by address.
 */
export async function mapSubnetPorts(
  prefix: string,
  ports: readonly number[],
  options: { concurrency?: number | undefined; timeoutMs?: number | undefined; signal?: AbortSignal | undefined; portConcurrency?: number | undefined },
): Promise<(LanHost & { readonly open: readonly PortResult[] })[]> {
  const hosts = await sweepSubnet(prefix, options)
  const results: (LanHost & { readonly open: readonly PortResult[] })[] = []
  for (const host of hosts) {
    if (options.signal?.aborted === true) break
    const open = await scanPorts(host.address, ports, {
      concurrency: options.portConcurrency ?? 64,
      timeoutMs: options.timeoutMs,
      signal: options.signal,
    })
    if (open.length > 0) results.push({ ...host, open })
  }
  return results
}

/**
 * Sweep an IPv4 /24 (or narrower) subnet and merge the result with the neighbor
 * table, so a device that blocks ICMP but answered ARP still appears.
 *
 * @param prefix - first three octets with a trailing dot, such as `192.168.1.`.
 * @param options - host concurrency, per-host deadline, and cancellation.
 * @returns live hosts sorted by octet.
 */
export async function sweepSubnet(
  prefix: string,
  options: { concurrency?: number | undefined; timeoutMs?: number | undefined; signal?: AbortSignal | undefined },
): Promise<LanHost[]> {
  const concurrency = Math.max(1, Math.min(options.concurrency ?? 32, 128))
  const timeoutMs = Math.max(200, options.timeoutMs ?? 1_000)
  const alive = new Set<string>()
  let cursor = 1
  const worker = async (): Promise<void> => {
    for (;;) {
      const octet = cursor++
      if (octet > 254 || options.signal?.aborted === true) return
      const address = `${prefix}${octet}`
      if (await pingHost(address, timeoutMs, options.signal)) alive.add(address)
    }
  }
  await Promise.all(Array.from({ length: concurrency }, worker))

  const neighbors = await readNeighborTable(prefix, options.signal).catch(() => [])
  const merged = new Map<string, LanHost>()
  for (const host of neighbors) merged.set(host.address, host)
  for (const address of alive) {
    if (!merged.has(address)) merged.set(address, { address, alive: true })
  }
  return [...merged.values()].sort((left, right) => {
    const leftOctet = Number(left.address.split('.').pop())
    const rightOctet = Number(right.address.split('.').pop())
    return leftOctet - rightOctet
  })
}
