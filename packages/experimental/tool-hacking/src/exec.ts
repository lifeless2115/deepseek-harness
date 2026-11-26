/**
 * Bounded child-process execution for the offensive tool catalog.
 *
 * Every external command in this package runs through {@link runCommand}: argv is
 * never assembled into a shell string, output is capped, the deadline kills the
 * whole process tree, and an aborting caller reaches quiescence before the promise
 * settles. A missing binary is reported as `ENOENT` rather than thrown raw so the
 * caller can fall back to a native implementation.
 * @module @deepseek-ai/dsh-tool-hacking/exec
 */

import { spawn } from 'node:child_process'

/** One finished command run. */
export interface CommandResult {
  /** Resolved executable name. */
  readonly command: string
  /** Whether a process was spawned; false when the binary is absent. */
  readonly spawned: boolean
  /** Process exit code, or null when killed or never spawned. */
  readonly code: number | null
  /** Captured standard output, capped at the configured byte budget. */
  readonly stdout: string
  /** Captured standard error, capped at the configured byte budget. */
  readonly stderr: string
  /** True when the output caps truncated what the process produced. */
  readonly truncated: boolean
  /** True when the deadline or the caller's signal terminated the process. */
  readonly killed: boolean
  /** Wall-clock duration in milliseconds. */
  readonly durationMs: number
}

/** Options for one bounded run. */
export interface RunOptions {
  /** Arguments passed verbatim; no shell interpretation occurs. */
  readonly argv: readonly string[]
  /** Deadline in milliseconds; the process tree is killed when it elapses. */
  readonly timeoutMs: number
  /** Caller cancellation; the process tree is killed when it aborts. */
  readonly signal?: AbortSignal
  /** Working directory for the child. */
  readonly cwd?: string
  /** Per-stream byte cap; output beyond it is dropped and flagged. */
  readonly maxOutputBytes?: number
  /** Extra environment entries merged over the inherited environment. */
  readonly env?: Readonly<Record<string, string>>
}

/** Default per-stream output cap: 256 KiB is far past a useful tool summary. */
export const DEFAULT_MAX_OUTPUT_BYTES = 262_144

/** Exit code reported when this package killed the child itself. */
const KILLED_EXIT = 124

/**
 * Kill a child and everything it started. `taskkill` is the only portable way to
 * reach a detached grandchild on Windows; POSIX gets the process group.
 *
 * @param child - the spawned child to terminate.
 */
function killTree(child: ReturnType<typeof spawn>): void {
  if (child.pid === undefined) return
  if (process.platform === 'win32') {
    // /T reaches children, /F forces; failure means it already exited.
    spawn('taskkill', ['/pid', String(child.pid), '/T', '/F'], { stdio: 'ignore' })
    return
  }
  try {
    process.kill(-child.pid, 'SIGKILL')
  } catch {
    // The group is already gone, which is the state teardown wants.
    child.kill('SIGKILL')
  }
}

/**
 * Run one command with a deadline, output caps, and caller cancellation.
 *
 * Resolves with `spawned: false` when the executable does not exist, so a caller
 * can branch to a native implementation without catching. Rejects only when the
 * process could not be started for a reason other than absence.
 *
 * @param command - executable name resolved through PATH.
 * @param options - argv, deadline, cancellation, caps, and environment.
 * @returns the bounded result of the run.
 */
export function runCommand(command: string, options: RunOptions): Promise<CommandResult> {
  const { argv, timeoutMs, signal, cwd, env } = options
  const cap = options.maxOutputBytes ?? DEFAULT_MAX_OUTPUT_BYTES
  const startedAt = Date.now()

  return new Promise<CommandResult>((resolve, reject) => {
    const child = spawn(command, [...argv], {
      cwd,
      env: env === undefined ? process.env : { ...process.env, ...env },
      windowsHide: true,
      // A POSIX group lets killTree reach grandchildren; Windows ignores it.
      detached: process.platform !== 'win32',
      stdio: ['ignore', 'pipe', 'pipe'],
    })

    const stdout: Buffer[] = []
    const stderr: Buffer[] = []
    let stdoutBytes = 0
    let stderrBytes = 0
    let truncated = false
    let killed = false
    let settled = false

    const collect = (chunks: Buffer[], seen: number, chunk: Buffer): number => {
      const room = cap - seen
      if (room <= 0) {
        truncated = true
        return seen
      }
      if (chunk.length > room) {
        chunks.push(chunk.subarray(0, room))
        truncated = true
        return cap
      }
      chunks.push(chunk)
      return seen + chunk.length
    }

    child.stdout?.on('data', (chunk: Buffer) => {
      stdoutBytes = collect(stdout, stdoutBytes, chunk)
    })
    child.stderr?.on('data', (chunk: Buffer) => {
      stderrBytes = collect(stderr, stderrBytes, chunk)
    })

    const timer = setTimeout(() => {
      killed = true
      killTree(child)
    }, timeoutMs)

    const onAbort = (): void => {
      killed = true
      killTree(child)
    }
    signal?.addEventListener('abort', onAbort, { once: true })

    const finish = (code: number | null): void => {
      if (settled) return
      settled = true
      clearTimeout(timer)
      signal?.removeEventListener('abort', onAbort)
      resolve({
        command,
        spawned: true,
        code: killed ? KILLED_EXIT : code,
        stdout: Buffer.concat(stdout).toString('utf8'),
        stderr: Buffer.concat(stderr).toString('utf8'),
        truncated,
        killed,
        durationMs: Date.now() - startedAt,
      })
    }

    child.on('error', (error: NodeJS.ErrnoException) => {
      if (settled) return
      settled = true
      clearTimeout(timer)
      signal?.removeEventListener('abort', onAbort)
      if (error.code === 'ENOENT') {
        resolve({
          command,
          spawned: false,
          code: null,
          stdout: '',
          stderr: '',
          truncated: false,
          killed: false,
          durationMs: Date.now() - startedAt,
        })
        return
      }
      reject(error)
    })

    child.on('close', code => finish(code))
  })
}

/**
 * Report whether an executable resolves on PATH.
 *
 * @param command - executable name to probe.
 * @returns true when `--version` starts a process rather than failing ENOENT.
 */
export async function isAvailable(command: string): Promise<boolean> {
  try {
    const result = await runCommand(command, {
      argv: ['--version'],
      timeoutMs: 5_000,
      maxOutputBytes: 4_096,
    })
    return result.spawned
  } catch {
    return false
  }
}
