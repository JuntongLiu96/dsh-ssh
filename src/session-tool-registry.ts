import type { Agent } from '@deepseek-ai/dsh-agent'
import type { Context } from '@deepseek-ai/cordis'
import type { ToolDefinition } from '@deepseek-ai/dsh-tools'

interface ToolSource {
  get(name: string, scope?: object): ToolDefinition | undefined
  getAll(scope?: object): readonly ToolDefinition[]
}

/** Keep the old step-based ABI and the new registry ABI separate. */
export function registerSessionTools(
  ctx: Context,
  definitions: readonly ToolDefinition[],
  allowed: (agent: Agent, name: string) => boolean,
): { modern: boolean; dispose(): void } {
  const tools = ctx.tools as Context['tools'] & { include?: (source: ToolSource) => () => void }
  if (typeof tools.include === 'function') {
    // The modern root queries the source for the exact viewing scope. Read the
    // current grants on each query so mounts and revocations need no cached sync.
    // Presets and unscoped callers must not acquire mounted tools.
    const active = new WeakSet<object>(ctx.agents.list())
    const entries = new Map(definitions.map(tool => [tool.name, tool]))
    let live = true
    const allows = (scope: object | undefined, name: string) =>
      live && scope !== undefined && active.has(scope) && allowed(scope as Agent, name)
    const unsubscribe = tools.include({
      get: (name, scope) => entries.has(name) && allows(scope, name) ? entries.get(name) : undefined,
      getAll: scope => definitions.filter(tool => allows(scope, tool.name)),
    })
    const created = ctx.on('agent/created', ({ agent }) => { active.add(agent); return undefined })
    const disposed = ctx.on('agent/disposed', ({ agent }) => { active.delete(agent) })
    return { modern: true, dispose() { if (!live) return; live = false; disposed(); created(); unsubscribe() } }
  }
  if (typeof tools.executable !== 'function') throw new Error('Unsupported DSH tool registry API for dsh-ssh')
  const disposers = definitions.map(tool => tools.register(tool, {
    when: ({ agent, signal }) => {
      signal.throwIfAborted()
      return allowed(agent, tool.name)
    },
  }))
  return { modern: false, dispose() { for (const dispose of disposers.reverse()) dispose() } }
}
