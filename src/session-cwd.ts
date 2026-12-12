import type { Context } from '@deepseek-ai/cordis'
import type { Agent } from '@deepseek-ai/dsh-agent'

type Session = Agent['session']
interface WorkingDirectory {
  get(session: Session): string
  host?(session: Session): { id: string; cwd: string } | undefined
}

/** A DSH remote execution host's paths are not paths on this plugin's host. */
export function getLocalSessionCwd(ctx: Context, session: Session): string | undefined {
  const service = ctx.get?.('workingDirectory') as WorkingDirectory | undefined
  if (service === undefined) return session.header.cwd
  if (service.host?.(session) !== undefined) return undefined
  const cwd = service.get(session)
  return cwd || undefined
}
