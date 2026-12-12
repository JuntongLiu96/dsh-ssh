import type { Context } from '@deepseek-ai/cordis'
import { statLocalWorkspacePath } from './local-workspace.js'

export interface NativeDirectoryController {
  canOpenWorkspacePath(): boolean
  openWorkspacePath(request: { path: string }, signal: AbortSignal): Promise<unknown>
}

interface DesktopFiles {
  canOpen(): boolean
  open(request: { path: string }, signal: AbortSignal): Promise<unknown>
}

export function nativeDirectoryController(ctx: Context): NativeDirectoryController | undefined {
  const desktopFiles = ctx.get('desktopFiles') as Partial<DesktopFiles> | undefined
  if (desktopFiles !== undefined) {
    if (typeof desktopFiles.canOpen !== 'function' || typeof desktopFiles.open !== 'function') return undefined
    const current = desktopFiles as DesktopFiles
    return {
      canOpenWorkspacePath: () => current.canOpen(),
      openWorkspacePath: (request, signal) => current.open(request, signal),
    }
  }
  const legacy = ctx.get('sessionController') as Partial<NativeDirectoryController> | undefined
  return typeof legacy?.canOpenWorkspacePath === 'function' && typeof legacy.openWorkspacePath === 'function'
    ? legacy as NativeDirectoryController
    : undefined
}

/** Reuse the Host opener only after resolving a directory inside the session. */
export async function openSessionDirectory(controller: NativeDirectoryController | undefined, root: string, path: string, signal: AbortSignal): Promise<void> {
  if (!controller?.canOpenWorkspacePath()) throw Object.assign(new Error('DSH 运行环境不支持系统文件管理器，请使用目录弹窗或下载'), { status: 409 })
  const entry = await statLocalWorkspacePath(root, path)
  if (entry.kind !== 'directory') throw Object.assign(new Error('只能在文件管理器中打开目录'), { status: 400 })
  signal.throwIfAborted()
  await controller.openWorkspacePath({ path: entry.path }, signal)
}
