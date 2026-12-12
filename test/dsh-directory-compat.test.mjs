import assert from 'node:assert/strict'
import test from 'node:test'
import { nativeDirectoryController } from '../lib/native-directory.js'
import { getLocalSessionCwd } from '../lib/session-cwd.js'

test('live working directory takes precedence, remote selection never falls back to a local path', () => {
  const session = { header: { cwd: '/original' } }
  assert.equal(getLocalSessionCwd({ get: () => undefined }, session), '/original')
  let cwd = '/checkout1', host
  const service = { get(s) { assert.equal(s, session); return cwd }, host: () => host }
  const ctx = { get: name => name === 'workingDirectory' ? service : undefined }
  assert.equal(getLocalSessionCwd(ctx, session), '/checkout1')
  cwd = '/checkout2'; assert.equal(getLocalSessionCwd(ctx, session), '/checkout2')
  host = { id: 'remote', cwd: '/checkout2' }; assert.equal(getLocalSessionCwd(ctx, session), undefined)
})

test('desktopFiles supersedes the legacy opener and forwards the original abort signal', async () => {
  const calls = []
  const old = { canOpenWorkspacePath: () => true, openWorkspacePath: async () => { throw new Error('unexpected legacy opener') } }
  const modern = { canOpen: () => false, open: async (request, signal) => { calls.push({ request, signal }) } }
  const ctx = { get: name => ({ desktopFiles: modern, sessionController: old })[name] }
  const opener = nativeDirectoryController(ctx)
  assert.equal(opener.canOpenWorkspacePath(), false)
  const request = { path: '/workspace' }, signal = new AbortController().signal
  await opener.openWorkspacePath(request, signal)
  assert.deepEqual(calls, [{ request, signal }])
  assert.equal(nativeDirectoryController({ get: name => name === 'sessionController' ? old : undefined }), old)
  assert.equal(nativeDirectoryController({ get: () => ({}) }), undefined)
})
