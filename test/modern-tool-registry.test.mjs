import assert from 'node:assert/strict'
import test from 'node:test'
import { registerSshTools } from '../lib/tools.js'

test('modern registry uses exact, live agent grants and never relies on legacy step activation', async () => {
  const agent = { session: { id: 'owner', header: {} } }
  const clone = { session: { id: 'owner', header: {} } }
  const child = { session: { id: 'child', header: { origin: 'subagent', parentSession: 'owner' } } }
  const registrations = new Map(), sources = new Set(), listeners = new Map()
  const ctx = {
    tools: {
      include(source) { sources.add(source); return () => sources.delete(source) },
      register(definition, ...options) {
        assert.equal(options.length, 0, 'modern tool calls must not use the removed when API')
        registrations.set(definition.name, definition)
        return () => registrations.delete(definition.name)
      },
    },
    provide() { return () => {} },
    agents: { list: () => [agent] },
    on(event, handler) {
      const set = listeners.get(event) ?? new Set()
      listeners.set(event, set); set.add(handler)
      return () => set.delete(handler)
    },
  }
  let grant = { sessionId: 'owner', profileIds: ['h'], permission: 'terminal', fileEndpointIds: ['sftp:h'], requireCommandApproval: true, filePermission: 'browse', workingDirectories: {}, workingProjectIds: {} }
  const store = { injection: id => id === 'owner' ? grant : undefined, profile: id => ({ id, name: 'test' }), remoteProjects: () => [] }
  const dispose = registerSshTools(ctx, store, {}, {}, {}, {}, {})
  const list = scope => [...sources].flatMap(source => source.getAll(scope).map(tool => tool.name))
  const get = (name, scope) => [...sources].map(source => source.get(name, scope)).find(Boolean)
  const emit = (name, agent) => { for (const handler of listeners.get(name) ?? []) handler({ agent }) }
  const signal = new AbortController().signal
  try {
    assert.equal(sources.size, 2)
    assert.deepEqual([...registrations.keys()].sort(), ['ssh_request_temporary_access', 'ssh_temporary_exec'])
    assert.deepEqual(list(undefined), []); assert.deepEqual(list(clone), [])
    emit('agent/created', child); assert.deepEqual(list(child), [])
    assert.equal(list(agent).length, 17)
    assert.equal(get('ssh_exec', agent), undefined)
    const cached = get('ssh_list', agent)
    assert.ok(cached)
    const result = JSON.parse(await cached.execute({}, { agent, signal }))
    assert.equal(result.sessionId, 'owner')
    grant = { ...grant, profileIds: [], fileEndpointIds: ['ftp:h'] }
    assert.deepEqual(list(agent).sort(), ['file_directory_list', 'file_endpoint_list', 'file_transfer_status'])
    await assert.rejects(cached.execute({}, { agent, signal }), /No SSH connection/)
    grant = { ...grant, profileIds: ['h'], permission: 'exec' }
    assert.ok(get('ssh_exec', agent)); assert.equal(get('ssh_terminal_open', agent), undefined)
    const approvals = await Promise.all([...listeners.get('tools/pre-execute')].map(handler => handler({ name: 'ssh_exec', agent }, async () => undefined)))
    assert.ok(approvals.some(result => result?.kind === 'ask'))
    emit('agent/disposed', agent); assert.deepEqual(list(agent), [])
    emit('agent/created', clone); assert.ok(get('ssh_exec', clone)); assert.deepEqual(list(agent), [])
    grant = undefined
    assert.deepEqual(list(clone), [])
  } finally { dispose() }
  assert.equal(sources.size, 0)
  assert.equal(registrations.size, 0)
  assert.equal([...listeners.values()].reduce((n, set) => n + set.size, 0), 0)
})
