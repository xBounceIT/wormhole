import assert from 'node:assert/strict';
import { EventEmitter } from 'node:events';
import test from 'node:test';
import { RdpBackendClient } from '../electron/rdp.ts';

test('canvas input belongs to a live lifecycle and malformed tiles never leave main', async () => {
  const client = new RdpBackendClient({ executable: 'unused', args: [] });
  const internals = client as any;
  const sent: any[] = [];
  internals.send = async (command: any) => {
    sent.push(command);
    return { type: 'ack' };
  };
  await client.input('canvas', 'old', { kind: 'release' });
  internals.sessionIds.add('canvas');
  const lifecycleId = client.beginStart('canvas');
  await client.input('canvas', 'old', { kind: 'release' });
  assert.equal(sent.length, 0);
  await assert.rejects(
    client.input('canvas', lifecycleId, { kind: 'key', code: 999, down: true }),
    /Invalid/,
  );
  await client.input('canvas', lifecycleId, { kind: 'release' });
  assert.deepEqual(sent, [
    { op: 'input', sessionId: 'canvas', lifecycleId, input: { kind: 'release' } },
  ]);
  const received: any[] = [];
  client.onEvent((event) => received.push(event));
  internals.handleLine(
    JSON.stringify({ type: 'frame', sessionId: 'canvas', lifecycleId, frame: {} }),
  );
  internals.handleLine(
    JSON.stringify({
      type: 'frame',
      sessionId: 'canvas',
      lifecycleId,
      frame: {
        desktopWidth: 1,
        desktopHeight: 1,
        x: 0,
        y: 0,
        width: 1,
        height: 1,
        rgba: '/wAA/w==',
      },
    }),
  );
  assert.equal(received.length, 1);
  await client.certificateDecision('canvas', 'old', true);
  assert.equal(sent.length, 1);
  await client.certificateDecision('canvas', lifecycleId, false);
  assert.deepEqual(sent.at(-1), {
    op: 'certificate',
    sessionId: 'canvas',
    lifecycleId,
    certificateAccepted: false,
  });
});

test('RDP cleanup is a no-op when the backend is not running', async () => {
  const client = new RdpBackendClient({ executable: 'unused', args: [] });
  await client.hideAll('window');
  assert.equal((await client.command('hide', 'session', 'window')).type, 'ack');
  assert.equal((await client.command('disconnect', 'session', 'window')).type, 'ack');
  assert.equal((client as any).process, undefined);
});

test('RDP cannot spawn a replacement controller while disposal is in progress', async () => {
  const client = new RdpBackendClient({ executable: 'unused', args: [] });
  const internals = client as any;
  internals.disposing = new Promise<void>(() => undefined);

  await assert.rejects(internals.ensureProcess(), /RDP service is stopping/);
  assert.equal(internals.process, undefined);
});

test('concurrent RDP disconnect callers share one native cleanup command', async () => {
  const client = new RdpBackendClient({ executable: 'unused', args: [] });
  const internals = client as any;
  const commands: Array<Record<string, unknown>> = [];
  internals.sessionIds.add('session-1');
  internals.process = {
    killed: false,
    stdin: {
      writable: true,
      write(payload: string, callback: (error?: Error | null) => void) {
        commands.push(JSON.parse(payload) as Record<string, unknown>);
        callback();
        return true;
      },
    },
  };

  const first = client.command('disconnect', 'session-1', 'window');
  const second = client.command('disconnect', 'session-1', 'window');
  await new Promise<void>((resolve) => setImmediate(resolve));
  assert.equal(commands.length, 1);
  internals.handleLine(
    JSON.stringify({
      type: 'ack',
      requestId: commands[0].requestId,
      sessionId: 'session-1',
    }),
  );

  assert.equal((await first).type, 'ack');
  assert.equal((await second).type, 'ack');
  assert.equal(internals.sessionIds.has('session-1'), false);
  assert.equal(internals.disconnects.size, 0);
});

test('RDP remembers pre-connect surface bounds without spawning the backend', async () => {
  const client = new RdpBackendClient({ executable: 'unused', args: [] });

  const result = await client.resize(
    { sessionId: 'measured-session', bounds: { x: 12, y: 24, width: 900, height: 600 } },
    'window',
  );

  assert.equal(result.type, 'ack');
  assert.deepEqual((client as any).bounds.get('measured-session'), {
    x: 12,
    y: 24,
    width: 900,
    height: 600,
  });
  assert.equal((client as any).process, undefined);
});

test('RDP bounds are clamped before crossing the native controller boundary', async () => {
  const client = new RdpBackendClient({ executable: 'unused', args: [] });

  await client.resize(
    {
      sessionId: 'bounded-session',
      bounds: { x: -9_000_000, y: 9_000_000, width: 99_999, height: -1 },
    },
    'window',
  );

  assert.deepEqual((client as any).bounds.get('bounded-session'), {
    x: -1_000_000,
    y: 1_000_000,
    width: 16_384,
    height: 1,
  });
});

test('RDP forwards newer bounds without waiting for an older native acknowledgement', async () => {
  const client = new RdpBackendClient({ executable: 'unused', args: [] });
  const commands: Array<Record<string, any>> = [];
  const internals = client as any;
  internals.sessionIds.add('live-session');
  internals.process = {
    killed: false,
    stdin: {
      writable: true,
      write(payload: string, callback: (error?: Error | null) => void) {
        commands.push(JSON.parse(payload) as Record<string, any>);
        callback();
        return true;
      },
    },
  };

  const occlusions = [{ x: 10, y: 20, width: 160, height: 90, radius: 12 }];
  const first = client.resize(
    { sessionId: 'live-session', bounds: { x: 0, y: 0, width: 800, height: 600, occlusions } },
    'window',
  );
  const second = client.resize(
    { sessionId: 'live-session', bounds: { x: 0, y: 0, width: 900, height: 700 } },
    'window',
  );
  assert.equal(commands.length, 2);
  assert.deepEqual(commands[0].bounds, { x: 0, y: 0, width: 800, height: 600, occlusions });
  assert.deepEqual(commands[1].bounds, { x: 0, y: 0, width: 900, height: 700 });
  internals.handleLine(
    JSON.stringify({ type: 'ack', requestId: commands[0].requestId, sessionId: 'live-session' }),
  );
  internals.handleLine(
    JSON.stringify({ type: 'ack', requestId: commands[1].requestId, sessionId: 'live-session' }),
  );
  const responses = await Promise.all([first, second]);
  assert.deepEqual(
    responses.map((response) => response.type),
    ['ack', 'ack'],
  );
});

test('hideAll hides every started or measured RDP session', async () => {
  const client = new RdpBackendClient({ executable: 'unused', args: [] });
  const commands: Array<Record<string, unknown>> = [];
  const internals = client as any;
  internals.sessionIds.add('started-session');
  client.rememberBounds('measured-session', { x: 1, y: 2, width: 300, height: 200 });

  const fakeProcess = {
    killed: false,
    stdin: {
      writable: true,
      write(payload: string, callback: (error?: Error | null) => void) {
        const command = JSON.parse(payload) as Record<string, unknown>;
        commands.push(command);
        callback();
        queueMicrotask(() =>
          internals.handleLine(
            JSON.stringify({
              type: 'ack',
              requestId: command.requestId,
              sessionId: command.sessionId,
            }),
          ),
        );
        return true;
      },
    },
  };
  internals.process = fakeProcess;

  await client.hideAll('window-handle');

  assert.deepEqual(
    commands.map((command) => [command.op, command.sessionId, command.ownerWindow]),
    [
      ['hide', 'started-session', 'window-handle'],
      ['hide', 'measured-session', 'window-handle'],
    ],
  );
});

test('cancelPendingStarts disconnects only RDP handshakes still in progress', async () => {
  const client = new RdpBackendClient({ executable: 'unused', args: [] });
  const commands: Array<Record<string, unknown>> = [];
  const internals = client as any;
  const fakeProcess = {
    killed: false,
    stdin: {
      writable: true,
      write(payload: string, callback: (error?: Error | null) => void) {
        const command = JSON.parse(payload) as Record<string, unknown>;
        commands.push(command);
        callback();
        if (command.op === 'disconnect') {
          queueMicrotask(() =>
            internals.handleLine(
              JSON.stringify({
                type: 'ack',
                requestId: command.requestId,
                sessionId: command.sessionId,
              }),
            ),
          );
        }
        return true;
      },
    },
  };
  internals.process = fakeProcess;

  const pendingStart = (
    internals as { send(command: Record<string, unknown>): Promise<unknown> }
  ).send({ op: 'start', sessionId: 'pending-session' });
  internals.sessionIds.add('pending-session');
  internals.sessionIds.add('connected-session');

  client.cancelPendingStarts('window-handle');

  await assert.rejects(pendingStart, /cancelled while Wormhole locked/);
  await new Promise<void>((resolve) => setImmediate(resolve));
  assert.deepEqual(
    commands.map((command) => [command.op, command.sessionId]),
    [
      ['start', 'pending-session'],
      ['disconnect', 'pending-session'],
    ],
  );
  assert.equal(internals.sessionIds.has('pending-session'), false);
  assert.equal(internals.sessionIds.has('connected-session'), true);
});

test('cancelling an older pending RDP start preserves its prepared replacement lifecycle', async () => {
  const client = new RdpBackendClient({ executable: 'unused', args: [] });
  const internals = client as any;
  const commands: Array<Record<string, unknown>> = [];
  const oldLifecycle = client.beginStart('shared-session');
  const fakeProcess = {
    killed: false,
    stdin: {
      writable: true,
      write(payload: string, callback: (error?: Error | null) => void) {
        const command = JSON.parse(payload) as Record<string, unknown>;
        commands.push(command);
        callback();
        if (command.op === 'disconnect') {
          queueMicrotask(() =>
            internals.handleLine(
              JSON.stringify({
                type: 'ack',
                requestId: command.requestId,
                sessionId: command.sessionId,
                lifecycleId: command.lifecycleId,
              }),
            ),
          );
        }
        return true;
      },
    },
  };
  internals.process = fakeProcess;
  const oldStart = internals.send({
    op: 'start',
    sessionId: 'shared-session',
    lifecycleId: oldLifecycle,
  });
  const replacementLifecycle = client.beginStart('shared-session');

  client.cancelPendingStarts('window-handle');

  await assert.rejects(oldStart, /cancelled while Wormhole locked/);
  await new Promise<void>((resolve) => setImmediate(resolve));
  assert.equal(client.currentLifecycleId('shared-session'), replacementLifecycle);
  assert.deepEqual(
    commands.map((command) => [command.op, command.lifecycleId]),
    [
      ['start', oldLifecycle],
      ['disconnect', oldLifecycle],
    ],
  );
});

test('targeted RDP disconnect cannot forget a newer lifecycle with the same session id', async () => {
  const client = new RdpBackendClient({ executable: 'unused', args: [] });
  const internals = client as any;
  const oldLifecycle = client.beginStart('retry-session');
  const replacementLifecycle = client.beginStart('retry-session');
  const commands: Array<Record<string, unknown>> = [];
  internals.process = { killed: false, stdin: { writable: true } };
  internals.send = async (command: Record<string, unknown>) => {
    commands.push(command);
    return { type: 'ack', sessionId: command.sessionId, lifecycleId: command.lifecycleId };
  };

  await client.command('disconnect', 'retry-session', 'window-handle', undefined, oldLifecycle);

  assert.equal(client.currentLifecycleId('retry-session'), replacementLifecycle);
  assert.deepEqual(
    commands.map((command) => command.lifecycleId),
    [oldLifecycle],
  );
});

test('RDP ignores events from a superseded backend process', () => {
  const client = new RdpBackendClient({ executable: 'unused', args: [] });
  const events: Array<Record<string, unknown>> = [];
  client.onEvent((event) => events.push(event as Record<string, unknown>));
  const internals = client as any;
  const staleProcess = {};
  const currentProcess = {};
  internals.process = currentProcess;

  internals.handleLineForProcess(
    staleProcess,
    JSON.stringify({ type: 'connected', sessionId: 'stale-session' }),
  );
  internals.handleLineForProcess(
    currentProcess,
    JSON.stringify({ type: 'connected', sessionId: 'current-session' }),
  );

  assert.deepEqual(events, [{ type: 'connected', sessionId: 'current-session' }]);
});

test('RDP ignores terminal events from a superseded lifecycle in the current controller', () => {
  const client = new RdpBackendClient({ executable: 'unused', args: [] });
  const events: Array<Record<string, unknown>> = [];
  client.onEvent((event) => events.push(event as Record<string, unknown>));
  const oldLifecycle = client.beginStart('retry-session');
  const newLifecycle = client.beginStart('retry-session');
  const internals = client as any;
  internals.sessionIds.add('retry-session');

  internals.handleLine(
    JSON.stringify({
      type: 'disconnected',
      sessionId: 'retry-session',
      lifecycleId: oldLifecycle,
    }),
  );
  assert.equal(internals.sessionIds.has('retry-session'), true);
  assert.equal(events.length, 0);

  internals.handleLine(
    JSON.stringify({
      type: 'connected',
      sessionId: 'retry-session',
      lifecycleId: newLifecycle,
    }),
  );
  assert.deepEqual(events, [
    { type: 'connected', sessionId: 'retry-session', lifecycleId: newLifecycle },
  ]);
});

test('terminal RDP lifecycle events make the tab immediately reconnectable', () => {
  const client = new RdpBackendClient({ executable: 'unused', args: [] });
  const internals = client as any;
  const lifecycleId = client.beginStart('session-1');
  internals.sessionIds.add('session-1');
  internals.lifecycleGenerations.set('session-1', 3);
  internals.bounds.set('session-1', { x: 1, y: 2, width: 800, height: 600 });

  internals.handleLine(
    JSON.stringify({
      type: 'disconnected',
      sessionId: 'session-1',
      lifecycleId,
      lifecycleGeneration: 3,
    }),
  );

  assert.equal(client.hasSession('session-1'), false);
  assert.equal(internals.lifecycleIds.has('session-1'), false);
  assert.equal(internals.lifecycleGenerations.has('session-1'), false);
  assert.equal(internals.bounds.has('session-1'), false);
});

test(
  'a terminal native event drains only its own lifecycle and permits Retry',
  { timeout: 5000 },
  async () => {
    const fixture = `
    const {createInterface} = require('node:readline');
    let ended=false, staleCommands=0, otherShow;
    const emit = event => process.stdout.write(JSON.stringify(event)+'\\n');
    const reply = (command,type='ack') => emit({...command,type});
    createInterface({input:process.stdin}).on('line', line => {
      const c=JSON.parse(line);
      if(c.op==='shutdown') return reply(c);
      if(c.op==='start'){
        if(ended && c.sessionId==='desktop' && staleCommands) {
          return emit({...c,type:'error',message:'A dead lifecycle received another command'});
        }
        ended=false;
        return reply(c,'ready');
      }
      if(c.sessionId==='other') {
        otherShow=c;
        return;
      }
      if(ended) { staleCommands++; return reply(c); }
      if(c.op==='focus') {
        ended=true;
        emit({type:'disconnected',sessionId:c.sessionId,lifecycleId:c.lifecycleId,
          code:2308,message:'Synthetic connection closed.'});
        if(otherShow) reply(otherShow);
      }
    });
  `;
    const client = new RdpBackendClient({ executable: process.execPath, args: ['-e', fixture] });
    try {
      const profile = { host: 'desktop.example.test', port: 3389 };
      const start = (sessionId: string) =>
        client.start({ sessionId, profile } as Parameters<typeof client.start>[0], 'window');
      await start('desktop');
      await start('other');
      const old = client.currentLifecycleId('desktop')!;
      const bounds = { x: 20, y: 30, width: 800, height: 600 };
      const other = client.command('show', 'other', 'window', bounds);
      const pending = [
        client.input('desktop', old, { kind: 'release' }),
        client.resize({ sessionId: 'desktop', bounds }, 'window'),
        client.command('show', 'desktop', 'window', bounds),
        client.command('focus', 'desktop', 'window'),
      ];
      for (const result of await Promise.allSettled(pending)) {
        assert.equal(result.status, 'rejected');
        assert.match(String(result.reason), /Synthetic connection closed/);
      }
      assert.equal((await other).type, 'ack');
      assert.equal(client.currentLifecycleId('desktop'), undefined);
      assert.ok(client.hasSession('other'));

      assert.equal((await client.command('show', 'desktop', 'window', bounds)).type, 'ack');
      await client.resize({ sessionId: 'desktop', bounds }, 'window');
      await client.input('desktop', old, { kind: 'release' });
      await client.command('hide', 'desktop', 'window');
      await client.command('disconnect', 'desktop', 'window');
      assert.equal((await start('desktop')).type, 'ready');
      assert.notEqual(client.currentLifecycleId('desktop'), old);
      assert.ok(client.hasSession('desktop'));
    } finally {
      await client.dispose();
    }
  },
);

test('RDP request responses retain their lifecycle generation', async () => {
  const client = new RdpBackendClient({ executable: 'unused', args: [] });
  const events: Array<Record<string, unknown>> = [];
  client.onEvent((event) => events.push(event as Record<string, unknown>));
  const internals = client as any;
  const lifecycleId = client.beginStart('session-1');
  let command: Record<string, unknown> | undefined;
  const fakeProcess = {
    stdin: {
      write(payload: string, callback: (error?: Error | null) => void) {
        command = JSON.parse(payload) as Record<string, unknown>;
        callback();
        return true;
      },
    },
  };

  const response = internals.sendToProcess(fakeProcess, {
    op: 'start',
    requestId: 'request-1',
    sessionId: 'session-1',
    lifecycleId,
    lifecycleGeneration: 7,
  });
  assert.ok(command);
  internals.handleLine(
    JSON.stringify({ type: 'started', requestId: 'request-1', sessionId: 'session-1' }),
  );

  assert.equal((await response).lifecycleId, lifecycleId);
  assert.equal((await response).lifecycleGeneration, 7);
  assert.equal(events[0].lifecycleId, lifecycleId);
  assert.equal(events[0].lifecycleGeneration, 7);
  assert.equal(client.hasSession('session-1'), true);
  assert.equal(internals.sessionIds.has('session-1'), true);
  assert.equal(internals.lifecycleGenerations.get('session-1'), 7);
});

test('a rejected duplicate start cannot replace the active lifecycle identity', async () => {
  const client = new RdpBackendClient({ executable: 'unused', args: [] });
  const internals = client as any;
  internals.sessionIds.add('session-1');
  internals.lifecycleGenerations.set('session-1', 4);
  const fakeProcess = {
    stdin: {
      write(_payload: string, callback: (error?: Error | null) => void) {
        callback();
        return true;
      },
    },
  };

  const response = internals.sendToProcess(fakeProcess, {
    op: 'start',
    requestId: 'duplicate',
    sessionId: 'session-1',
    lifecycleGeneration: 9,
  });
  internals.handleLine(
    JSON.stringify({
      type: 'error',
      requestId: 'duplicate',
      sessionId: 'session-1',
      message: 'already running',
    }),
  );

  await assert.rejects(response, /already running/);
  assert.equal(client.hasSession('session-1'), true);
  assert.equal(internals.sessionIds.has('session-1'), true);
  assert.equal(internals.lifecycleGenerations.get('session-1'), 4);
});

test('RDP controller failure terminates every tracked lifecycle exactly once', () => {
  const client = new RdpBackendClient({ executable: 'unused', args: [] });
  const internals = client as any;
  const process = { exitCode: -1 };
  internals.process = process;
  internals.sessionIds.add('first');
  // The second lifecycle is still connecting and has not received its native start ack.
  internals.bounds.set('first', { x: 0, y: 0, width: 800, height: 600 });
  internals.lifecycleIds.set('first', 'lifecycle-first');
  internals.lifecycleIds.set('second', 'lifecycle-second');
  internals.lifecycleGenerations.set('first', 4);
  internals.lifecycleGenerations.set('second', 9);
  const events: Array<Record<string, unknown>> = [];
  client.onEvent((event) => events.push(event as Record<string, unknown>));

  internals.handleProcessFailure(process, 'controller crashed');
  internals.handleProcessFailure(process, 'duplicate close event');

  assert.deepEqual(
    events.map((event) => [
      event.type,
      event.sessionId,
      event.lifecycleId,
      event.lifecycleGeneration,
      event.code,
    ]),
    [
      ['exited', 'first', 'lifecycle-first', 4, -1],
      ['exited', 'second', 'lifecycle-second', 9, -1],
    ],
  );
  assert.equal(internals.sessionIds.size, 0);
  assert.equal(internals.bounds.size, 0);
  assert.equal(internals.lifecycleIds.size, 0);
  assert.equal(internals.lifecycleGenerations.size, 0);
});

test('failed RDP start disconnects the native attempt before forgetting the session', async () => {
  const client = new RdpBackendClient({ executable: 'unused', args: [] });
  const internals = client as any;
  const commands: Array<Record<string, unknown>> = [];
  const fakeProcess = { killed: false, stdin: { writable: true } };
  internals.process = fakeProcess;
  internals.send = async () => Promise.reject(new Error('start timed out'));
  internals.sendToProcess = async (_child: unknown, command: Record<string, unknown>) => {
    commands.push(command);
    return { type: 'ack', sessionId: command.sessionId };
  };

  await assert.rejects(
    client.start({ sessionId: 'late-session', profile: { host: 'server.test' } }, 'window'),
    /start timed out/,
  );

  assert.deepEqual(
    commands.map((command) => [command.op, command.sessionId]),
    [['disconnect', 'late-session']],
  );
  assert.equal(internals.sessionIds.has('late-session'), false);
});

test('RDP tracks a connecting lifecycle generation before controller startup', async () => {
  const client = new RdpBackendClient({ executable: 'unused', args: [] });
  const internals = client as any;
  const lifecycleId = client.beginStart('connecting-session');
  const events: Array<Record<string, unknown>> = [];
  client.onEvent((event) => events.push(event as Record<string, unknown>));
  internals.ensureProcess = async () => {
    const process = { killed: false, exitCode: -1 };
    internals.process = process;
    internals.handleProcessFailure(process, 'controller crashed');
    throw new Error('controller crashed');
  };

  await assert.rejects(
    client.start(
      { sessionId: 'connecting-session', profile: { host: 'server.test' } },
      'window',
      undefined,
      lifecycleId,
      12,
    ),
    /controller crashed/,
  );

  assert.deepEqual(events, [
    {
      type: 'exited',
      sessionId: 'connecting-session',
      lifecycleId,
      lifecycleGeneration: 12,
      code: -1,
      message: 'The RDP controller exited unexpectedly.',
    },
  ]);
  assert.equal(internals.lifecycleGenerations.has('connecting-session'), false);
});

test('RDP disposal emits terminal events and waits for graceful process exit', async () => {
  const client = new RdpBackendClient({ executable: 'unused', args: [] });
  const internals = client as any;
  const processEvents = new EventEmitter();
  const events: Array<Record<string, unknown>> = [];
  client.onEvent((event) => events.push(event as Record<string, unknown>));
  internals.sessionIds.add('vpn-session');
  let fakeProcess: any;
  fakeProcess = {
    killed: false,
    exitCode: null,
    signalCode: null,
    once: processEvents.once.bind(processEvents),
    removeListener: processEvents.removeListener.bind(processEvents),
    stdin: {
      writable: true,
      write(payload: string, callback: (error?: Error | null) => void) {
        const command = JSON.parse(payload) as Record<string, unknown>;
        callback();
        queueMicrotask(() =>
          internals.handleLineForProcess(
            fakeProcess,
            JSON.stringify({ type: 'ack', requestId: command.requestId }),
          ),
        );
        return true;
      },
      end() {
        fakeProcess.exitCode = 0;
        queueMicrotask(() => processEvents.emit('close'));
      },
    },
    kill() {
      fakeProcess.killed = true;
    },
  };
  internals.process = fakeProcess;

  let timeout: NodeJS.Timeout | undefined;
  try {
    await Promise.race([
      client.dispose(),
      new Promise<never>((_, reject) => {
        timeout = setTimeout(() => reject(new Error('RDP disposal timed out.')), 500);
      }),
    ]);
  } finally {
    if (timeout) clearTimeout(timeout);
  }

  assert.equal(fakeProcess.killed, false);
  assert.equal(internals.process, undefined);
  assert.deepEqual(
    events.filter((event) => event.type === 'exited'),
    [{ type: 'exited', sessionId: 'vpn-session' }],
  );
});

test('oversized RDP commands are rejected before touching the controller pipe', async () => {
  const client = new RdpBackendClient({ executable: 'unused', args: [] });
  const internals = client as any;
  let writes = 0;
  const process = {
    killed: false,
    stdin: {
      writable: true,
      write() {
        writes++;
        return true;
      },
    },
  };
  internals.process = process;

  await assert.rejects(
    internals.send({
      op: 'start',
      sessionId: 'oversized',
      profile: { host: 'server', password: 'x'.repeat(256 * 1024) },
    }),
    /too large/,
  );
  assert.equal(writes, 0);
  assert.equal(internals.pending.size, 0);
});

test('oversized RDP controller events fail closed before JSON parsing', async (t) => {
  t.mock.timers.enable({ apis: ['setTimeout'] });
  const client = new RdpBackendClient({ executable: 'unused', args: [] });
  const internals = client as any;
  let killed = false;
  const process = Object.assign(new EventEmitter(), {
    killed: false,
    exitCode: null as number | null,
    signalCode: null,
    stdin: { end() {} },
    kill() {
      killed = true;
      process.killed = true;
      process.exitCode = -1;
      queueMicrotask(() => process.emit('close'));
      return true;
    },
  });
  internals.sendToProcess = async () => {};
  internals.process = process;
  internals.sessionIds.add('session-1');
  internals.lifecycleGenerations.set('session-1', 3);
  const events: Array<Record<string, unknown>> = [];
  client.onEvent((event) => events.push(event as Record<string, unknown>));

  internals.readOutputForProcess(process, 'x'.repeat(256 * 1024 + 1));

  assert.equal(internals.process, process);
  assert.equal(internals.shutdownUnconfirmed, true);
  const disposing = internals.disposing;
  await new Promise<void>((r) => setImmediate(r));
  t.mock.timers.tick(10_001);
  await disposing;
  assert.equal(killed, true);
  assert.equal(internals.process, undefined);
  assert.equal(internals.outputBuffer, '');
  assert.deepEqual(events, [
    {
      type: 'exited',
      sessionId: 'session-1',
      lifecycleGeneration: 3,
      code: -1,
      message: 'The RDP controller exited unexpectedly.',
    },
  ]);
});
