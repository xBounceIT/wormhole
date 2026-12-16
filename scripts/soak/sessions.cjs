const { _electron } = require('playwright-core');
const fs = require('node:fs');
const path = require('node:path');
const wait = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
// Linux-only QA fixture. Run on a private display with a disposable Secret Service.
const { execFileSync } = require('node:child_process'),
  assert = require('node:assert/strict');
const bursts = Number(process.argv[4] || 1);
assert(Number.isSafeInteger(bursts) && bursts > 0 && bursts <= 500);
const cycles = Number(process.argv[3] || 3),
  mode = process.argv[2] || 'mixed';
assert(
  ['mixed', 'ssh', 'browser'].includes(mode) &&
    Number.isSafeInteger(cycles) &&
    cycles > 0 &&
    cycles <= 500,
);
const probeStatus = Number(process.env.HTTP_PROBE_STATUS || 0);
assert(!probeStatus || ([200, 503].includes(probeStatus) && mode === 'mixed' && cycles === 1));
const dir = fs.mkdtempSync(path.join(require('node:os').tmpdir(), 'wormhole-soak-'));
async function main() {
  const {
      Server,
      utils: { generateKeyPairSync },
    } = require('ssh2'),
    http = require('node:http');
  const { private: privateKey } = generateKeyPairSync('ed25519');
  let channel,
    peer,
    shells = 0,
    hits = 0;
  const ssh = new Server({ hostKeys: [privateKey] }, (client) => {
    client
      .on('error', () => {})
      .on('authentication', (ctx) =>
        ctx.method === 'password' && ctx.username === 'test'
          ? ctx.accept()
          : ctx.reject(['password']),
      )
      .on('ready', () =>
        client.on('session', (accept) =>
          accept()
            .on('pty', (a) => a())
            .on('window-change', (a) => a?.())
            .on('shell', (a) => {
              const ch = (channel = a());
              peer = client;
              shells++;
              ch.on('error', () => {})
                .on('data', () => {})
                .on('close', () => {
                  if (channel === ch) channel = null;
                });
              ch.write('SSH loopback ready\r\n');
            }),
        ),
      );
  });
  // The HTTP probe uses identical responses apart from status, in groups
  // of four with the same server-side delay even for a backgrounded guest.
  let trigger,
    probeDone = false,
    requests = 0;
  const probePage = `<script>
    fetch('/start').then(async () => {
      for (let i = 0; i < 24; i++) {
        // Chromium may serialize simultaneous requests for an identical path.
        await Promise.all(Array.from({length: 4}, (_, n) => fetch('/check/' + (4*i+n)).then(r => r.text())));
      }
      await fetch('/done');
    });
  </script>`;
  const web = http.createServer((req, res) => {
    if (req.url === '/favicon.ico') return res.writeHead(204).end();
    hits++;
    res.setHeader('Cache-Control', 'no-store');
    if (probeStatus) {
      if (req.url === '/start') {
        trigger = () => res.end('begin');
        return;
      }
      if (req.url.startsWith('/check/')) {
        requests++;
        setTimeout(() => res.writeHead(probeStatus).end('loopback'), 100);
        return;
      }
      if (req.url === '/done') {
        probeDone = true;
        return res.end('done');
      }
      return res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' }).end(probePage);
    }
    res.setHeader('Content-Type', 'text/html; charset=utf-8');
    res.end(
      '<html><head><title>Loopback</title></head><body style="font:20px sans-serif;background:#162637;color:white;padding:3em"><h1>Browser loopback</h1><p>Wormhole QA · HTTP 200 · synthetic traffic</p><p id="count"></p><script>let i=0;setInterval(async()=>{await (await fetch("/ping")).text();document.querySelector("#count").textContent=++i+" local checks"},250)</script></body></html>',
    );
  });
  const listen = (s) => new Promise((r) => s.listen(0, '127.0.0.1', () => r(s.address().port)));
  const [sshPort, httpPort] = await Promise.all([listen(ssh), listen(web)]);

  const seed = async (w) => {
    w.setDefaultTimeout(5000);
    await wait(1300);

    await w.evaluate(() =>
      window.wormhole.createTunnel({
        name: 'Synthetic OpenVPN',
        kind: 1,
        settings: { ProfileOvpn: 'client\ndev tun\nremote 127.0.0.1 1194\n' },
      }),
    );

    const tunnelConfigId = (await w.evaluate(() => window.wormhole.listTunnels()))[0].id;
    for (const protocol of ['ssh', 'http']) {
      await w.evaluate(
        ({ protocol, tunnelConfigId, sshPort, httpPort, mode }) =>
          window.wormhole.createWorkspaceNode({
            parentId: '',
            name: protocol === 'ssh' ? 'SSH loopback' : 'Browser loopback',
            kind: 'connection',
            protocol,
            host: '127.0.0.1',
            port: protocol === 'ssh' ? sshPort : httpPort,
            username: protocol === 'ssh' ? 'test' : '',
            inlinePasswordAction: protocol === 'ssh' ? 'set' : 'clear',
            inlinePassword: protocol === 'ssh' ? crypto.randomUUID() : '',
            sshAutoSudo: false,
            httpIgnoreCertErrors: null,
            tunnelEnabled: mode === 'mixed',
            tunnelConfigId: mode === 'mixed' ? tunnelConfigId : '',
            credentialMode: 0,
            credentialId: '',
            serialBaudRate: 9600,
            serialDataBits: 8,
            serialStopBits: 1,
            serialParity: 0,
            serialFlowControl: 0,
          }),
        { protocol, tunnelConfigId, sshPort, httpPort, mode },
      );
    }
    await w.evaluate(async () => {
      await wormhole.setPromptBeforeTunnelConnect(false);
      await wormhole.setConfirmOnTabClose(false);
      await wormhole.setConfirmOnWindowClose(false);
    });
    await w.reload();
    await w.getByText('SSH loopback', { exact: true }).first().waitFor();
    await wait(1800);
  };
  fs.writeFileSync(
    dir + '/settings.json',
    JSON.stringify({
      AutoCheckForUpdates: false,
      PromptBeforeTunnelConnect: false,
      ConfirmOnTabClose: false,
    }),
  );
  fs.writeFileSync(dir + '/mock', '#!/bin/sh\nexec "$WORMHOLE_SOAK_BINARY" --mock\n', {
    mode: 0o700,
  });
  try {
    const app = await _electron.launch({
      executablePath: path.resolve('node_modules/electron/dist/electron'),
      args: [
        ...(process.env.WORMHOLE_SOAK_NO_SANDBOX === '1' ? ['--no-sandbox'] : []),
        '--disable-background-networking',
        '--user-data-dir=' + dir + '/profile',
        '.',
      ],
      env: {
        ...process.env,
        WORMHOLE_SOAK_BINARY: path.resolve('dist-electron/wormhole-ovpnproxy'),
        WORMHOLE_DATABASE: dir + '/wormhole.db',
        WORMHOLE_OVPNPROXY_PATH: dir + '/mock',
      },
    });
    try {
      const w = await app.firstWindow();
      await seed(w);
      await exercise(app, w);
    } finally {
      peer?.end();
      await app.close();
    }
  } finally {
    ssh.close();
    web.close();
  }

  async function exercise(app, w) {
    const browser = mode !== 'ssh',
      terminal = mode !== 'browser';
    const time = () => performance.now(),
      start = time();
    const mainPid = app.process().pid,
      uiPid = await app.evaluate(({ BrowserWindow }) =>
        BrowserWindow.getAllWindows()[0].webContents.getOSProcessId(),
      );
    const ticks = Number(execFileSync('getconf', ['CLK_TCK']));
    const samples = [],
      passes = [],
      stats = {};
    const pageKiB = Number(execFileSync('getconf', ['PAGESIZE'])) / 1024;
    function belongsToApp(pid) {
      while (pid > 1) {
        if (pid === mainPid) return true;
        const stat = fs.readFileSync('/proc/' + pid + '/stat', 'utf8');
        pid = Number(stat.slice(stat.lastIndexOf(')') + 2).split(' ')[1]);
      }
      return false;
    }

    let phase = 'start',
      i = 0;
    let unreadableFdSamples = 0;
    function snapshot() {
      const live = {};
      for (const file of fs.readdirSync('/proc')) {
        if (!/^\d+$/.test(file)) continue;
        try {
          const pid = Number(file),
            stat = fs.readFileSync('/proc/' + file + '/stat', 'utf8').split(' ');
          const type = stat[1];
          if (!/^\((electron|wormhole)/.test(type)) continue;
          if (!belongsToApp(pid)) continue;
          const cmd = fs.readFileSync('/proc/' + file + '/cmdline', 'utf8');
          const role =
            pid === mainPid
              ? 'main'
              : pid === uiPid
                ? 'renderer'
                : cmd.includes('--type=gpu-process')
                  ? 'GPU'
                  : cmd.includes('--type=renderer')
                    ? 'guests'
                    : type.includes('ovpn')
                      ? 'ovpn'
                      : type.includes('wormhole')
                        ? cmd.split('--operation\0')[1]?.split('\0')[0]
                        : undefined;
          if (
            !role ||
            ![
              'main',
              'renderer',
              'GPU',
              'guests',
              'ovpn',
              'serve',
              'ssh',
              'browser-relay',
            ].includes(role)
          )
            continue;

          const rss = Number(stat[23]) * pageKiB,
            cpu = ((Number(stat[13]) + Number(stat[14])) * 1000) / ticks;
          // Linux can revoke access to /proc/<pid>/fd before a child becomes
          // a zombie. Keep the CPU and RSS sample and identify the missing
          // descriptor count explicitly, without reporting a false zero.
          let fds = null;
          try {
            fds = fs.readdirSync('/proc/' + file + '/fd').length;
          } catch (error) {
            if (!['EACCES', 'ENOENT', 'ESRCH'].includes(error.code)) throw error;
            unreadableFdSamples++;
          }
          live[pid] = { role, rss, cpu, fds };
          const entry = (stats[role] ??= { rss: 0, cpu: 0, byPid: {} });
          entry.byPid[pid] ??= samples.length ? 0 : cpu;
          entry.cpu += cpu - entry.byPid[pid];
          entry.byPid[pid] = cpu;
        } catch (e) {
          if (!['ENOENT', 'ESRCH'].includes(e.code)) throw e;
        }
      }
      for (const role of Object.keys(stats))
        stats[role].rss = Math.max(
          stats[role].rss,
          Object.values(live)
            .filter((v) => v.role === role)
            .reduce((n, v) => n + v.rss, 0),
        );
      samples.push({ i, phase, ms: Math.round(time() - start), live });
    }
    const lag = () => {
      globalThis.lags = [];
      let t = performance.now();
      // Stop from the timer itself. A debugger evaluation may interrupt Node
      // after it selected a timer callback but before it calls it.
      const timer = setInterval(() => {
        if (globalThis.stopLag) return clearInterval(timer);
        const now = performance.now();
        globalThis.lags.push(Math.max(0, now - t - 10));
        t = now;
      }, 10);
    };
    const markProbe = () => {
      globalThis.mark = globalThis.lags.length;
    };
    const probeLag = () => {
      const v = globalThis.lags.slice(globalThis.mark).sort((a, b) => a - b);
      const p = (n) => v[Math.ceil(n * v.length) - 1];
      return {
        n: v.length,
        p95: p(0.95),
        p99: p(0.99),
        max: p(1),
        over50: v.filter((ms) => ms >= 50).length,
        over100: v.filter((ms) => ms >= 100).length,
      };
    };
    const quantiles = () => {
      globalThis.stopLag = true;
      const v = globalThis.lags.sort((a, b) => a - b);
      return [v.length, ...[0.95, 0.99, 1].map((p) => v[Math.ceil(p * v.length) - 1])];
    };
    await app.evaluate(lag);
    await w.evaluate(lag);
    await w.evaluate(() => {
      window.counts = { bytes: 0, errors: 0 };
      wormhole.onSshEvent((e) => {
        if (e.type === 'terminal-output')
          counts.bytes +=
            (e.data.length * 3) / 4 - (e.data.endsWith('==') ? 2 : e.data.endsWith('=') ? 1 : 0);
        if (e.type === 'error' || e.type === 'reconnect-failed') counts.errors++;
      });
    });
    const until = async (ready, ms = 5000) => {
      const end = time() + ms;
      while (!ready()) {
        if (time() > end) throw Error('timeout ' + phase);
        await wait(10);
      }
    };
    // Use only on a dedicated Xvfb display. The guest is a native WebContentsView.
    const shot = (name) => {
      if (process.env.SHOTS && i === 1)
        execFileSync('import', ['-window', 'root', path.resolve(process.env.SHOTS, name + '.png')]);
    };
    const poll = setInterval(snapshot, 200);
    snapshot();
    const memory = () =>
      app.evaluate(async () => {
        const { heapUsed, external, arrayBuffers } = process.memoryUsage();
        return {
          heapUsed,
          external,
          arrayBuffers,
          privateKiB: (await process.getProcessMemoryInfo()).private,
          resources: process.getActiveResourcesInfo().length,
        };
      });
    const initial = await memory();

    const data = Buffer.from(
      'Wormhole SSH loopback • synthetic PTY burst 0123456789       \r\n'.repeat(32768),
    );
    // A terminal status report traverses the real xterm parser, IPC and SSH
    // return path. A socket write completing would not prove presentation.
    const sendBurst = async () => {
      const ch = channel;
      let answer = '';
      const done = new Promise((resolve, reject) => {
        const timeout = setTimeout(() => reject(Error('DSR timeout')), 20000);
        const reply = (chunk) => {
          answer = (answer + chunk).slice(-128);
          if (answer.includes('\x1b[0n')) {
            clearTimeout(timeout);
            ch.off('data', reply);
            resolve();
          }
        };
        ch.on('data', reply);
      });
      const t = time();
      ch.write(data);
      ch.write('\x1b[5n');
      await done;
      return time() - t;
    };
    try {
      for (i = 1; i <= cycles; i++) {
        phase = 'open';
        const row = { i };
        const t = time(),
          h = hits;
        if (browser) {
          await w.getByText('Browser loopback', { exact: true }).first().dblclick();
          await until(() => hits > h + 1);
          if (mode === 'mixed')
            await w
              .getByText(/OpenVPN ACTIVE/)
              .first()
              .waitFor({ state: 'attached' });
        }
        if (terminal) {
          await w.getByText('SSH loopback', { exact: true }).first().dblclick();
          await until(() => !!channel);
          await w.locator('.xterm').first().waitFor({ state: 'attached' });
        }
        row.openMs = time() - t;
        phase = 'active';
        await wait(200);
        snapshot();
        const live = Object.values(samples.at(-1).live);
        assert.equal(
          live.some((p) => p.role === 'ovpn'),
          mode === 'mixed',
        );
        if (mode === 'mixed') assert(live.some((p) => p.role === 'browser-relay'));
        if (terminal) {
          const before = await w.evaluate(() => counts.bytes);
          if (probeStatus) {
            await until(() => !!trigger);
            await Promise.all([app.evaluate(markProbe), w.evaluate(markProbe)]);
            trigger();
          }
          row.burstMs = 0;
          row.bytes = data.length * bursts;
          for (let n = 0; n < bursts; n++) {
            if (n) await wait(500);
            row.burstMs += await sendBurst();
          }
          assert((await w.evaluate(() => counts.bytes)) - before >= row.bytes);
          if (probeStatus) {
            await until(() => probeDone, 15_000);
            const [main, ui] = await Promise.all([app.evaluate(probeLag), w.evaluate(probeLag)]);
            const logs = path.join(dir, 'logs');
            let events = 0;
            for (const name of fs
              .readdirSync(logs)
              .filter((name) => /^wormhole-\d{8}\.log$/.test(name))) {
              const lines = fs.readFileSync(path.join(logs, name), 'utf8').split('\n');
              events += lines.filter((line) =>
                line.includes('Browser HTTP request failed '),
              ).length;
            }
            assert.equal(requests, 96);
            assert.equal(events, probeStatus === 503 ? 96 : 0);
            row.probe = { status: probeStatus, requests, events, main, ui };
          }
          shot('ssh');
        } else await wait(1000);
        if (browser) {
          if (terminal)
            await w
              .locator(
                'button[title^="Browser loopback. Drag"],button[aria-label^="Browser loopback. Drag"]',
              )
              .first()
              .click();
          await wait(200);
          shot('browser');
        }
        if (mode === 'mixed' && i === 1 && process.env.RECONNECT) {
          phase = 'reconnect';
          const count = shells;
          peer.end();
          await until(() => shells > count, 17000);
          row.reconnectedMs = await sendBurst();
        }
        if (terminal && i === cycles) {
          phase = 'cancel';
          channel.write(data);
          await wait(20);
        }
        phase = 'close';
        const end = time();
        if (terminal) {
          await w
            .locator('button[title="Close SSH loopback"],button[aria-label="Close SSH loopback"]')
            .click();
          await until(() => !channel);
        }
        if (browser)
          await w
            .locator(
              'button[title="Close Browser loopback"],button[aria-label="Close Browser loopback"]',
            )
            .click();
        await w.getByText('No active sessions', { exact: true }).waitFor();
        row.closeMs = time() - end;
        row.http = hits - h;
        phase = 'idle';
        await wait(700);
        snapshot();
        row.memory = await memory();
        passes.push(row);
        console.error(i, Math.round(row.burstMs || 0), row.http);
      }
      phase = 'settled';
      await wait(4000);
      snapshot();
      assert(
        !Object.values(samples.at(-1).live).some((p) => p.role === 'ovpn'),
        'sidecar survived teardown',
      );
      const settled = await memory();
      const mainLag = await app.evaluate(quantiles),
        uiLag = await w.evaluate(quantiles);
      const counts = await w.evaluate(() => window.counts);
      assert.equal(counts.errors, 0);
      const seconds = (time() - start) / 1000;
      const idle = [];
      if (process.env.LONG_IDLE === '1') {
        phase = 'long-idle';
        let previous = 4;
        for (const afterSeconds of [10, 20, 30, 60]) {
          await wait((afterSeconds - previous) * 1000);
          previous = afterSeconds;
          snapshot();
          idle.push({ afterSeconds, memory: await memory(), live: samples.at(-1).live });
        }
      }
      const file = path.join(dir, 'profile', 'memory-samples.ndjson');
      const diagnostics = [];
      if (process.env.WORMHOLE_MEMORY_DIAGNOSTICS === '1') {
        for (const line of fs.readFileSync(file, 'utf8').trim().split('\n')) {
          const record = JSON.parse(line);
          assert(Object.values(record).every(Number.isSafeInteger));
          diagnostics.push(record);
        }
      } else assert(!fs.existsSync(file));

      console.log(
        JSON.stringify({
          mode,
          cycles,
          bursts,
          diagnostics,
          initial,
          settled,
          seconds,
          idle,
          shells,
          hits,
          counts,
          mainLag,
          uiLag,
          stats,
          passes,
          samples,
          unreadableFdSamples,
        }),
      );
    } finally {
      clearInterval(poll);
    }
  }
}
main()
  .catch((e) => {
    console.error(e.message.slice(0, 500));
    process.exitCode = 1;
  })
  .finally(() => fs.rmSync(dir, { recursive: true, force: true }));
