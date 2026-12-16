// Linux only. See README for the private display, disposable profile and Secret Service.
const assert = require('node:assert/strict');
const { execFileSync } = require('node:child_process');
const fs = require('node:fs');
const http = require('node:http');
const os = require('node:os');
const path = require('node:path');
const { setTimeout: wait } = require('node:timers/promises');
const { _electron } = require('playwright-core');

const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'wormhole-dual-vpn-'));
const order = ['Stormshield', 'Fortinet'];
if (process.argv[2] === 'reverse') order.reverse();
const [first, second] = order;
const ssh = process.argv[4] === 'ssh' ? require('./ssh-release.cjs') : undefined;
const seconds = Number(process.argv[3] || 60);
assert(Number.isInteger(seconds) && seconds >= 1 && seconds <= 600);
const pidOf = (name) => Number(fs.readFileSync(path.join(directory, name + '.pid'), 'utf8'));

async function until(condition, label, timeout = 10000) {
  const end = Date.now() + timeout;
  while (!(await condition())) {
    if (Date.now() > end) throw new Error('Timed out waiting for ' + label);
    await wait(50);
  }
}

// Check the client end of the actual TCP stream. Identical mock dialers can reach
// every loopback port, so a successful HTTP response alone would miss a route swap.
function throughSidecar(socket, name) {
  const local = (port) => '0100007F:' + port.toString(16).toUpperCase().padStart(4, '0');
  const row = fs
    .readFileSync('/proc/net/tcp', 'utf8')
    .trim()
    .split('\n')
    .map((line) => line.trim().split(/\s+/))
    .find(
      (fields) => fields[1] === local(socket.remotePort) && fields[2] === local(socket.localPort),
    );
  const folder = '/proc/' + pidOf(name) + '/fd/';
  return (
    row &&
    fs.readdirSync(folder).some((fd) => {
      try {
        return fs.readlinkSync(folder + fd) === 'socket:[' + row[9] + ']';
      } catch {
        return false;
      }
    })
  );
}

async function appliance(provider, name) {
  const site = { provider, name, checks: 0, routes: 0, drops: 0, loads: 0, fault: '' };
  const seen = new WeakSet();
  site.server = http.createServer((request, response) => {
    if (!seen.has(request.socket)) {
      assert.ok(throughSidecar(request.socket, provider), name + ' bypassed its own sidecar');
      seen.add(request.socket);
      site.routes++;
    }
    const asset = request.url === '/data';
    if (request.url === '/favicon.ico') return response.writeHead(204).end();
    if (site.fault === 'page' || (asset && site.fault === 'asset')) {
      site.drops++;
      return request.socket.resetAndDestroy();
    }
    response.setHeader('Cache-Control', 'no-store');
    if (site.fresh) response.setHeader('Connection', 'close');
    if (asset) return response.end(String(++site.checks));
    site.loads++;
    response.setHeader('Content-Type', 'text/html; charset=utf-8');
    response.end(`<!doctype html><title>${name} · Loopback</title><style>
      body{margin:10%;color:#184449;background:#f6faf9;font:17px sans-serif}
      h1{font-size:38px;letter-spacing:-1px}small{font-weight:bold;letter-spacing:2px}
      output{display:block;font:bold 54px monospace;color:#107a6c}hr{border:1px solid #d5e8e4;margin:28px 0}
      </style><small>WORMHOLE QA · LOCAL MOCK</small><h1>${provider}</h1>
      <p>${name} · HTTP via SOCKS5</p><hr><output>…</output><p>Local responses</p>
      <script>async function check(){
        try { const r = await fetch('/data'); document.querySelector('output').textContent = await r.text() }
        catch { document.querySelector('output').textContent = 'Offline' }
        setTimeout(check, 120)
      } check()</script>`);
  });
  await new Promise((resolve) => site.server.listen(0, '127.0.0.1', resolve));
  site.port = site.server.address().port;
  return site;
}

async function seed(window, sites) {
  await window.evaluate(
    async (sites) => {
      const api = window.wormhole;
      await api.setPromptBeforeTunnelConnect(false);
      await api.setConfirmOnTabClose(false);
      await api.setConfirmOnWindowClose(false);
      await api.createTunnel({
        name: 'Alpha',
        kind: 4,
        settings: { Mode: 1, ProfileOvpn: 'client\ndev tun\nremote 127.0.0.1 1194\n' },
      });
      await api.createTunnel({
        name: 'Beta',
        kind: 2,
        settings: { Host: '127.0.0.1', Username: 'test', Password: crypto.randomUUID() },
      });
      const tunnels = await api.listTunnels();
      for (const { name, provider, port, protocol = 'http' } of sites) {
        const tunnel = tunnels.find(
          (t) => t.name === (provider === 'Stormshield' ? 'Alpha' : 'Beta'),
        );
        await api.createWorkspaceNode({
          parentId: '',
          name,
          kind: 'connection',
          protocol,
          host: '127.0.0.1',
          port,
          username: protocol === 'ssh' ? 'test' : '',
          inlinePasswordAction: protocol === 'ssh' ? 'set' : 'clear',
          inlinePassword: protocol === 'ssh' ? crypto.randomUUID() : '',
          sshAutoSudo: false,
          httpIgnoreCertErrors: null,
          tunnelEnabled: true,
          tunnelConfigId: tunnel.id,
          credentialMode: 0,
          credentialId: '',
          serialBaudRate: 9600,
          serialDataBits: 8,
          serialStopBits: 1,
          serialParity: 0,
          serialFlowControl: 0,
        });
      }
    },
    sites.map(({ name, provider, port, protocol }) => ({ name, provider, port, protocol })),
  );
  await window.reload();
  await window.getByText(sites[0].name, { exact: true }).first().waitFor();
  await wait(1500);
}

async function run() {
  const [a, sibling, b] = await Promise.all([
    appliance(first, 'Gateway A'),
    ssh ? undefined : appliance(first, 'Service A'),
    appliance(second, 'Gateway B'),
  ]);
  const sites = ssh
    ? [a, b, ...(await ssh.fixtures(first, second, throughSidecar))]
    : [a, sibling, b];
  const wrapper = (provider, binary) => {
    const file = path.join(directory, provider);
    fs.writeFileSync(
      file,
      '#!/bin/sh\necho $$ > "$0.pid"\nexec "$WORMHOLE_MOCK_DIR/' + binary + '" --mock\n',
      { mode: 0o700 },
    );
    return file;
  };
  fs.writeFileSync(
    path.join(directory, 'settings.json'),
    JSON.stringify({ AutoCheckForUpdates: false }),
  );
  let app;
  try {
    app = await _electron.launch({
      executablePath: path.resolve('node_modules/electron/dist/electron'),
      args: [
        ...(process.env.WORMHOLE_SOAK_NO_SANDBOX === '1' ? ['--no-sandbox'] : []),
        '--disable-background-networking',
        ...sites
          .filter((site) => site.pin)
          .map((site) => '--ignore-certificate-errors-spki-list=' + site.pin),
        '--user-data-dir=' + directory + '/profile',
        '.',
      ],
      env: {
        ...process.env,
        WORMHOLE_DATABASE: directory + '/wormhole.db',
        WORMHOLE_MOCK_DIR: path.resolve('dist-electron'),
        WORMHOLE_OVPNPROXY_PATH: wrapper('Stormshield', 'wormhole-ovpnproxy'),
        WORMHOLE_FORTIPROXY_PATH: wrapper('Fortinet', 'wormhole-fortiproxy'),
      },
    });
    const window = await app.firstWindow();
    window.setDefaultTimeout(10000);
    await wait(1600);
    await seed(window, sites);
    const shot = async (label) => {
      if (!process.env.SHOTS) return;
      await wait(500);
      execFileSync('import', [
        '-window',
        'root',
        path.resolve(process.env.SHOTS, first + '-' + label + '.png'),
      ]);
    };
    const tab = (site) => window.locator('button[role=tab][aria-label^="' + site.name + '."]');
    const pane = (site) =>
      window.locator('.connection-browser').filter({ hasText: site.name + ' · Loopback' });
    if (ssh) return await ssh.exercise({ app, window, sites, seconds, pane, until, pidOf, shot });
    for (const site of sites) {
      await window.getByText(site.name, { exact: true }).first().dblclick();
      await until(() => site.checks >= 2, site.name);
      await pane(site)
        .getByText(new RegExp(site.provider + ' ACTIVE'))
        .waitFor({ state: 'attached' });
    }
    assert.notEqual(pidOf(first), pidOf(second));
    await tab(b).press('Alt+Shift+ArrowRight');
    await tab(a).click();
    const original = pidOf(first);
    const originalRoutes = sites.map((site) => site.routes);
    for (let elapsed = 0; elapsed < seconds; elapsed += 5) {
      const counts = sites.map((site) => site.checks);
      await wait(Math.min(5, seconds - elapsed) * 1000);
      for (const [i, s] of sites.entries()) assert(s.checks > counts[i], s.name + ' stopped');
    }
    const active = (site) =>
      pane(site)
        .getByText(new RegExp(site.provider + ' ACTIVE'))
        .waitFor({ state: 'attached' });
    const othersHealthy = async () => {
      const counts = [sibling.checks, b.checks];
      await until(() => sibling.checks > counts[0] && b.checks > counts[1], 'unaffected sessions');
      await active(sibling);
      await active(b);
      assert.equal(pidOf(first), original);
    };

    assert.deepEqual(
      sites.map((site) => site.routes),
      originalRoutes,
      'existing connections were replaced',
    );
    await shot('healthy');
    console.log(
      'Concurrent checks',
      first,
      second,
      seconds,
      sites.map((s) => s.checks),
    );
    a.fault = 'asset';
    await until(() => a.drops >= 3, 'failed resources');
    await pane(a)
      .getByText(/Resource unavailable/)
      .waitFor();
    await othersHealthy();
    await shot('resources');
    a.fault = '';
    await active(a);
    assert.equal(a.loads, 1, 'a successful resource retry recovers without navigation');

    a.fault = 'page';
    await pane(a).getByRole('button', { name: 'Reload', exact: true }).click();
    const retry = window.getByRole('button', { name: 'Reload page', exact: true });
    await retry.waitFor();
    const failed = window.locator('.connection-browser').filter({ has: retry });
    await failed.getByText(/Page unavailable/).waitFor();
    await othersHealthy();
    for (let i = 0; i < 2; i++) {
      const before = a.drops;
      await retry.click();
      await until(() => a.drops > before, 'reload');
      await retry.waitFor();
    }
    a.fault = '';
    // A real socket reset can surface as ERR_EMPTY_RESPONSE through SOCKS.
    // Inject specific Chromium failures only for the next two local documents.
    await app.evaluate(async ({ webContents }, port) => {
      const url = 'http://127.0.0.1:' + port + '/';
      const guest = webContents.getAllWebContents().find((c) => c.getURL() === url);
      const failures = ['TimedOut', 'ConnectionReset'];
      guest.debugger.attach('1.3');
      guest.debugger.on('message', async (_event, method, params) => {
        if (method !== 'Fetch.requestPaused') return;
        const errorReason = failures.shift();
        await guest.debugger.sendCommand('Fetch.failRequest', {
          requestId: params.requestId,
          errorReason,
        });
        if (!failures.length) guest.debugger.detach();
      });
      await guest.debugger.sendCommand('Fetch.enable', {
        patterns: [{ urlPattern: url, resourceType: 'Document' }],
      });
    }, a.port);
    for (const message of ['The connection timed out.', 'The connection was reset.']) {
      await retry.click();
      await failed.getByText(message, { exact: true }).waitFor();
      await failed.getByText(/Page unavailable/).waitFor();
      await othersHealthy();
    }
    await shot('failed');
    const prior = a.checks;
    await retry.click();
    await until(() => a.checks > prior, 'page recovered');
    await pane(a)
      .getByText(new RegExp(first + ' ACTIVE'))
      .waitFor();
    await shot('recovered');
    const healthy = a.checks;
    const stopping = pidOf(second);
    assert.equal(
      fs.readlinkSync('/proc/' + stopping + '/exe'),
      path.resolve(
        'dist-electron',
        second === 'Stormshield' ? 'wormhole-ovpnproxy' : 'wormhole-fortiproxy',
      ),
    );
    process.kill(stopping, 'SIGTERM');
    await pane(b).getByRole('button', { name: 'VPN disconnected. Reconnect?' }).waitFor();
    await until(() => a.checks > healthy + 3, 'surviving tunnel');
    await shot('disconnected');
    const frozen = b.checks;
    await wait(600);
    assert.equal(b.checks, frozen);
    await pane(b).getByRole('button', { name: 'VPN disconnected. Reconnect?' }).click();
    await until(() => b.checks > frozen, 'tunnel recovery');
    await active(b);
    const beforeClose = a.checks;
    await window.getByRole('button', { name: 'Close ' + sibling.name, exact: true }).click();
    await until(() => a.checks > beforeClose + 3, 'remaining lease');
    assert.equal(pidOf(first), original);
    console.log(
      'Reconnected',
      sites.map(({ name, checks, routes, loads }) => ({ name, checks, routes, loads })),
    );
  } finally {
    await app?.close();
    for (const s of sites) {
      s.server.closeAllConnections?.();
      s.server.close();
    }
  }
}
run().catch((error) => {
  console.error(error);
  process.exitCode = 1;
});
