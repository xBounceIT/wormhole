// Companion to dual-vpn.cjs. Private, loopback-only servers. No shell commands.
const assert = require('node:assert/strict');
const { execFileSync } = require('node:child_process');
const fs = require('node:fs');
const http2 = require('node:http2');
const { X509Certificate, createHash } = require('node:crypto');
const net = require('node:net');
const { setTimeout: wait } = require('node:timers/promises');
const { Server, utils } = require('ssh2');

async function listen(site) {
  await new Promise((resolve) => site.server.listen(0, '127.0.0.1', resolve));
  site.port = site.server.address().port;
  return site;
}

function terminal(provider, name, throughSidecar) {
  const site = { provider, name, protocol: 'ssh', shells: 0, replies: 0 };
  const ssh = new Server({ hostKeys: [utils.generateKeyPairSync('ed25519').private] }, (client) => {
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
            .on('pty', (accept) => accept())
            .on('window-change', (accept) => accept?.())
            .on('shell', (accept) => {
              const channel = (site.channel = accept());
              site.shells++;
              let input = '';
              channel
                .on('error', () => {})
                .on('data', (chunk) => {
                  input = (input + chunk).slice(-128);
                  if (input.includes('\x1b[0n')) {
                    site.replies++;
                    input = '';
                  }
                })
                .on('close', () => {
                  if (site.channel === channel) site.channel = undefined;
                });
              channel.write(provider + ' · local SSH ready\r\n');
            }),
        ),
      );
  });
  site.server = net.createServer((socket) => {
    assert.ok(throughSidecar(socket, provider), name + ' bypassed its sidecar');
    // Approximate the two observed ready-to-shell intervals on loopback.
    setTimeout(() => ssh.injectSocket(socket), name === 'SSH A' ? 773 : 1892);
  });
  return listen(site);
}

function multiplexed(provider, throughSidecar) {
  // Keep the self-signed certificate and private key in memory.
  const pem = execFileSync(
    'openssl',
    [
      'req',
      '-x509',
      '-newkey',
      'ec',
      '-pkeyopt',
      'ec_paramgen_curve:prime256v1',
      '-nodes',
      '-subj',
      '/CN=localhost',
      '-addext',
      'subjectAltName=IP:127.0.0.1',
      '-days',
      '1',
      '-keyout',
      '-',
      '-out',
      '-',
    ],
    { stdio: ['ignore', 'pipe', 'ignore'] },
  );
  const site = { provider, name: 'Multiplex A', protocol: 'https', sockets: 0, held: [] };
  site.pin = createHash('sha256')
    .update(new X509Certificate(pem).publicKey.export({ type: 'spki', format: 'der' }))
    .digest('base64');
  site.server = http2.createSecureServer({ key: pem, cert: pem }, (req, res) => {
    assert.equal(req.httpVersionMajor, 2);
    res.setHeader('Cache-Control', 'no-store');
    if (req.url === '/favicon.ico') return res.writeHead(204).end();
    if (req.url.startsWith('/resource/')) {
      if (site.interrupt) res.write('x'); // A started response cannot be retried transparently.
      site.held.push(res);
      return;
    }
    res.setHeader('Content-Type', 'text/html');
    res.end(`<!doctype html><title>Multiplex A</title><output>Ready</output>
       <script>async function burst() {
         const results = await Promise.all(Array.from({length:11}, async (_,i) =>
           (await fetch('/resource/'+i)).text()));
         return results.join('');
       }</script>`);
  });
  site.server.on('connection', (socket) => {
    assert.ok(throughSidecar(socket, provider), 'HTTPS bypassed its sidecar');
    site.sockets++;
    site.activeSocket = socket;
  });
  return listen(site);
}

exports.fixtures = async (first, second, throughSidecar) =>
  Promise.all([
    terminal(first, 'SSH A', throughSidecar),
    terminal(second, 'SSH B', throughSidecar),
    multiplexed(first, throughSidecar),
  ]);

exports.exercise = async ({ app, window, sites, seconds, pane, until, pidOf, shot }) => {
  const [web, other, a, b, h2] = sites;
  const open = (site) => window.getByText(site.name, { exact: true }).first().dblclick();
  const close = (site) =>
    window.getByRole('button', { name: 'Close ' + site.name, exact: true }).click();
  const select = (site) =>
    window.locator('button[role=tab][aria-label^="' + site.name + '."]').click();
  const confirm = async (site) => {
    const prior = site.replies;
    site.channel.write('\x1b[5n');
    await until(() => site.replies > prior, site.name + ' terminal reply');
  };
  const guest = (action) =>
    app.evaluate(
      async ({ webContents }, { port, action }) => {
        const page = webContents
          .getAllWebContents()
          .find((c) => c.getURL() === 'https://127.0.0.1:' + port + '/');
        if (!page) return false;
        return page.executeJavaScript(action);
      },
      { port: h2.port, action },
    );
  await open(a);
  await until(() => !!a.channel, 'SSH A');
  const initial = pidOf(a.provider);
  const started = Date.now();
  await confirm(a);
  await open(web);
  await until(() => web.checks >= 2, 'HTTP A');
  await open(h2);
  await until(() => guest("typeof burst === 'function'"), 'HTTP/2 A');
  await select(web);
  await app.evaluate(
    async ({ webContents }, ports) => {
      const monitored = webContents
        .getAllWebContents()
        .filter((c) => ports.includes(Number(new URL(c.getURL() || 'about:blank').port)));
      if (monitored.length !== 2) throw Error('Missing Browser guest');
      globalThis.fixtureFailures = [];
      for (const c of monitored) {
        c.debugger.attach('1.3');
        c.debugger.on('message', (_event, method, p) => {
          if (method === 'Network.loadingFailed' && !p.canceled)
            globalThis.fixtureFailures.push(p.errorText);
        });
        await c.debugger.sendCommand('Network.enable');
      }
    },
    [web.port, h2.port],
  );
  const burst = async () => {
    await guest(
      "window.result = ''; burst().then(v=>window.result=v,()=>window.result='failed'); true",
    );
    await until(() => h2.held.length === 11, 'eleven overlapping requests');
  };
  const finished = () =>
    until(() => guest("window.result === 'xxxxxxxxxxx'"), 'eleven completed responses');
  const sockets = h2.sockets;
  await wait(Math.max(0, started + seconds * 1000 - Date.now()));
  for (const keepBrowser of [false, true]) {
    const initialChecks = web.checks;
    await open(b);
    await until(() => !!b.channel, 'SSH B');
    const connectedAt = Date.now();
    const second = pidOf(b.provider);
    assert.notEqual(initial, second);
    await confirm(b);
    if (keepBrowser) {
      await open(other);
      await until(() => other.checks >= 2, 'Browser B');
    }
    await select(web);
    await wait(Math.max(0, connectedAt + 2750 - Date.now()));
    // Hold eleven in-flight subresources on the original multiplexed connection.
    await burst();
    assert.equal(h2.sockets, sockets);
    await wait(Math.max(0, connectedAt + 3086 - Date.now()));
    const before = web.loads;
    const routes = web.routes;
    const began = Date.now();
    // Cause fresh HTTP/1.1 sockets during release while HTTP/2 streams are busy.
    web.fresh = true;
    await Promise.all([
      close(b),
      pane(web)
        .getByRole('button', { name: 'Reload', exact: true })
        .evaluate((button) => button.click()),
    ]);
    await until(() => !b.channel, 'SSH B closed');
    await until(() => web.loads > before, 'Browser A reloaded');
    if (!keepBrowser)
      await until(() => !fs.existsSync('/proc/' + second), 'final B lease released');
    const duration = Date.now() - began;
    await wait(Math.max(0, began + 832 - Date.now()));
    const loads = web.loads;
    await pane(web).getByRole('button', { name: 'Reload', exact: true }).click();
    await until(() => web.loads > loads, 'second reload');
    for (const response of h2.held.splice(0)) {
      assert(!response.destroyed, 'HTTP/2 stream lost on SSH release');
      response.end('x');
      await wait(348);
    }
    await finished();
    assert.equal(h2.sockets, sockets, 'HTTP/2 connection replaced');
    assert(web.routes > routes, 'missing fresh HTTP sockets');
    web.fresh = false;
    const checks = web.checks;
    await until(() => web.checks > checks + 2, 'HTTP A kept polling');
    assert.equal(pidOf(a.provider), initial);
    assert.equal(a.shells, 1);
    assert.equal(b.shells, keepBrowser ? 2 : 1);
    await select(a);
    await confirm(a);
    await select(web);
    await pane(web)
      .getByText(new RegExp(web.provider + ' ACTIVE'))
      .waitFor();
    if (keepBrowser) {
      const previous = other.checks;
      await until(() => other.checks > previous + 2, 'surviving lease on B');
      assert.equal(pidOf(b.provider), second);
      await window
        .locator('button[role=tab][aria-label^="' + other.name + '."]')
        .press('Alt+Shift+ArrowRight');
      await select(web);
      await shot('ssh-release');
      await close(other);
      await until(() => !fs.existsSync('/proc/' + second), 'remaining Browser B released');
    }
    assert.deepEqual(await app.evaluate(() => globalThis.fixtureFailures), []);
    console.log({
      first: a.provider,
      second: b.provider,
      keepBrowser,
      elapsedMs: connectedAt - started,
      sshAliveMs: began - connectedAt,
      closeMs: duration,
      requests: web.checks - initialChecks,
      reloads: web.loads - before,
      streams: 11,
      failures: 0,
    });
  }

  // Distinguish a remote shell exit from the close-command case.
  await open(b);
  await until(() => !!b.channel, 'third SSH B');
  const last = pidOf(b.provider);
  b.channel.exit(0);
  b.channel.end();
  await until(() => !fs.existsSync('/proc/' + last), 'B released after clean shell exit');
  await select(a);
  await confirm(a);
  assert.equal(a.shells, 1);
  assert.deepEqual(await app.evaluate(() => globalThis.fixtureFailures), []);

  // Positive control, independent of B. Reset one local origin socket under
  // eleven partially delivered responses. Record the actual Chromium result.
  h2.interrupt = true;
  await select(h2);
  await burst();
  await wait(200);
  h2.activeSocket.resetAndDestroy();
  await until(
    () => app.evaluate(() => globalThis.fixtureFailures.length === 11),
    'eleven observed failures',
  );
  const errors = await app.evaluate(() => globalThis.fixtureFailures);
  assert(errors.every((code) => /^net::ERR_CONNECTION_(CLOSED|RESET)$/.test(code)));
  await window.getByText('Resource unavailable', { exact: true }).waitFor();
  h2.held.length = 0;
  h2.interrupt = false;
  await burst();
  for (const response of h2.held.splice(0)) response.end('x');
  await finished();
  await window.getByText('Resource unavailable', { exact: true }).waitFor({ state: 'hidden' });
  assert.equal(pidOf(a.provider), initial);
  await select(a);
  await confirm(a);
  console.log('Origin TCP reset control', errors.length, [...new Set(errors)], 'recovered');
};
