const assert = require('node:assert/strict');
const { app, BrowserWindow, session } = require('electron');

const {
  applyWebTunnelProxy,
  blockedWebTunnelProxy,
} = require('../../electron/web-tunnel-endpoint.ts');

const [port, profile] = process.argv.slice(-2);
app.setPath('userData', profile);
app.commandLine.appendSwitch('disable-background-networking');
app
  .whenReady()
  .then(async () => {
    const browser = session.fromPartition('split-tunnel-test');
    await applyWebTunnelProxy(browser, {
      ...blockedWebTunnelProxy,
      proxyRules: 'socks5://127.0.0.1:' + port,
    });
    const window = new BrowserWindow({ show: false, webPreferences: { session: browser } });
    const portal = 'http://portal.internal/';
    for (const url of [portal, 'http://cdn.example.com/image.svg']) {
      assert.equal(await browser.resolveProxy(url), 'SOCKS5 127.0.0.1:' + port);
    }
    await window.loadURL(portal);
    assert.equal(window.webContents.getTitle(), 'Portal');
    assert.equal(
      await window.webContents.executeJavaScript(
        'document.images[0].decode().then(() => document.images[0].naturalWidth)',
      ),
      17,
    );
    app.quit();
  })
  .catch((error) => {
    console.error(error);
    app.exit(1);
  });
