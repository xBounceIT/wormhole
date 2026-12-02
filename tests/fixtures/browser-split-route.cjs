const assert = require('node:assert/strict');
const { app, BrowserWindow, session } = require('electron');

const [port, profile] = process.argv.slice(-2);
app.setPath('userData', profile);
app.commandLine.appendSwitch('disable-background-networking');
app
  .whenReady()
  .then(async () => {
    const browser = session.fromPartition('split-tunnel-test');
    await browser.setProxy({ mode: 'fixed_servers', proxyRules: 'socks5://127.0.0.1:' + port });
    const window = new BrowserWindow({ show: false, webPreferences: { session: browser } });
    await window.loadURL('http://portal.internal/');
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
