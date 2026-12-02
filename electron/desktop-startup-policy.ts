import type { App, Menu } from 'electron';

export function requestsProcessDebugging(
  argv: readonly string[],
  commandLine: Pick<App['commandLine'], 'hasSwitch'>,
  platform: NodeJS.Platform,
): boolean {
  // Chromium normalizes switches and can consume them before Node exposes argv.
  const prefix = platform === 'win32' ? /^(?:--?|\/)/ : /^--?/;
  return (
    argv.slice(1).some((arg) => {
      if (!prefix.test(arg)) return false;
      return /^(?:inspect[\w-]*|remote-debugging-[\w-]+)(?:=|$)/i.test(arg.replace(prefix, ''));
    }) ||
    [
      'inspect',
      'inspect-brk',
      'inspect-wait',
      'inspect-port',
      'inspect-publish-uid',
      'remote-debugging-port',
      'remote-debugging-pipe',
      'remote-debugging-address',
      'remote-debugging-io-pipes',
      'remote-debugging-socket-name',
    ].some((name) => commandLine.hasSwitch(name))
  );
}

export function configureDesktopTrust(
  app: Pick<App, 'on'>,
  menu: Pick<typeof Menu, 'setApplicationMenu'>,
): void {
  menu.setApplicationMenu(null);
  app.on('select-client-certificate', (event, _contents, _url, _certificates, callback) => {
    event.preventDefault();
    callback();
  });
}
