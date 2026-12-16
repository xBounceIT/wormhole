import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import {
  appendTunnelTestLog,
  isTunnelTestCancellation,
  isTunnelTestNotice,
  missingTunnelFields,
  normalizeTunnelEditorSettings,
  tunnelKindAvailable,
  normalizeWatchguardEditorSettings,
  parseTunnelProbeTarget,
  tunnelModeFor,
  tunnelTestPhaseLabel,
  tunnelValueFor,
  updateTunnelEditorSetting,
  userFacingTunnelError,
  watchguardAuthModeForEditor,
  watchguardEditorSettingsFromDetails,
} from '../src/tunnel-state.ts';

const tunnelId = 'b2a0a6b0-69c8-4f3e-a4cb-f3395aa0a9f7';

test('VPN providers fail closed while capabilities are missing or unsupported', () => {
  for (const kind of [1, 3, 4, 5]) {
    assert.equal(tunnelKindAvailable(kind, null), false);
    assert.equal(tunnelKindAvailable(kind, { openVpn: false }), false);
    assert.equal(tunnelKindAvailable(kind, { openVpn: true }), true);
  }
  for (const kind of [0, 2, 6, 7, 8, 9]) assert.equal(tunnelKindAvailable(kind, null), true);
  for (const kind of [-1, 10, 1.5, NaN])
    assert.equal(tunnelKindAvailable(kind, { openVpn: true }), false);
  const source = readFileSync(new URL('../src/App.tsx', import.meta.url), 'utf8');
  const editor = source.slice(
    source.indexOf('function TunnelEditorDialog('),
    source.indexOf('function TunnelsPage('),
  );
  assert.match(editor, /useTunnelCapabilities\(open\)/);
  assert.match(
    editor,
    /tunnelKinds\s*\.filter\(\(kind\) => tunnelKindAvailable\(kind.value, capabilities\)\)/,
  );
  assert.match(
    editor,
    /canSave = missing.length === 0 && tunnelKindAvailable\(value.kind, capabilities\)/,
  );
});

test('Forcepoint normalizes SSL settings without changing input or enabling other auth modes', () => {
  const input = {
    Host: 'vpn.example.test',
    Port: '443',
    Mtu: '1390',
    Username: 'user',
    Password: 'password\r\n',
    ServerCertSha256Pin: 'ab:'.repeat(31) + 'ab\n',
  };
  const settings = normalizeTunnelEditorSettings(7, input);
  assert.deepEqual(settings, {
    ...input,
    Port: 443,
    Mtu: 1390,
    Password: 'password',
    ServerCertSha256Pin: 'ab'.repeat(32),
  });
  assert.equal(input.Password, 'password\r\n');
  assert.deepEqual(missingTunnelFields({ name: 'Forcepoint', kind: 7, settings }), []);
  for (const pin of [undefined, '', ' \r\n']) {
    const normalized = normalizeTunnelEditorSettings(7, { ...settings, ServerCertSha256Pin: pin });
    assert.equal(normalized.ServerCertSha256Pin, undefined);
  }
});

test('Forcepoint validates required credentials, certificate pins and MTU bounds', () => {
  const settings = { Host: 'vpn.example.test', Port: 443, Username: 'user', Password: 'password' };
  const missing = (overrides: Record<string, unknown>) =>
    missingTunnelFields({ name: 'Forcepoint', kind: 7, settings: { ...settings, ...overrides } });
  assert.deepEqual(missing({}), []);
  assert.deepEqual(missing({ Host: '', Port: 70000, Username: '', Password: '' }), [
    'Host',
    'Port (1-65535)',
    'Username',
    'Password',
  ]);
  for (const pin of ['abc', 'gg'.repeat(32), '00'.repeat(33)]) {
    assert.ok(missing({ ServerCertSha256Pin: pin }).some((field) => field.includes('pin')));
  }
  for (const mtu of [undefined, null, '', 576, 1390, '16384'])
    assert.deepEqual(missing({ Mtu: mtu }), []);
  for (const mtu of [575, 16385, 1390.5, 'bad', {}, false]) {
    assert.ok(missing({ Mtu: mtu }).some((field) => field.includes('MTU')));
  }
  for (const key of ['Username', 'Password']) {
    for (const value of ['é'.repeat(128), 'a\0b']) {
      assert.ok(missing({ [key]: value }).some((field) => field.startsWith(key)));
    }
  }
});

test('Azure VPN edits retain opaque server key references without a raw key control', () => {
  const settings = {
    Servers: 'gateway.vpn.azure.com',
    TenantId: 'tenant-id',
    Audience: 'audience-id',
    ServerSecretRef: `tunnel:${tunnelId}`,
  };
  const edited = updateTunnelEditorSetting(5, settings, 'Servers', 'changed.vpn.azure.com');
  const normalized = normalizeTunnelEditorSettings(5, edited);
  assert.equal(normalized.ServerSecretRef, settings.ServerSecretRef);
  assert.deepEqual(normalized.Servers, ['changed.vpn.azure.com']);
  assert.deepEqual(missingTunnelFields({ name: 'Azure', kind: 5, settings: normalized }), []);
  assert.equal(Object.hasOwn(normalized, 'ServerSecretHex'), false);

  // TSX surfaces are excluded from the project's native loaded-module coverage.
  // Pin the shared form contract as well as the executable editor-state behavior.
  const app = readFileSync(new URL('../src/App.tsx', import.meta.url), 'utf8');
  assert.doesNotMatch(app, /key:\s*['"]ServerSecretHex['"]/);
});

test('VPN route state only exposes inherit, off, or an explicit tunnel', () => {
  const states = [
    { tunnelEnabled: null, tunnelConfigId: '' },
    { tunnelEnabled: false, tunnelConfigId: '' },
    { tunnelEnabled: true, tunnelConfigId: tunnelId },
  ] as const;

  for (const state of states) {
    assert.deepEqual(tunnelValueFor(tunnelModeFor(state)), state);
  }

  assert.equal(tunnelModeFor({ tunnelEnabled: null, tunnelConfigId: tunnelId }), tunnelId);
  assert.equal(tunnelModeFor({ tunnelEnabled: true, tunnelConfigId: '' }), 'inherit');
  assert.deepEqual(tunnelValueFor('on'), { tunnelEnabled: null, tunnelConfigId: '' });
});

test('recoverable Stormshield outcomes are informational tunnel-test notices', () => {
  assert.equal(
    isTunnelTestNotice(
      'Stormshield downloaded and protected a fresh VPN profile; connect again with a new one-time code',
    ),
    true,
  );
  assert.equal(
    isTunnelTestNotice(
      'that Stormshield one-time code was just used; wait until your authenticator shows a new code',
    ),
    true,
  );
  assert.equal(
    isTunnelTestNotice(
      'Stormshield downloaded a fresh VPN profile, but could not protect its cache; reconnecting will download it again',
    ),
    true,
  );
  assert.equal(isTunnelTestNotice('the VPN gateway rejected the credentials'), false);
});

test('VPN editor normalizes every numeric input and removes cleared optional values', () => {
  assert.deepEqual(
    normalizeTunnelEditorSettings(2, {
      Port: ' 10443 ',
      SamlRedirectPort: '8020',
      Mtu: '',
      PersistentKeepaliveSeconds: '   ',
    }),
    { Port: 10443 },
  );
});

test('VPN editor matches WinUI normalization for Fortinet and Cisco secrets', () => {
  assert.deepEqual(
    normalizeTunnelEditorSettings(2, {
      Host: 'vpn.example.com',
      UseSingleSignOn: true,
      UseExternalBrowser: true,
      Username: 'must-go',
      Password: 'must-go',
      TotpSecret: ' ABCD EFGH ',
      Realm: 'staff',
      ServerCertSha256Pin: ' ab cd ',
    }),
    {
      Host: 'vpn.example.com',
      UseSingleSignOn: true,
      Realm: 'staff',
      ServerCertSha256Pin: 'abcd',
    },
  );
  assert.deepEqual(
    normalizeTunnelEditorSettings(6, {
      Host: 'vpn.example.com',
      Username: 'alice',
      Password: 'secret\r\n',
      Group: '  ',
      TotpSecret: 'ABCD EFGH',
      SecondaryPassword: 'push\r\n',
      ServerCertSha256Pin: ' abcd ',
    }),
    {
      Host: 'vpn.example.com',
      Username: 'alice',
      Password: 'secret',
      TotpSecret: 'ABCDEFGH',
      SecondaryPassword: 'push',
      ServerCertSha256Pin: 'abcd',
    },
  );
});

test('VPN editor removes WatchGuard credentials for SSO and obsolete Stormshield SSO state', () => {
  assert.deepEqual(
    normalizeTunnelEditorSettings(3, {
      Server: 'firebox.example.com',
      AuthMode: 0,
      UseSingleSignOn: true,
      Username: 'must-go',
      Password: 'must-go',
    }),
    {
      Server: 'firebox.example.com',
      AuthMode: 2,
      VerifyX509Name: '/O=WatchGuard_Technologies/OU=Fireware/CN=Fireware_SSLVPN_Server',
    },
  );
  assert.deepEqual(
    normalizeTunnelEditorSettings(3, {
      Server: 'firebox.example.com',
      AuthMode: 0,
      UseSingleSignOn: false,
      Username: 'alice',
      Password: 'secret\r\n',
    }),
    {
      Server: 'firebox.example.com',
      AuthMode: 1,
      Username: 'alice',
      Password: 'secret',
      VerifyX509Name: '/O=WatchGuard_Technologies/OU=Fireware/CN=Fireware_SSLVPN_Server',
    },
  );
  assert.deepEqual(
    normalizeTunnelEditorSettings(4, {
      Server: 'sns.example.com',
      Username: 'alice',
      Password: 'secret\r\n',
      UseSingleSignOn: true,
    }),
    {
      Server: 'sns.example.com',
      Username: 'alice',
      Password: 'secret',
      Mode: 0,
      AppToken: 'sslclient',
    },
  );
});

test('WatchGuard editor keeps authentication mode and credentials atomic', () => {
  const credentials = { AuthMode: 1, Username: 'alice', Password: 'secret' };
  assert.deepEqual(updateTunnelEditorSetting(3, credentials, 'AuthMode', 2), {
    AuthMode: 2,
  });
  assert.deepEqual(updateTunnelEditorSetting(3, { AuthMode: 2 }, 'AuthMode', 1), {
    AuthMode: 1,
  });
  assert.deepEqual(
    normalizeWatchguardEditorSettings({
      AuthMode: 2,
      UseSingleSignOn: true,
      Username: 'legacy-user',
      Password: 'legacy-password',
    }),
    { AuthMode: 2 },
  );
  assert.deepEqual(
    updateTunnelEditorSetting(
      3,
      { AuthMode: 2, UseSingleSignOn: true, Username: 'must-go', Password: 'must-go' },
      'TrustServerCertificate',
      true,
    ),
    { AuthMode: 2, TrustServerCertificate: true },
  );
  assert.deepEqual(updateTunnelEditorSetting(4, credentials, 'UseOtp', true), {
    ...credentials,
    UseOtp: true,
  });
});

test('WatchGuard editor maps legacy automatic settings to one explicit authentication mode', () => {
  assert.equal(watchguardAuthModeForEditor({ AuthMode: 0 }), 2);
  assert.equal(
    watchguardAuthModeForEditor({ AuthMode: 0, Username: 'alice', Password: 'secret' }),
    1,
  );
  assert.equal(
    watchguardAuthModeForEditor({ AuthMode: 0, ProfileOvpn: 'client\nremote firebox 443' }),
    1,
  );
  assert.equal(watchguardAuthModeForEditor({ AuthMode: 0, UseSingleSignOn: false }), 1);
  assert.equal(watchguardAuthModeForEditor({ AuthMode: 0, UseSingleSignOn: true }), 2);
  assert.equal(watchguardAuthModeForEditor({ AuthMode: 2 }), 2);
  assert.deepEqual(watchguardEditorSettingsFromDetails({ Port: 443, AuthMode: 1 }, {}), {
    Port: 443,
    AuthMode: 2,
  });
  assert.deepEqual(
    watchguardEditorSettingsFromDetails(
      { Port: 443, AuthMode: 1 },
      { Username: 'alice', Password: 'secret' },
    ),
    { Port: 443, AuthMode: 1, Username: 'alice', Password: 'secret' },
  );
});

test('missing tunnel fields match the WinUI required-field gates', () => {
  assert.deepEqual(
    missingTunnelFields({
      name: '',
      kind: 0,
      settings: { InterfacePrivateKey: '', InterfaceAddress: '10.0.0.2/32' },
    }),
    ['Name', 'Interface private key', 'Peer public key', 'Peer endpoint'],
  );
  assert.deepEqual(
    missingTunnelFields({
      name: 'Forti',
      kind: 2,
      settings: {
        Host: 'vpn.example.com',
        Port: 443,
        UseSingleSignOn: true,
        UseExternalBrowser: true,
        SamlRedirectPort: 8020,
      },
    }),
    [],
  );
  assert.deepEqual(
    missingTunnelFields({
      name: 'Cisco',
      kind: 6,
      settings: { Host: 'vpn.example.com', Port: 443, Username: 'alice' },
    }),
    ['Password'],
  );
  assert.deepEqual(
    missingTunnelFields({
      name: 'WatchGuard SSO',
      kind: 3,
      settings: {
        Server: 'firebox.example.com',
        Port: 443,
        AuthMode: 2,
      },
    }),
    [],
  );
  assert.deepEqual(
    missingTunnelFields({
      name: 'WatchGuard password',
      kind: 3,
      settings: {
        Server: 'firebox.example.com',
        Port: 443,
        AuthMode: 1,
      },
    }),
    ['Username', 'Password'],
  );
  assert.deepEqual(
    missingTunnelFields({
      name: 'Stormshield',
      kind: 4,
      settings: {
        Server: 'sns.example.com',
        Port: 443,
        Mode: 0,
        UseSingleSignOn: true,
      },
    }),
    ['Username', 'Password'],
  );
});

test('user-facing tunnel errors strip the Electron IPC wrapper', () => {
  assert.equal(
    userFacingTunnelError(
      new Error(
        "Error invoking remote method 'tunnel:test': Error: VPN authentication was cancelled",
      ),
    ),
    'VPN authentication was cancelled',
  );
  assert.equal(
    userFacingTunnelError(new Error('VPN authentication was cancelled')),
    'VPN authentication was cancelled',
  );
});

test('VPN test cancellation detection only matches voluntary cancellation messages', () => {
  assert.equal(isTunnelTestCancellation('VPN authentication was cancelled'), true);
  assert.equal(isTunnelTestCancellation('VPN tunnel establishment was cancelled'), true);
  assert.equal(isTunnelTestCancellation('the operation was cancelled'), true);
  assert.equal(isTunnelTestCancellation('VPN tunnel test was cancelled.'), true);
  assert.equal(
    isTunnelTestCancellation('the VPN gateway cancelled the session mid-handshake'),
    false,
  );
  assert.equal(
    isTunnelTestCancellation(
      'the VPN gateway rejected the username, password, or authentication step',
    ),
    false,
  );
});

test('VPN tunnel target probes require a complete bounded host and port pair', () => {
  assert.deepEqual(parseTunnelProbeTarget('', ''), {});
  assert.deepEqual(parseTunnelProbeTarget('', '22'), {
    error: 'Target host is required when a target port is provided.',
  });
  assert.deepEqual(parseTunnelProbeTarget('server.internal', ''), {
    error: 'Target port must be between 1 and 65535.',
  });
  assert.deepEqual(parseTunnelProbeTarget(' server.internal ', ' 22 '), {
    target: { host: 'server.internal', port: 22 },
  });
  assert.match(parseTunnelProbeTarget('bad\nhost', '443').error ?? '', /invalid/i);
  assert.match(parseTunnelProbeTarget('server.internal', '0').error ?? '', /between/i);
  assert.match(parseTunnelProbeTarget('server.internal', '65536').error ?? '', /between/i);
  assert.match(parseTunnelProbeTarget('server.internal', '22.5').error ?? '', /between/i);
  assert.match(parseTunnelProbeTarget('server.internal', '1e2').error ?? '', /between/i);
});

test('VPN diagnostics label native phases and retain a bounded timestamped log', () => {
  assert.equal(
    tunnelTestPhaseLabel('authenticating', 'detail'),
    'Authenticating with the VPN gateway',
  );
  assert.equal(tunnelTestPhaseLabel('provider-step', 'Provider detail'), 'Provider detail');

  const timestamp = new Date('2026-08-09T12:34:56Z');
  const initial = appendTunnelTestLog([], 'Starting\nprovider', timestamp, 2);
  assert.equal(initial.length, 1);
  assert.match(initial[0], /^\[.+\] Starting provider$/);
  const bounded = appendTunnelTestLog(
    appendTunnelTestLog(initial, 'Second', timestamp, 2),
    'Third',
    timestamp,
    2,
  );
  assert.equal(bounded.length, 2);
  assert.match(bounded[0], /Second$/);
  assert.match(bounded[1], /Third$/);
});

for (const legacy of [undefined, false, true]) {
  test(`Fortinet SSO uses dedicated authentication with legacy browser setting ${legacy}`, () => {
    const settings = {
      Host: 'vpn.example.test',
      Port: 443,
      UseSingleSignOn: true,
      UseExternalBrowser: legacy,
      SamlRedirectPort: -1,
      Realm: 'staff',
    };
    assert.deepEqual(missingTunnelFields({ name: 'Forti', kind: 2, settings }), []);
    const normalized = normalizeTunnelEditorSettings(2, settings);
    assert.equal(normalized.Realm, 'staff');
    assert.ok(!('UseExternalBrowser' in normalized));
    assert.ok(!('SamlRedirectPort' in normalized));
    assert.deepEqual(
      missingTunnelFields({
        name: 'Forti',
        kind: 2,
        settings: { ...settings, ServerCertSha256Pin: 'abcd' },
      }),
      ['an empty server certificate pin for SSO'],
    );
  });
}

test('Fortinet SSO ignores the obsolete callback selector and omits unused credentials', () => {
  const settings = {
    Host: 'vpn.example.test',
    Port: 443,
    UseSingleSignOn: true,
    UseSamlCallback: true,
    Username: 'unused',
    Password: 'unused',
    TotpSecret: 'unused',
  };
  for (const realm of ['', 'staff']) {
    const input = { ...settings, Realm: realm };
    const normalized = normalizeTunnelEditorSettings(2, input);
    for (const key of ['UseSamlCallback', 'Username', 'Password', 'TotpSecret']) {
      assert.ok(!(key in normalized));
    }
    assert.equal(normalized.Realm, realm || undefined);
    assert.deepEqual(missingTunnelFields({ name: 'Forti', kind: 2, settings: input }), []);
  }
  const password = normalizeTunnelEditorSettings(2, { ...settings, UseSingleSignOn: false });
  assert.equal(password.Password, 'unused');
  assert.ok(!('UseSamlCallback' in password));
});

test('native tunnel edit allowlists cover every existing provider editor field', () => {
  const app = readFileSync(new URL('../src/tunnel-editor-schema.ts', import.meta.url), 'utf8');
  const native = readFileSync(
    new URL('../tools/wormhole-backend/vault_tunnel_editor.go', import.meta.url),
    'utf8',
  );
  const fields = app.slice(
    app.indexOf('function tunnelEditorFields('),
    app.indexOf('function tunnelDefaultSettings('),
  );
  const providerCases = [...fields.matchAll(/case (\d+):([\s\S]*?)(?=case \d+:|default:)/g)];
  assert.equal(providerCases.length, 8);
  for (const [, kind, body] of providerCases) {
    const declared = native.match(new RegExp('case ' + kind + ':\\s*fields = "([^"]+)"'));
    assert.ok(declared, `Native provider ${kind} missing`);
    const allowed = new Set(declared[1].split(' '));
    for (const [, field] of body.matchAll(/key: '([^']+)'/g))
      assert.ok(allowed.has(field), `Provider ${kind}: native editor rejects ${field}`);
  }
});
