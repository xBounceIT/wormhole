import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import test from 'node:test';
import { promisify } from 'node:util';
import { fileURLToPath } from 'node:url';
import tailwindcss from '@tailwindcss/vite';
import { build, transformWithOxc } from 'vite';

const require = createRequire(import.meta.url);
const read = (path: string) => readFileSync(new URL(path, import.meta.url), 'utf8');

test('VPN editors align paired controls and Forcepoint displays certificate confirmation over its tester', async (context) => {
  const app = read('../src/App.tsx').replaceAll('\r\n', '\n');
  const section = (source: string, from: string, to: string) => {
    const start = source.indexOf(from);
    const end = source.indexOf(to, start);
    assert.ok(start >= 0 && end > start, `Missing production section: ${from}`);
    return source.slice(start, end);
  };
  const mounted = section(app, '{value.kind === 7 ? (', ') : null}');
  const fortinet = section(
    app,
    'function FortinetIpsecSections(',
    'function TunnelProviderSections(',
  );
  const fortinetVpnSettings = fortinet.match(
    /<TunnelSection\b[^>]*title="VPN settings"[\s\S]*?(?=<TunnelAdvanced)/,
  )?.[0];
  assert.ok(fortinetVpnSettings, 'Missing mounted Fortinet VPN settings');
  const tunnelPageMount = app.match(/<TunnelsPage\b[\s\S]*?\n\s*\/>/)?.[0];
  assert.ok(tunnelPageMount, 'Missing workspace tunnel page');
  const tunnelEditorMount = section(
    app,
    '{editorOpen ? (\n        <TunnelEditorDialog',
    '<TunnelTestDialog',
  );
  const confirmationFixture = JSON.parse(read('fixtures/forcepoint-certificate-prompt.json'));
  const promptOpen = app.indexOf('open={tunnelPrompts.length > 0}');
  const promptStart = app.lastIndexOf('<Dialog', promptOpen);
  const promptEnd = app.indexOf('</Dialog>', promptOpen) + '</Dialog>'.length;
  assert.ok(promptStart > 0 && promptEnd > promptStart);
  const promptHandlerStart = app.indexOf("      if (event.type === 'tunnel.prompt-closed'");
  const promptHandlerEnd = app.indexOf('\n    });', promptHandlerStart);
  assert.ok(promptHandlerStart > 0 && promptHandlerEnd > promptHandlerStart);
  const controls = [
    'input',
    'label',
    'collapsible',
    'button',
    'dialog',
    'select',
    'password-input',
    'confirmation-dialog',
  ]
    .map((name) =>
      read(`../src/components/ui/${name}.tsx`)
        .replace(/^import [\s\S]*?;\r?\n/gm, '')
        .replace(/^export\s*\{[\s\S]*?\};\r?\n?/gm, '')
        .replace(/^export function /gm, 'function ')
        .replace(/^export .*;\r?\n/gm, ''),
    )
    .join('\n');
  const transformed = await transformWithOxc(
    `
    ${read('../src/dialog-lifecycle.ts').replace(/^export /gm, '')}
    ${read('../src/native-surface-overlay-state.ts').replace(/^export /gm, '')}
    ${section(read('../src/components/ui/context-menu.tsx'), 'type ContextMenuOverlayContextValue', 'function ContextMenu({')}
    ${controls}
    const { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState } = React;
    ${read('../src/secret-input.ts').replace(/^export /gm, '')}
    ${read('../src/fortinet-ipsec-state.ts').replace(/^export /gm, '')}
    ${section(read('../src/tunnel-state.ts'), 'function userFacingTunnelError(', '// Only treat a test')}
    ${section(app, 'const tunnelKinds =', 'function TunnelRouteField(')}
    const missingTunnelFields = ({ settings }) => missingFortinetIPsecFields(settings);
    const normalizeTunnelEditorSettings = (_kind, settings) => normalizeFortinetIPsecSettings(settings);
    ${section(app, 'function tunnelEditorFields(', 'function tunnelDefaultSettings(')}
    ${section(app, 'function tunnelSettingText(', '// Provider-specific tunnel fields')}
    ${section(app, 'function TunnelEditorDialog(', '// Tunnel CRUD, test progress')}
    function ForcepointEditorHarness() {
      const value = { kind: 7, settings: { Host: 'vpn.example.test', Port: 443, Mtu: 1390 } };
      const [advancedOpen, setAdvancedOpen] = React.useState(true);
      const fields = tunnelEditorFields(value.kind);
      const rows = section => fields.filter(field => field.section === section).map(field =>
        <TunnelFieldRow key={field.key} field={field} value={value.settings} onChange={() => {}} />);
      return <div className="grid gap-6" style={{ maxWidth: 760, margin: 16, padding: 16 }}>
        ${mounted}
            ) : null}
      </div>;
    }
    function FortinetVpnSettingsHarness() {
      const value = { kind: 9, settings: { ...fortinetIPsecDefaults } };
      const tunnels = [];
      const setSetting = () => {};
      const rows = (section, options) => fortinetIPsecFields
        .filter(field => field.section === section && !options?.hidden?.(field))
        .map(field => <TunnelFieldRow key={field.key} field={field} value={value.settings} onChange={setSetting} />);
      return <div style={{ maxWidth: 760, margin: 16, padding: 16 }}>
        ${fortinetVpnSettings}
      </div>;
    }
    let certificateControls;
    function ForcepointCertificateHarness() {
      const [tunnelPrompts, setTunnelPrompts] = React.useState([]);
      const [tunnelPromptValue, setTunnelPromptValue] = React.useState('');
      const TunnelPromptInput = tunnelPrompts[0]?.secret ? PasswordInput : Input;
      ${section(app, '  async function resolveTunnelPrompt(', '  async function resolveTunnelRoute(')}
      function dispatchTunnelPromptEvent(event) {
        ${app.slice(promptHandlerStart, promptHandlerEnd)}
      }
      certificateControls = { emit: dispatchTunnelPromptEvent, count: tunnelPrompts.length };
      return <>
        <Dialog open>
          <DialogContent>
            <DialogHeader><DialogTitle>Test VPN tunnel</DialogTitle><DialogDescription>Authenticating with the VPN gateway</DialogDescription></DialogHeader>
            <Button>Cancel test</Button>
          </DialogContent>
        </Dialog>
        ${app.slice(promptStart, promptEnd)}
      </>;
    }
    async function runForcepointCertificateTests(root) {
      const responses = [];
      window.wormhole = { respondTunnelPrompt: async response => { responses.push(response); } };
      await React.act(async () => { root.render(<ForcepointCertificateHarness />); });
      const wire = ${JSON.stringify(confirmationFixture)};
      assert.equal(Object.hasOwn(wire, 'secret'), false, 'fixture must reproduce the Go omitempty wire format');
      for (const secret of [null, 'false', 0, {}, []]) {
        await React.act(async () => { certificateControls.emit({ ...wire, secret }); });
        assert.equal(certificateControls.count, 0, 'invalid secret flag was accepted');
      }
      for (const variant of [{}, { secret: false }]) {
        await React.act(async () => { certificateControls.emit({ ...wire, ...variant }); });
        assert.equal(certificateControls.count, 1, 'serialized certificate confirmation was dropped');
        await React.act(async () => { certificateControls.emit({ ...wire, ...variant }); });
        assert.equal(certificateControls.count, 1, 'duplicate prompt was enqueued');
        const dialogs = [...document.querySelectorAll('[role="dialog"]')];
        const confirmation = dialogs.find(dialog => dialog.textContent.includes(wire.title));
        assert.ok(confirmation, 'certificate confirmation did not render over the tester');
        assert.ok(confirmation.textContent.includes(wire.message));
        assert.equal(confirmation.querySelector('input'), null, 'certificate consent became a credential input');
        const accept = confirmation.querySelector('button[type="submit"]');
        assert.equal(accept.textContent, wire.acceptLabel);
        const rect = accept.getBoundingClientRect();
        assert.equal(document.elementFromPoint(rect.left + rect.width / 2, rect.top + rect.height / 2)?.closest('button'), accept,
          'certificate confirmation is covered by the tester');
        assert.equal(document.activeElement.closest('[role="dialog"]'), confirmation, 'tester retained focus over certificate consent');
        if (Object.hasOwn(variant, 'secret')) {
          const cancel = [...confirmation.querySelectorAll('button')].find(button => button.textContent === 'Cancel');
          await React.act(async () => { cancel.click(); });
          assert.deepEqual(responses.at(-1), { leaseId: wire.sessionId, promptId: wire.promptId, value: '', cancelled: true });
        } else {
          await React.act(async () => { accept.click(); });
          assert.deepEqual(responses.at(-1), { leaseId: wire.sessionId, promptId: wire.promptId, value: 'accept', cancelled: false });
        }
        assert.equal(certificateControls.count, 0, 'answered certificate prompt remained pending');
      }
      for (const [variant, type] of [[{ secret: true }, 'password'], [{ secret: false }, 'text'], [{}, 'text']]) {
        await React.act(async () => { certificateControls.emit({ ...wire, ...variant, confirmation: false }); });
        assert.equal(document.querySelector('input')?.type, type, 'VPN prompt masking did not match the serialized secret flag');
        await React.act(async () => { certificateControls.emit({ type: 'tunnel.prompt-closed', promptId: wire.promptId }); });
        assert.equal(certificateControls.count, 0, 'backend cancellation did not close the prompt');
      }
    }
    async function checkFortinetAlignment(root) {
      await React.act(async () => { root.render(<FortinetVpnSettingsHarness />); });
      await new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve)));
      const ike = document.querySelector('#tunnel-IkeVersion').getBoundingClientRect();
      const address = document.querySelector('#tunnel-AddressAssignment').getBoundingClientRect();
      const ikeLabel = document.querySelector('label[for="tunnel-IkeVersion"]').getBoundingClientRect();
      const addressLabel = document.querySelector('label[for="tunnel-AddressAssignment"]').getBoundingClientRect();
      const hint = document.querySelector('#tunnel-AddressAssignment').parentElement.querySelector('p').getBoundingClientRect();
      assert.ok(hint.top >= address.bottom, 'address hint overlaps its control');
      const fallback = document.querySelector('#ipsec-ssl-fallback').getBoundingClientRect();
      assert.ok(fallback.top > hint.bottom, 'SSL fallback overlaps the addressing hint');
      if (innerWidth >= 768) {
        assert.ok(Math.abs(ike.top - address.top) < 1, 'Fortinet select tops differ');
        assert.ok(Math.abs(ikeLabel.top - addressLabel.top) < 1, 'Fortinet label tops differ');
        assert.ok(address.left > ike.right, 'Fortinet fields lost their separate columns');
      } else {
        assert.ok(addressLabel.top > ike.bottom, 'Fortinet fields do not stack on narrow windows');
        assert.ok(Math.abs(ike.left - address.left) < 1, 'Fortinet stacked fields have different insets');
      }
    }
    const typeCredential = (input, value) => React.act(async () => {
      Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value').set.call(input, value);
      input.dispatchEvent(new Event('input', { bubbles: true }));
    });
    async function checkFortinetCredentialControls(root) {
      const render = async (settings) => {
        await React.act(async () => {
          root.render(<form id="tunnel-editor-form">
            <FortinetIpsecSections value={{kind: 9, settings}} rows={() => []} busy={false}
              setEntered={() => {}} tunnels={[]} advancedOpen={false} />
          </form>);
        });
        return document.getElementById('tunnel-editor-form');
      };

      const form = await render({ AuthMethod: 0, UserAuth: 2 });
      const psk = form.querySelector('#tunnel-ipsec-PreSharedKey');
      const password = form.querySelector('#tunnel-ipsec-Password');
      for (const field of [psk, password]) {
        assert.equal(field.type, 'password');
        assert.equal(field.maxLength, 4096);
        assert.equal(field.autocomplete, 'new-password');
        assert.equal(field.required, true);
        assert.ok(field.labels[0]?.textContent);
        await typeCredential(field, '   ');
        assert.equal(field.validity.valid, false);
        await typeCredential(field, newSessionToken());
        assert.equal(field.validity.valid, true);
      }
      assert.equal(new FormData(form).entries().next().done, true);
      const toggle = form.querySelector('[aria-controls="tunnel-ipsec-Password"]');
      await React.act(async () => { toggle.click(); });
      assert.equal(password.type, 'text');
      const setTimer = window.setTimeout;
      let expire;
      try {
        window.setTimeout = (fn, delay, ...args) => {
          if (delay === 120000) expire = fn;
          else return setTimer(fn, delay, ...args);
        };
        await typeCredential(password, newSessionToken());
      } finally {
        window.setTimeout = setTimer;
      }
      await React.act(async () => { expire(); });
      assert.ok(!password.value && password.type === 'password');
      assert.ok(form.querySelector('[role="status"]'));
      await typeCredential(password, newSessionToken());
      assert.equal(form.querySelector('[role="status"]'), null);
      for (const auth of [0, 1, 3]) {
        await render({ AuthMethod: 0, UserAuth: auth });
        assert.equal(form.querySelector('#tunnel-ipsec-Password'), null);
        assert.ok(!password.value, 'hidden password was retained');
      }
      await render({ AuthMethod: 1, UserAuth: 2 });
      assert.equal(form.querySelector('#tunnel-ipsec-PreSharedKey'), null);
      assert.ok(!psk.value, 'hidden PSK was retained');
      assert.ok(form.querySelector('#tunnel-ipsec-Password'));

      await render({ AuthMethod: 0, UserAuth: 2, HasPreSharedKey: true, HasPassword: true });
      for (const key of ['PreSharedKey', 'Password']) {
        const field = form.querySelector('#tunnel-ipsec-' + key);
        assert.equal(field.required, false);
        assert.ok(!field.value);
        assert.match(field.placeholder, /keep the stored value/);
      }
    }
    function TunnelsPage({ credentials, isAuthorized, onTunnelCreated, tree, tunnels }) {
      const [editorOpen, setTunnelEditorOpen] = useState(true);
      const editorValue = { kind: 9, name: 'VPN', settings: { ...fortinetIPsecDefaults, Host: 'vpn.test' } };
      const tunnelSaved = onTunnelCreated;
      const restoreTunnelFocus = undefined;
      return <>${tunnelEditorMount}</>;
    }
    function FortinetEditorHarness({ isAuthorized = true, editorInstance = 'original' }) {
      const [tunnels, setTunnels] = useState([]);
      const tree = [];
      const credentialOptions = { ssh: [] };
      const authGate = isAuthorized ? 'unlocked' : 'locked';
      return <>
        ${tunnelPageMount.replace('<TunnelsPage', '<TunnelsPage key={editorInstance}')}
        <output id="saved-vpns">{tunnels.map(tunnel => tunnel.id).join(',')}</output>
      </>;
    }
    async function checkFortinetSave(root) {
      let completeSave;
      let failSave;
      let saves = 0;
      const entered = [];
      const discarded = [];
      window.wormhole = {
        stageFortinetIPsecCredential: async (id, field, value) => {
          assert.ok(value);
          entered.push({ id, field });
          return true;
        },
        discardFortinetIPsecCredentials: async (id) => { discarded.push(id); },
        createTunnel: (request, id) => {
          saves++;
          assert.equal(request.kind, 9);
          assert.equal(Object.hasOwn(request.settings, 'PreSharedKey'), false);
          assert.equal(id, entered.at(-1).id);
          return new Promise((resolve, reject) => { completeSave = resolve; failSave = reject; });
        },
      };
      await React.act(async () => { root.render(<FortinetEditorHarness />); });
      let form = document.getElementById('tunnel-editor-form');
      let psk = form.querySelector('#tunnel-ipsec-PreSharedKey');
      assert.ok(document.querySelector('[data-slot="dialog-close"]'));
      await React.act(async () => { form.requestSubmit(); });
      assert.equal(saves, 0);
      await typeCredential(psk, newSessionToken());
      await React.act(async () => { root.render(<FortinetEditorHarness isAuthorized={false} />); });
      assert.ok(!psk.value, 'unsubmitted input survived lock');
      await React.act(async () => { root.render(<FortinetEditorHarness />); });
      form = document.getElementById('tunnel-editor-form');
      psk = form.querySelector('#tunnel-ipsec-PreSharedKey');
      await typeCredential(psk, newSessionToken());
      assert.equal(entered.length, 0, 'credentials must only be staged on submit');
      assert.equal(saves, 0, 'entering a credential submitted the tunnel');
      await React.act(async () => { form.requestSubmit(); });
      assert.equal(entered[0].field, 'PreSharedKey');
      assert.equal(saves, 1);
      assert.equal(document.querySelector('[data-slot="dialog-close"]'), null);
      await React.act(async () => {
        document.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true }));
        form.requestSubmit();
      });
      assert.equal(document.getElementById('tunnel-editor-form'), form);
      assert.equal(saves, 1);
      await React.act(async () => { failSave(new Error("Error invoking remote method 'tunnel:create': Error: Save failed.")); });
      assert.match(document.querySelector('[role="alert"]').textContent, /^Save failed. Re-enter/);
      assert.ok(!psk.value, 'failed saves must clear new input');
      assert.deepEqual(discarded, [entered[0].id]);
      assert.ok(document.querySelector('[data-slot="dialog-close"]'));
      await React.act(async () => { form.requestSubmit(); });
      assert.equal(saves, 1, 'a new tunnel cannot reuse the failed draft');
      await typeCredential(psk, newSessionToken());
      await React.act(async () => { form.requestSubmit(); });
      assert.equal(saves, 2);
      assert.notEqual(entered[1].id, entered[0].id);
      const finishBeforeLock = completeSave;
      await React.act(async () => { root.render(<FortinetEditorHarness isAuthorized={false} />); });
      assert.equal(document.getElementById('tunnel-editor-form'), null);
      assert.deepEqual(discarded, [entered[0].id]);
      await React.act(async () => { root.render(<FortinetEditorHarness />); });
      const reopened = document.getElementById('tunnel-editor-form');
      const reopenedPsk = reopened.querySelector('#tunnel-ipsec-PreSharedKey');
      assert.ok(!psk.value && !reopenedPsk.value, 'lock must clear credential inputs');
      assert.equal(reopenedPsk.disabled, true);
      await React.act(async () => { reopened.requestSubmit(); });
      assert.equal(saves, 2);
      await React.act(async () => { finishBeforeLock({ kind: 9, name: 'VPN', id: 'saved' }); });
      assert.equal(document.getElementById('tunnel-editor-form'), null);
      assert.equal(document.getElementById('saved-vpns').textContent, 'saved');

      await React.act(async () => { root.render(<FortinetEditorHarness editorInstance="second" />); });
      await typeCredential(document.querySelector('#tunnel-ipsec-PreSharedKey'), newSessionToken());
      await React.act(async () => { document.getElementById('tunnel-editor-form').requestSubmit(); });
      assert.equal(saves, 3);
      await React.act(async () => { root.render(<FortinetEditorHarness editorInstance="third" />); });
      const replacement = document.getElementById('tunnel-editor-form');
      await React.act(async () => { completeSave({ kind: 9, name: 'VPN', id: 'saved-before-replacement' }); });
      assert.equal(document.getElementById('tunnel-editor-form'), replacement);
      assert.equal(document.getElementById('saved-vpns').textContent, 'saved,saved-before-replacement');
    }
    async function checkFortinetEdit(root) {
      const initial = {
        id: 'existing', kind: 9, name: 'Existing',
        settings: { ...fortinetIPsecDefaults, Host: 'vpn.test', UserAuth: 2,
          Username: 'demo', HasPreSharedKey: true, HasPassword: true },
      };
      const staged = [];
      const discarded = [];
      const saved = [];
      window.wormhole = {
        stageFortinetIPsecCredential: async (id, field) => { staged.push({id, field}); return true; },
        discardFortinetIPsecCredentials: async id => { discarded.push(id); },
        updateTunnel: async (request, draft) => {
          saved.push({request, draft});
          if (saved.length === 1) throw Error('Try again.');
          return initial;
        },
      };
      const render = async key => React.act(async () => {
        root.render(<TunnelEditorDialog key={key} initial={initial} open isAuthorized
          tunnels={[]} credentials={[]} tree={[]} onOpenChange={() => {}} onSaved={() => {}} />);
      });
      const submit = () => React.act(async () => { document.getElementById('tunnel-editor-form').requestSubmit(); });
      const psk = () => document.querySelector('#tunnel-ipsec-PreSharedKey');
      const password = () => document.querySelector('#tunnel-ipsec-Password');
      await render('first');
      await typeCredential(psk(), newSessionToken());
      await typeCredential(password(), newSessionToken());
      await submit();
      assert.match(document.querySelector('[role="alert"]').textContent, /^Try again. Re-enter/);
      assert.ok(!psk().value && !password().value);
      assert.deepEqual(staged.map(item => item.field), ['PreSharedKey', 'Password']);
      assert.deepEqual(discarded, [saved[0].draft]);
      await typeCredential(psk(), newSessionToken());
      await typeCredential(psk(), '');
      await typeCredential(password(), newSessionToken());
      await submit();
      assert.notEqual(saved[1].draft, saved[0].draft);
      assert.deepEqual(staged.slice(2), [{id: saved[1].draft, field: 'Password'}]);
      await render('second');
      await typeCredential(psk(), newSessionToken());
      await submit();
      assert.deepEqual(staged.slice(3), [{id: saved[2].draft, field: 'PreSharedKey'}]);
      await render('third');
      // DOM content alone must not authorize replacing a stored credential.
      psk().value = newSessionToken();
      await submit();
      assert.equal(saved[3].draft, undefined);
      assert.equal(staged.length, 4);
      for (const {request} of saved) {
        assert.deepEqual(request.settings, initial.settings, 'public settings must retain only presence flags');
      }
      await render('stage-failure');
      window.wormhole.stageFortinetIPsecCredential = async (id, field) => field === 'PreSharedKey';
      await typeCredential(psk(), newSessionToken());
      await typeCredential(password(), newSessionToken());
      await submit();
      assert.equal(saved.length, 4);
      assert.equal(discarded.length, 4);
      assert.ok(!psk().value && !password().value);
      await render('cancel');
      const cancelled = psk();
      await typeCredential(cancelled, newSessionToken());
      await React.act(async () => { root.render(null); });
      assert.ok(!cancelled.value);
      assert.equal(staged.length, 4);
      assert.equal(saved.length, 4);
    }
    async function runForcepointEditorTests() {
      const root = createRoot(document.getElementById('root'));
      await React.act(async () => { root.render(<ForcepointEditorHarness />); });
      await new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve)));
      await runForcepointCertificateTests(root);
      await React.act(async () => { root.render(<ForcepointEditorHarness />); });
      for (const [left, right] of [['Host', 'Port'], ['ServerCertSha256Pin', 'Mtu']]) {
        const leftInput = document.getElementById('tunnel-' + left).getBoundingClientRect();
        const rightInput = document.getElementById('tunnel-' + right).getBoundingClientRect();
        const leftLabel = document.querySelector('label[for="tunnel-' + left + '"]').getBoundingClientRect();
        const rightLabel = document.querySelector('label[for="tunnel-' + right + '"]').getBoundingClientRect();
        if (innerWidth >= 768) {
          assert.ok(Math.abs(leftInput.top - rightInput.top) < 1, left + '/' + right + ' input tops differ');
          assert.ok(Math.abs(leftLabel.top - rightLabel.top) < 1, left + '/' + right + ' label tops differ');
          assert.ok(rightInput.left > leftInput.right, 'paired controls did not render in separate columns');
        } else {
          assert.ok(rightLabel.top > leftInput.bottom, 'narrow layout did not stack paired fields');
          assert.ok(Math.abs(leftInput.left - rightInput.left) < 1, 'stacked fields do not share their inset');
        }
      }
      assert.ok(document.body.textContent.includes('SSL VPN with username and password.'));
      assert.ok(document.body.textContent.includes('verify the gateway certificate'));
      const trigger = document.querySelector('[data-slot="collapsible-trigger"]');
      await React.act(async () => { trigger.click(); });
      assert.equal(trigger.getAttribute('aria-expanded'), 'false');
      assert.equal(document.getElementById('tunnel-Mtu'), null);
      await React.act(async () => { trigger.click(); });
      assert.equal(trigger.getAttribute('aria-expanded'), 'true');
      assert.ok(document.getElementById('tunnel-Mtu'));
      await new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve)));
    }
    async function runVpnEditorTests() {
      await runForcepointEditorTests();
      const root = createRoot(document.getElementById('fortinet-root'));
      if (runCredentialChecks) {
        await checkFortinetCredentialControls(root);
        await checkFortinetSave(root);
        await checkFortinetEdit(root);
      }
      await checkFortinetAlignment(root);
    }
    runVpnEditorTests();
  `,
    'forcepoint-editor.tsx',
    { jsx: { runtime: 'classic' } },
  );
  const output = await build({
    configFile: false,
    logLevel: 'silent',
    plugins: [tailwindcss()],
    build: {
      write: false,
      rolldownOptions: { input: fileURLToPath(new URL('../src/index.css', import.meta.url)) },
    },
  });
  const css = (Array.isArray(output) ? output : [output])
    .flatMap((result) => result.output)
    .filter((asset) => asset.type === 'asset' && asset.fileName.endsWith('.css'))
    .map((asset) => (asset.type === 'asset' ? String(asset.source) : ''))
    .join('\n');
  assert.ok(css.length > 0);
  const renderer = `
    const assert = require('node:assert/strict');
    const { randomUUID: newSessionToken } = require('node:crypto');
    const React = require(${JSON.stringify(require.resolve('react'))});
    const { createRoot } = require(${JSON.stringify(require.resolve('react-dom/client'))});
    const TextTooltip = ({ children }) => children;
    const Checkbox = () => null;
    const { Label: LabelPrimitive, Collapsible: CollapsiblePrimitive, Dialog: DialogPrimitive, Select: SelectPrimitive, Slot } = require(${JSON.stringify(require.resolve('radix-ui'))});
    const { ChevronDown, ChevronDownIcon, ChevronUpIcon, Check, CheckIcon, Eye, EyeOff, Plus, XIcon } = require(${JSON.stringify(require.resolve('lucide-react'))});
    const { cva } = require(${JSON.stringify(require.resolve('class-variance-authority'))});
    const { clsx } = require(${JSON.stringify(require.resolve('clsx'))});
    const { twMerge } = require(${JSON.stringify(require.resolve('tailwind-merge'))});
    const cn = (...inputs) => twMerge(clsx(inputs));
    globalThis.IS_REACT_ACT_ENVIRONMENT = true;
    const style = document.createElement('style');
    style.textContent = ${JSON.stringify(css + '\n*{animation:none!important;transition:none!important}')};
    document.head.append(style);
    ${transformed.code}
    //# sourceURL=wormhole-forcepoint-editor.js
  `;
  const directory = mkdtempSync(join(tmpdir(), 'wormhole-forcepoint-editor-'));
  const harnessPath = join(directory, 'editor.cjs');
  const artifactDirectory = process.env.WORMHOLE_TEST_ARTIFACT_DIR;
  if (artifactDirectory) mkdirSync(artifactDirectory, { recursive: true });
  const { ELECTRON_RUN_AS_NODE: _electronRunAsNode, ...environment } = process.env;
  try {
    writeFileSync(
      harnessPath,
      `
      const { app, BrowserWindow } = require('electron');
      const { writeFileSync } = require('node:fs');
      app.setPath('userData', ${JSON.stringify(directory)});
      app.setPath('sessionData', ${JSON.stringify(directory)});
      app.on('window-all-closed', () => {});
      app.whenReady().then(async () => {
        for (const [width, height] of [[1024,768],[800,800],[600,800]]) {
          const window = new BrowserWindow({ show: false, width, height, useContentSize: true,
            webPreferences: { nodeIntegration: true, contextIsolation: false, backgroundThrottling: false } });
          try {
            await window.loadURL('data:text/html,<html class="dark"><div id="root"></div><div id="fortinet-root"></div></html>');
            window.webContents.debugger.attach('1.3');
            await window.webContents.debugger.sendCommand('Profiler.enable');
            await window.webContents.debugger.sendCommand('Profiler.startPreciseCoverage', { callCount: true, detailed: true });
            await window.webContents.executeJavaScript('const runCredentialChecks = ' + (width === 1024) + ';\\n' + ${JSON.stringify(renderer)});
            const coverage = await window.webContents.debugger.sendCommand('Profiler.takePreciseCoverage');
            const script = coverage.result.find(item => item.url === 'wormhole-forcepoint-editor.js');
            const parent = script?.functions.find(item => item.functionName === 'TunnelAdvanced');
            if (!parent) throw new Error('Missing modified TunnelAdvanced coverage.');
            const range = parent.ranges[0];
            const ranges = script.functions.filter(item => item.ranges[0].startOffset >= range.startOffset && item.ranges[0].endOffset <= range.endOffset).flatMap(item => item.ranges);
            const percent = 100 * ranges.filter(item => item.count > 0).length / ranges.length;
            const handler = script.functions.find(item => item.functionName === 'dispatchTunnelPromptEvent');
            if (!handler) throw new Error('Missing production tunnel event handler coverage.');
            const handlerRange = handler.ranges[0];
            const handlerBlocks = script.functions.filter(item => item.ranges[0].startOffset >= handlerRange.startOffset && item.ranges[0].endOffset <= handlerRange.endOffset).flatMap(item => item.ranges);
            const handlerPercent = 100 * handlerBlocks.filter(item => item.count > 0).length / handlerBlocks.length;
            const fortinetHarness = script.functions.find(item => item.functionName === 'FortinetVpnSettingsHarness');
            if (!fortinetHarness || fortinetHarness.ranges.some(item => item.count === 0)) throw new Error('Modified Fortinet section was not fully covered.');
            if (width === 1024) {
              const passwordFields = script.functions.find(item => item.functionName === 'FortinetIPsecCredentialField')?.ranges[0];
              if (!passwordFields) throw new Error('Missing Fortinet IPsec password fields coverage.');
              const passwordBlocks = script.functions.filter(item => item.ranges[0].startOffset >= passwordFields.startOffset && item.ranges[0].endOffset <= passwordFields.endOffset).flatMap(item => item.ranges);
              const passwordPercent = 100 * passwordBlocks.filter(item => item.count > 0).length / passwordBlocks.length;
              console.log('Fortinet IPsec password fields: V8 block coverage ' + passwordPercent.toFixed(2) + '%');
            }
            console.log(width + 'x' + height + ': Fortinet labels and controls aligned; modified section coverage 100%');
            console.log(width + 'x' + height + ': paired labels and inputs aligned; TunnelAdvanced coverage ' + percent.toFixed(2) + '%');
            console.log(width + 'x' + height + ': Go certificate event shown over tester; prompt handler coverage ' + handlerPercent.toFixed(2) + '%');
            const target = ${JSON.stringify(artifactDirectory ?? '')};
            if (target) writeFileSync(require('node:path').join(target, 'forcepoint-editor-' + width + '.png'), (await window.webContents.capturePage()).toPNG());
          } finally { window.destroy(); }
        }
        app.quit();
      }).catch(error => { console.error(error); app.exit(1); });
    `,
    );
    const electron = require('electron') as string;
    const needsDisplay = process.platform === 'linux' && !environment.DISPLAY;
    const { stdout, stderr } = await promisify(execFile)(
      needsDisplay ? 'xvfb-run' : electron,
      needsDisplay ? ['--auto-servernum', electron, '--no-sandbox', harnessPath] : [harnessPath],
      { env: { ...environment, NODE_ENV: 'test' }, timeout: 60_000, windowsHide: true },
    );
    if (stderr.trim()) process.stderr.write(stderr);
    for (const line of stdout.trim().split(/\r?\n/)) context.diagnostic(line);
  } finally {
    assert.equal(resolve(directory, '..'), resolve(tmpdir()));
    rmSync(directory, { recursive: true, force: true });
  }
});
