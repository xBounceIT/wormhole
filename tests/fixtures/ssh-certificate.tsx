import * as React from 'react';
import { createRoot } from 'react-dom/client';
import App, { CredentialsPage } from '../../src/App';
import { TooltipProvider } from '../../src/components/ui/tooltip';
import { ContextMenuOverlayProvider } from '../../src/components/ui/context-menu';
import '../../src/index.css';

declare global {
  interface Window {
    certificateAssert: typeof import('node:assert/strict');
    runCertificateTests(): Promise<void>;
  }
}

window.runCertificateTests = async () => {
  const assert = window.certificateAssert;
  const root = createRoot(document.getElementById('root')!);
  const tick = () => React.act(async () => new Promise((resolve) => setTimeout(resolve, 25)));
  const dialog = () =>
    [...document.querySelectorAll<HTMLElement>('[role="dialog"]')]
      .filter((element) => element.querySelector('form'))
      .at(-1)!;
  const button = (label: string, scope: ParentNode = dialog()) => {
    const result = [...scope.querySelectorAll<HTMLButtonElement>('button')].find(
      (element) => element.textContent?.trim() === label,
    );
    assert.ok(result, `Missing button: ${label} in ${scope.textContent}`);
    return result;
  };
  const click = async (element: HTMLElement) => {
    await React.act(async () => element.click());
    await tick();
  };
  const select = async (id: string, label: string) => {
    const trigger = document.getElementById(id);
    assert.ok(trigger, `Missing select ${id}`);
    await React.act(async () =>
      trigger.dispatchEvent(new KeyboardEvent('keydown', { key: 'ArrowDown', bubbles: true })),
    );
    await tick();
    const options = [...document.querySelectorAll<HTMLElement>('[role="option"]')];
    const option = options.find((item) => item.textContent?.trim() === label);
    assert.ok(option, `Missing option ${label}: ${options.map((item) => item.textContent)}`);
    await click(option);
    await React.act(async () => new Promise((resolve) => setTimeout(resolve, 200)));
    assert.equal(document.getElementById(id)!.textContent?.trim(), label);
    return options.map((item) => item.textContent?.trim());
  };
  const input = async (id: string, value: string) => {
    const element = document.getElementById(id) as HTMLInputElement;
    assert.ok(element, `Missing input ${id}`);
    await React.act(async () => {
      Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value')!.set!.call(
        element,
        value,
      );
      element.dispatchEvent(new Event('input', { bubbles: true }));
    });
  };
  const certificateRow = () =>
    document.querySelector<HTMLElement>('[aria-label="SSH certificate"]')!;
  const submit = async () => {
    await React.act(async () =>
      dialog()
        .querySelector('form')!
        .dispatchEvent(new Event('submit', { bubbles: true, cancelable: true })),
    );
    await tick();
  };
  const key = { selectionId: '11111111-1111-4111-8111-111111111111', fileName: 'id_ed25519' };
  const certificate = {
    selectionId: '22222222-2222-4222-8222-222222222222',
    fileName: 'id_ed25519-cert.pub',
  };
  const saved: WormholeWorkspaceCredential = {
    id: '33333333-3333-4333-8333-333333333333',
    name: 'CA login',
    protocol: 'ssh',
    kind: 'sshKey',
    username: 'operator',
    provider: 'Local',
    canEdit: true,
    canDelete: true,
    privateKeyFileName: key.fileName,
    hasCertificate: true,
    certificateFileName: certificate.fileName,
    certificate: {
      keyId: 'vault-key',
      principals: ['operator'],
      validBefore: '2000-01-01T00:00:00Z',
      signingCaFingerprint: 'SHA256:test',
    },
  };
  const requests: any[] = [];
  const discarded: string[] = [];
  let keySelection: any = { ...key, suggestedCertificate: certificate };
  let keyPickerError: unknown;
  let pendingKey: Promise<any> | undefined;
  let certificateSelection: any = certificate;
  let pickerError: unknown;
  let saveError: Error | undefined;
  let pendingCertificate: Promise<any> | undefined;
  const bridge = {
    selectSshPrivateKey: async () => {
      if (keyPickerError) throw keyPickerError;
      return pendingKey ?? keySelection;
    },
    selectSshCertificate: async () => {
      if (pickerError) throw pickerError;
      return pendingCertificate ?? certificateSelection;
    },
    discardSshPrivateKeySelection: async ({ selectionId }: { selectionId: string }) => {
      discarded.push(selectionId);
      return { discarded: true };
    },
    discardSshCertificateSelection: async ({ selectionId }: { selectionId: string }) => {
      discarded.push(selectionId);
      return { discarded: true };
    },
  } as unknown as NonNullable<Window['wormhole']>;
  let mountID = 0;
  const mountEditor = async (
    credential?: WormholeWorkspaceCredential,
    { authorized = true, editorOnly = true } = {},
    nativeSave?: (request: any) => Promise<boolean>,
  ) => {
    window.wormhole = bridge;
    await React.act(async () =>
      root.render(
        <TooltipProvider>
          <CredentialsPage
            key={++mountID}
            editorOnly={editorOnly}
            initialCredentials={credential ? [credential] : []}
            initialEditor={{ credential, username: 'operator' }}
            isAuthorized={authorized}
            onVaultSave={nativeSave}
            onCreate={async (request) => {
              requests.push(request);
              if (saveError) throw saveError;
            }}
            onUpdate={async (id, request) => {
              requests.push({ ...request, id });
              if (saveError) throw saveError;
            }}
            onDelete={async () => {}}
          />
        </TooltipProvider>,
      ),
    );
    await tick();
  };

  await mountEditor(undefined, { editorOnly: false });
  await click(button('Add credential', document));
  await input('credential-name', 'SSH password');
  await input('credential-username', 'operator');
  await input('credential-password', 'test-password');
  const passwordField = document.getElementById('credential-password') as HTMLInputElement;
  assert.equal(passwordField.defaultValue, '', 'the password must stay out of the rendered markup');
  const guidance =
    'Start a freedesktop Secret Service provider, unlock its keyring, and try again.';
  saveError = new Error(
    `Error invoking remote method 'workspace:create-credential': Error: ${guidance}`,
  );
  await click(button('Add credential'));
  assert.equal(dialog().getAttribute('data-state'), 'open');
  assert.equal(dialog().querySelector('[role="alert"]')?.textContent, guidance);
  assert.equal(button('Add credential').disabled, false);
  const failedRequest = requests.at(-1);
  assert.equal(failedRequest.password, 'test-password');
  const attempts = requests.length;
  saveError = undefined;
  await click(button('Add credential'));
  assert.equal(requests.length, attempts + 1);
  assert.deepEqual(requests.at(-1), failedRequest);
  assert.equal(passwordField.value, '', 'closing the editor must clear the password immediately');
  assert.ok(
    !document.querySelector('[role="dialog"][data-state="open"]'),
    'the credential editor should close after a successful retry',
  );

  await mountEditor();
  assert.match(certificateRow().textContent!, /No certificate attached/);
  await input('credential-name', 'Imported SSH');
  await click(
    button(
      'Select…',
      dialog().querySelector('[aria-label="SSH certificate"]')!.previousElementSibling!,
    ),
  );
  assert.match(certificateRow().textContent!, /id_ed25519-cert.pub/);
  await click(button('Remove', certificateRow()));
  assert.match(certificateRow().textContent!, /No certificate attached/);
  await click(button('Select…', certificateRow()));
  assert.match(certificateRow().textContent!, /validated when saving/);
  certificateSelection = null;
  await click(button('Replace…', certificateRow()));
  assert.match(certificateRow().textContent!, /id_ed25519-cert.pub/);
  pickerError = new Error('bad certificate file');
  await click(button('Replace…', certificateRow()));
  assert.match(dialog().textContent!, /bad certificate file/);
  pickerError = 'unexpected picker failure';
  await click(button('Replace…', certificateRow()));
  assert.match(dialog().textContent!, /Could not select the SSH certificate/);
  pickerError = undefined;
  certificateSelection = certificate;
  await input('credential-key-passphrase', 'one-shot-pass');
  saveError = new Error('certificate does not match');
  await submit();
  assert.equal(
    (document.getElementById('credential-key-passphrase') as HTMLInputElement).value,
    '',
  );
  assert.equal(requests.at(-1).certificateSelectionId, certificate.selectionId);
  assert.equal(requests.at(-1).passphrase, 'one-shot-pass');
  saveError = undefined;
  await select('credential-kind', 'Password');
  await input('credential-password', 'replacement-password');
  await submit();
  assert.equal(requests.at(-1).kind, 'password');
  assert.equal(requests.at(-1).password, 'replacement-password');
  assert.equal(requests.at(-1).passphrase, '');

  let smbSaves = 0;
  await mountEditor(
    { ...saved, kind: 'password', protocol: 'smb', hasCertificate: false },
    {},
    async () => {
      smbSaves++;
      return true;
    },
  );
  await input('credential-password', 'native-smb-guard');
  await submit();
  assert.match(dialog().textContent!, /SMB credentials are unavailable/);
  assert.equal(smbSaves, 0);
  await click(button('Cancel'));

  await mountEditor(saved);
  assert.match(certificateRow().textContent!, /Expired/);
  assert.match(certificateRow().textContent!, /vault-key/);
  await click(button('Replace…', certificateRow()));
  await submit();
  assert.equal(requests.at(-1).privateKeySelectionId, '');
  assert.equal(requests.at(-1).certificateSelectionId, certificate.selectionId);
  assert.equal(requests.at(-1).clearCertificate, false);

  await mountEditor({
    ...saved,
    certificate: {
      ...saved.certificate!,
      validBefore: new Date(Date.now() + 7 * 3600000).toISOString(),
    },
  });
  assert.match(certificateRow().textContent!, /Expires in 7 h/);
  await click(button('Remove', certificateRow()));
  await submit();
  assert.equal(requests.at(-1).clearCertificate, true);
  assert.equal(requests.at(-1).certificateSelectionId, '');

  await mountEditor({ ...saved, certificate: { ...saved.certificate!, validBefore: undefined } });
  assert.match(certificateRow().textContent!, /No expiry/);
  await click(button('Cancel'));
  await mountEditor({
    ...saved,
    kind: 'password',
    protocol: 'rdp',
    username: 'No username',
    domain: 'CORP',
    provider: 'Bitwarden',
    privateKeyFileName: undefined,
    certificateFileName: undefined,
    hasCertificate: false,
    certificate: undefined,
    bitwardenItemId: 'vault-item',
    bitwardenItemName: 'Vault login',
  });
  assert.equal((document.getElementById('credential-username') as HTMLInputElement).value, '');
  await click(button('Cancel'));
  await mountEditor();
  window.wormhole = undefined;
  await click(button('Select…', certificateRow()));
  await click(button('Select…', certificateRow().previousElementSibling!));
  window.wormhole = bridge;
  keySelection = key;
  await click(button('Select…', certificateRow().previousElementSibling!));
  assert.match(certificateRow().textContent!, /No certificate attached/);
  keySelection = null;
  await click(button('Select…', certificateRow().previousElementSibling!));
  assert.match(dialog().textContent!, /id_ed25519/);
  keyPickerError = new Error('Private key picker failed');
  await click(button('Select…', certificateRow().previousElementSibling!));
  assert.match(dialog().textContent!, /Private key picker failed/);
  keyPickerError = 'unexpected';
  await click(button('Select…', certificateRow().previousElementSibling!));
  assert.match(dialog().textContent!, /Could not select the SSH key/);
  keyPickerError = undefined;
  let resolvePicker: (value: any) => void = () => {};
  pendingCertificate = new Promise((resolve) => {
    resolvePicker = resolve;
  });
  await click(button('Select…', certificateRow()));
  await click(button('Cancel'));
  await React.act(async () => resolvePicker(certificate));
  await tick();
  assert.ok(discarded.includes(certificate.selectionId));
  pendingCertificate = undefined;
  await mountEditor();
  let resolveKey: (value: any) => void = () => {};
  pendingKey = new Promise((resolve) => {
    resolveKey = resolve;
  });
  await click(button('Select…', certificateRow().previousElementSibling!));
  await click(button('Cancel'));
  await React.act(async () => resolveKey({ ...key, suggestedCertificate: certificate }));
  await tick();
  assert.ok(discarded.includes(key.selectionId));
  pendingKey = undefined;
  await mountEditor(saved, { authorized: false });
  assert.equal(document.querySelector('[role="dialog"]'), null);

  // Locking resets the editor while its authorized mutation may still finish.
  // That completion must not close or put errors into a newly opened draft.
  const regularKey = ++mountID;
  for (const rejectSave of [false, true]) {
    let finishSave: () => void = () => {};
    let failSave: (error: Error) => void = () => {};
    const pendingSave = new Promise<void>((resolve, reject) => {
      finishSave = resolve;
      failSave = reject;
    });
    const regular = async (isAuthorized: boolean) => {
      await React.act(async () =>
        root.render(
          <TooltipProvider>
            <CredentialsPage
              key={regularKey + Number(rejectSave)}
              initialCredentials={[saved]}
              isAuthorized={isAuthorized}
              onCreate={async () => {}}
              onUpdate={() => pendingSave}
              onDelete={async () => {}}
            />
          </TooltipProvider>,
        ),
      );
      await tick();
    };
    await regular(true);
    const edit = document.querySelector<HTMLElement>('[aria-label="Edit CA login"]');
    assert.ok(edit);
    await click(edit);
    await submit();
    await regular(false);
    await regular(true);
    await click(button('Add credential', document));
    await input('credential-name', 'Keep this draft');
    await input('credential-password', 'unsaved-password');
    const unsavedPassword = document.getElementById('credential-password') as HTMLInputElement;
    await React.act(async () => {
      if (rejectSave) failSave(new Error('old operation failed'));
      else finishSave();
    });
    await tick();
    assert.ok(dialog(), 'the old operation closed a new editor');
    assert.equal(
      dialog().hasAttribute('data-closed'),
      false,
      'the old operation dismissed a new editor',
    );
    assert.equal(
      (document.getElementById('credential-name') as HTMLInputElement).value,
      'Keep this draft',
    );
    assert.doesNotMatch(dialog().textContent!, /old operation failed/);
    if (rejectSave) await regular(false);
    else await click(button('Cancel'));
    assert.equal(unsavedPassword.value, '');
  }
  mountID += 2; // The regular-page lifecycle fixtures above reserve two React keys.
  // Actual native credential editor: mutable secret bytes never enter the draft,
  // and the callback must consume them before awaiting native authentication.
  const nativeRequests: any[] = [];
  let nativeError = false,
    nativeRefresh = true;
  const nativeSave = async (request: any) => {
    nativeRequests.push({
      ...request,
      metadata: { ...request.metadata },
      password: request.password.slice(),
      passphrase: request.passphrase.slice(),
      borrowed: request,
    });
    if (nativeError) throw Error('private native diagnostic');
    return nativeRefresh;
  };
  const passwordCredential = {
    ...saved,
    rowVersion: '7',
    kind: 'password' as const,
    privateKeyFileName: undefined,
    hasCertificate: false,
    certificateFileName: undefined,
  };
  await mountEditor(passwordCredential, {}, nativeSave);
  await input('credential-password', 'native-password');
  await submit();
  assert.equal(new TextDecoder().decode(nativeRequests.at(-1).password), 'native-password');
  assert.equal(nativeRequests.at(-1).rowVersion, '7');
  assert.equal(nativeRequests.at(-1).metadata.id, saved.id);
  assert.ok(nativeRequests.at(-1).borrowed.password.every((x: number) => x === 0));
  await mountEditor({ ...passwordCredential, protocol: 'vnc' }, {}, nativeSave);
  await submit();
  assert.equal(nativeRequests.at(-1).metadata.username, '');
  assert.equal(nativeRequests.at(-1).password.length, 0);
  await mountEditor(
    {
      ...passwordCredential,
      protocol: 'rdp',
      domain: 'CORP',
      provider: 'Bitwarden',
      bitwardenItemId: 'item',
      bitwardenItemName: 'Login',
    },
    {},
    nativeSave,
  );
  await submit();
  assert.equal(nativeRequests.at(-1).metadata.provider, 'Bitwarden');
  assert.equal(nativeRequests.at(-1).metadata.domain, 'CORP');
  nativeError = true;
  await mountEditor(passwordCredential, {}, nativeSave);
  await input('credential-password', 'replacement');
  await submit();
  let nativeCount = nativeRequests.length;
  await submit();
  assert.equal(nativeRequests.length, nativeCount);
  assert.match(dialog().textContent!, /replacement password again/);
  nativeError = false;
  await input('credential-password', 'replacement');
  await submit();
  assert.equal(nativeRequests.length, nativeCount + 1);
  nativeError = true;
  certificateSelection = certificate;
  await mountEditor({ ...saved, rowVersion: '2' }, {}, nativeSave);
  await click(button('Replace…', certificateRow()));
  await submit();
  nativeCount = nativeRequests.length;
  await submit();
  assert.equal(nativeRequests.length, nativeCount);
  assert.match(dialog().textContent!, /certificate again/);
  nativeError = false;
  await click(button('Replace…', certificateRow()));
  await submit();
  assert.equal(nativeRequests.length, nativeCount + 1);
  // Failed imports require reselection and explicit re-entry of a supplied factor.
  nativeError = true;
  keySelection = key;
  await mountEditor({ ...saved, rowVersion: '3' }, {}, nativeSave);
  await click(button('Replace…', certificateRow().previousElementSibling!));
  await input('credential-key-passphrase', 'native-passphrase');
  await submit();
  assert.equal(new TextDecoder().decode(nativeRequests.at(-1).passphrase), 'native-passphrase');
  assert.ok(nativeRequests.at(-1).borrowed.passphrase.every((x: number) => x === 0));
  assert.equal(
    (document.getElementById('credential-key-passphrase') as HTMLInputElement).value,
    '',
  );
  assert.doesNotMatch(dialog().textContent!, /private native diagnostic/);
  const failedCount = nativeRequests.length;
  await submit();
  assert.equal(nativeRequests.length, failedCount);
  await click(button('Replace…', certificateRow().previousElementSibling!));
  await submit();
  assert.equal(nativeRequests.length, failedCount);
  assert.match(dialog().textContent!, /passphrase again/);
  nativeError = false;
  await input('credential-key-passphrase', 'native-passphrase');
  await submit();
  assert.equal(nativeRequests.length, failedCount + 1);
  await mountEditor(undefined, {}, nativeSave);
  await submit();
  assert.equal(nativeRequests.length, failedCount + 1);
  await input('credential-name', 'Created native key');
  await click(button('Select…', certificateRow().previousElementSibling!));
  await submit();
  assert.equal(nativeRequests.at(-1).rowVersion, '0');
  assert.equal(nativeRequests.at(-1).metadata.id, '');
  nativeRefresh = false;
  await mountEditor(passwordCredential, {}, nativeSave);
  await submit();
  nativeRefresh = true;
  for (const fail of [false, true]) {
    let finish!: (value: boolean) => void, reject!: (error: Error) => void;
    const pending = new Promise<boolean>((yes, no) => {
      finish = yes;
      reject = no;
    });
    let calls = 0;
    await mountEditor(passwordCredential, {}, (request) => {
      calls++;
      assert.equal(new TextDecoder().decode(request.password), 'pending-secret');
      return pending;
    });
    await input('credential-password', 'pending-secret');
    await submit();
    await submit();
    assert.equal(calls, 1);
    assert.equal((document.getElementById('credential-password') as HTMLInputElement).value, '');
    await mountEditor(passwordCredential, {}, nativeSave);
    await input('credential-name', 'New draft');
    await React.act(async () => {
      if (fail) reject(Error('old diagnostic'));
      else finish(true);
    });
    await tick();
    assert.equal(
      (document.getElementById('credential-name') as HTMLInputElement).value,
      'New draft',
    );
    assert.doesNotMatch(dialog().textContent!, /old diagnostic/);
  }
  await React.act(async () => root.unmount());

  // Mount the real connection editor: creation must leave the connection open,
  // select the newly saved credential and preserve the user's target fields.
  const appRoot = createRoot(document.getElementById('root')!);
  const bareKey: WormholeWorkspaceCredential = {
    ...saved,
    id: '44444444-4444-4444-8444-444444444444',
    name: 'Bare key',
    hasCertificate: false,
    certificate: undefined,
    certificateFileName: undefined,
  };
  const passwordProfile: WormholeWorkspaceCredential = {
    ...bareKey,
    id: '55555555-5555-4555-8555-555555555555',
    name: 'Saved password',
    kind: 'password',
    privateKeyFileName: undefined,
  };
  let workspaceTree: WormholeWorkspaceSnapshot['tree'] = [];
  const nodeWrites: any[] = [];
  let sessionOpens = 0;
  window.wormhole = undefined;
  await React.act(async () =>
    appRoot.render(
      <ContextMenuOverlayProvider>
        <App
          initialAuthState={{
            mode: 'disabled',
            fallback: 'pin',
            idleTimeoutMinutes: null,
            hasPin: false,
            hasPassword: false,
            isCorrupted: false,
            configured: false,
            windowsHello: { available: false, message: '' },
          }}
          initialWorkspace={{
            tree: [],
            credentials: [bareKey, passwordProfile],
            credentialOptions: { ssh: [bareKey, passwordProfile], rdp: [], vnc: [] },
            tunnels: [],
          }}
          initialSettings={{
            theme: 'dark',
            promptBeforeTunnelConnect: true,
            autoCopyOnSelect: false,
            confirmOnTabClose: true,
            confirmOnWindowClose: true,
            sidebarWidth: 320,
            sidebarPinned: true,
            connectionTreeExpansion: null,
            autoCheckForUpdates: false,
            lastUpdateCheck: null,
            skippedUpdateVersion: null,
          }}
        />
      </ContextMenuOverlayProvider>,
    ),
  );
  await tick();
  await click(document.querySelector<HTMLElement>('[aria-keyshortcuts="Control+K Meta+K"]')!);
  await input('connection-host', 'server.example.test');
  assert.match(document.getElementById('connection-authentication')!.textContent!, /Password/);
  const methods = await select('connection-authentication', 'SSH Key');
  assert.deepEqual(methods, ['Password', 'SSH Key', 'Certificate']);
  assert.equal(document.getElementById('connection-inline-password'), null);
  assert.doesNotMatch(dialog().textContent!, /Use saved credentials/);
  assert.match(dialog().textContent!, /Select or add an SSH key/);
  await submit();
  assert.match(dialog().textContent!, /Quick Connect/);
  await click(button('Add SSH key…'));
  await click(button('Cancel'));
  await select('connection-authentication', 'Password');
  assert.ok(document.getElementById('connection-inline-password'));
  assert.ok(document.getElementById('connection-username'));
  await input('connection-inline-password', 'discard-on-method-change');
  await select('connection-authentication', 'Certificate');
  assert.equal(document.getElementById('connection-inline-password'), null);
  assert.match(dialog().textContent!, /Select or add a certificate/);
  await click(button('Add certificate…'));
  assert.equal((document.getElementById('credential-kind') as HTMLButtonElement).disabled, true);
  window.wormhole = {
    ...bridge,
    hideTreeTooltip: () => {},
    onDismissTreeMenu: () => () => {},
    createCredential: async (request) => {
      requests.push(request);
      return saved;
    },
    loadWorkspace: async () => ({
      tree: workspaceTree,
      credentials: [saved, bareKey, passwordProfile],
      credentialOptions: { ssh: [saved, bareKey, passwordProfile], rdp: [], vnc: [] },
      tunnels: [],
    }),
    createWorkspaceNode: async (request) => {
      nodeWrites.push(request);
      workspaceTree = [
        { ...request, port: request.port || undefined, id: 'saved-node', persisted: false },
      ];
      return { nodeId: 'saved-node' };
    },
    updateWorkspaceNode: async (request) => {
      nodeWrites.push(request);
      workspaceTree = [{ ...request, port: request.port || undefined, persisted: false }];
      return { updated: true };
    },
    openSshSession: async () => {
      sessionOpens++;
      throw new Error('SSH certificate expired on 2026-10-24 14:00 UTC; replace the certificate');
    },
    reportActiveSessionCount: async () => {},
    rdpExternalClientRequirement: async () => ({ required: false }),
  } as unknown as NonNullable<Window['wormhole']>;
  keySelection = key;
  await input('credential-name', 'Shortcut key');
  await input('credential-username', 'operator');
  await click(button('Select…', certificateRow().previousElementSibling!));
  const requestsBeforeCertificate = requests.length;
  await submit();
  assert.equal(requests.length, requestsBeforeCertificate, 'certificate mode accepted a bare key');
  assert.match(dialog().textContent!, /Select an SSH certificate/);
  await click(button('Select…', certificateRow()));
  await submit();
  assert.match(dialog().textContent!, /Quick Connect/);
  assert.equal(
    (document.getElementById('connection-host') as HTMLInputElement).value,
    'server.example.test',
  );
  assert.match(document.getElementById('connection-credential')!.textContent!, /CA login/);
  assert.match(document.getElementById('connection-authentication')!.textContent!, /Certificate/);
  assert.equal(document.getElementById('connection-inline-password'), null);
  assert.equal(requests.at(-1).kind, 'sshKey');
  assert.equal(requests.at(-1).certificateSelectionId, certificate.selectionId);
  await click(button('Connect'));
  for (
    let attempt = 0;
    attempt < 50 && !document.body.textContent?.includes('SSH certificate expired');
    attempt++
  )
    await tick();
  assert.ok(
    document.body.textContent?.includes('SSH certificate expired'),
    document.body.innerText.slice(-4000),
  );
  await click(button('Replace certificate…', document));
  assert.match(dialog().textContent!, /Edit credential/);
  assert.match(certificateRow().textContent!, /vault-key/);
  await click(button('Cancel'));

  // Saved create/edit share the selector, its filters, validation and persistence.
  await click(document.querySelector<HTMLElement>('[aria-label="New connection"]')!);
  assert.match(
    document.getElementById('connection-authentication')!.textContent!,
    /Inherit from folder/,
  );
  await input('connection-name', 'Saved certificate target');
  await input('connection-host', 'saved.example.test');
  await select('connection-authentication', 'SSH Key');
  const keyOptions = await select('connection-credential', 'Bare key · Local');
  assert.deepEqual(keyOptions, ['Inherit from folder', 'Bare key · Local']);
  assert.equal((button('Save connection') as HTMLButtonElement).disabled, false);
  await select('connection-authentication', 'Certificate');
  assert.equal((button('Save connection') as HTMLButtonElement).disabled, true);
  await submit();
  assert.equal(nodeWrites.length, 0);
  const certificateOptions = await select('connection-credential', 'CA login · Local');
  assert.deepEqual(certificateOptions, ['Inherit from folder', 'CA login · Local']);
  await click(button('Save connection'));
  assert.equal(nodeWrites.at(-1).credentialId, saved.id);
  assert.equal(nodeWrites.at(-1).credentialMode, 2);
  assert.equal(nodeWrites.at(-1).inlinePasswordAction, 'clear');
  const editSaved = async () => {
    const row = button('Saved certificate target', document);
    await React.act(async () =>
      row.dispatchEvent(
        new MouseEvent('contextmenu', { bubbles: true, cancelable: true, button: 2 }),
      ),
    );
    await tick();
    const edit = [...document.querySelectorAll<HTMLElement>('[role="menuitem"]')].find(
      (item) => item.textContent?.trim() === 'Edit',
    );
    assert.ok(edit);
    await click(edit);
  };
  await editSaved();
  assert.match(document.getElementById('connection-authentication')!.textContent!, /Certificate/);
  assert.match(document.getElementById('connection-credential')!.textContent!, /CA login/);
  assert.equal(document.getElementById('connection-inline-password'), null);
  await select('connection-authentication', 'SSH Key');
  await select('connection-credential', 'Bare key · Local');
  assert.equal(
    (button('Save changes') as HTMLButtonElement).disabled,
    false,
    dialog().textContent!,
  );
  await click(button('Save changes'));
  assert.equal(nodeWrites.length, 2, dialog()?.textContent);
  assert.equal(nodeWrites.at(-1).credentialId, bareKey.id);
  await editSaved();
  assert.match(document.getElementById('connection-authentication')!.textContent!, /SSH Key/);
  await select('connection-credential', 'Inherit from folder');
  assert.match(
    document.getElementById('connection-authentication')!.textContent!,
    /Inherit from folder/,
  );
  assert.equal(document.getElementById('connection-inline-password'), null);
  await click(button('Save changes'));
  assert.equal(nodeWrites.at(-1).credentialMode, 0);
  assert.equal(nodeWrites.at(-1).credentialId, '');
  await editSaved();
  assert.match(
    document.getElementById('connection-authentication')!.textContent!,
    /Inherit from folder/,
  );
  await select('connection-authentication', 'Password');
  const field = (id: string) => document.getElementById(id) as HTMLInputElement;
  assert.equal(field('connection-inline-password').value, '');
  assert.equal(field('connection-inline-password').required, false);
  assert.equal(field('connection-username').required, false);
  assert.equal(button('Save changes').disabled, false);
  await click(button('Cancel'));

  await click(document.querySelector<HTMLElement>('[aria-keyshortcuts="Control+K Meta+K"]')!);
  assert.match(document.getElementById('connection-authentication')!.textContent!, /Password/);
  await input('connection-host', '127.0.0.1');
  const initialSessionOpens = sessionOpens;
  const toggleSaved = () =>
    click(
      [...dialog().querySelectorAll('label')].find(
        (label) => label.textContent === 'Use saved credentials',
      )!,
    );
  for (const protocol of ['SSH', 'SFTP']) {
    if (protocol === 'SFTP') await select('connection-protocol', protocol);
    await input('connection-port', '2222');
    await toggleSaved();
    const username = field('connection-username');
    const password = field('connection-inline-password');
    for (const control of [username, password]) {
      assert.equal(control.required, true);
      assert.match(control.labels![0].textContent!, /required/i);
      assert.doesNotMatch(control.placeholder, /optional/i);
    }
    await input(username.id, '   ');
    await input(password.id, ' test-only ');
    assert.equal(button('Connect').disabled, true);
    await submit();
    assert.equal(field(password.id).value, ' test-only ');
    await input(username.id, 'operator');
    await input(password.id, '');
    assert.equal(button('Connect').disabled, true);
    // Exercise the submit handler even when native form validation is bypassed.
    await submit();
    assert.equal(field(username.id).value, 'operator');
    assert.equal(field('connection-host').value, '127.0.0.1');
    assert.equal(field('connection-port').value, '2222');
    assert.equal(
      sessionOpens,
      initialSessionOpens,
      'incomplete credentials must not open a session',
    );
    await input(password.id, ' ');
    assert.equal(button('Connect').disabled, false, 'password whitespace must be preserved');
    await input(password.id, '');
    await toggleSaved();
    assert.equal(document.getElementById(password.id), null);
    assert.equal(button('Connect').disabled, false);
    await select('connection-credential', 'Saved password · Local');
    assert.equal(button('Connect').disabled, false);
  }
  await select('connection-authentication', 'SSH Key');
  await select('connection-credential', 'Bare key · Local');
  await select('connection-protocol', 'RDP');
  assert.equal(document.getElementById('connection-authentication'), null);
  await click(button('Cancel'));
  window.wormhole = undefined;
  await React.act(async () => appRoot.unmount());
};
