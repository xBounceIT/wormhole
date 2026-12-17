import startupLogo from '../Assets/wormhole-logo-transparent.png';
import { tooltipDarkColor, tooltipLightColor } from '../electron/tree-tooltip';
import { applyTheme, clearLegacyTheme, getInitialTheme, readLegacyTheme } from './theme';

window.addEventListener('error', () => window.wormhole?.reportRendererFailure('uncaught-error'));
window.addEventListener('unhandledrejection', () =>
  window.wormhole?.reportRendererFailure('unhandled-rejection'),
);

const platform = window.wormhole?.platform;
if (platform === 'linux' || platform === 'darwin') {
  document.documentElement.dataset.platform = platform;
}

// Resolve the stored/system theme before React renders so the very first painted
// frame already has the correct background. Deferring this to a post-mount effect
// leaves a light-theme frame visible until the `.dark` class lands — the startup
// flash.
const legacyTheme = readLegacyTheme();
applyTheme(getInitialTheme(legacyTheme));

const rootElement = document.getElementById('root');
if (!rootElement) throw new Error('Wormhole startup root is missing.');
const root: HTMLElement = rootElement;

let workspaceModulePromise: Promise<typeof import('./WorkspaceRoot')> | undefined;
let startupRequest: Promise<WormholeStartupSnapshot> | undefined;

function loadWorkspaceModule() {
  workspaceModulePromise ??= import('./WorkspaceRoot').catch((error) => {
    workspaceModulePromise = undefined;
    throw error;
  });
  return workspaceModulePromise;
}

function renderLoading() {
  root.innerHTML = `
    <main class="startup-shell startup-loading-shell">
      <div class="startup-loading" role="status" aria-label="Wormhole is loading">
        <div class="startup-logo-stage" aria-label="Wormhole">
          <img class="startup-logo startup-logo-base" src="${startupLogo}" alt="" />
          <img class="startup-logo startup-logo-shine" src="${startupLogo}" alt="" aria-hidden="true" />
        </div>
      </div>
    </main>`;
}

function renderCard(title: string, detail: string, icon: 'key' | 'lock' = 'key'): HTMLElement {
  root.innerHTML = `
    <main class="startup-shell">
      <section class="startup-card">
        <div class="startup-heading">
          <span class="startup-mark-box">
            <svg aria-hidden="true" class="startup-mark startup-mark-${icon}" viewBox="0 0 24 24">
              ${
                icon === 'lock'
                  ? '<rect x="3" y="11" width="18" height="11" rx="2"></rect><path d="M7 11V7a5 5 0 0 1 10 0v4"></path>'
                  : '<path d="M12 3a5 5 0 0 0-3.54 8.54L5 15v4h4v-2h2v-2h1.17A5 5 0 1 0 12 3Zm0 2a3 3 0 1 1 0 6 3 3 0 0 1 0-6Z"></path>'
              }
            </svg>
          </span>
          <span>
            <strong></strong>
            <small></small>
          </span>
        </div>
      </section>
    </main>`;
  root.querySelector('strong')!.textContent = title;
  root.querySelector('small')!.textContent = detail;
  return root.querySelector('.startup-card')!;
}

function showError(message: string) {
  window.wormhole?.markStartupReady();
  const card = renderCard("Wormhole couldn't open", message);
  const retry = document.createElement('button');
  retry.className = 'startup-button';
  retry.type = 'button';
  retry.textContent = 'Try again';
  retry.addEventListener('click', () => {
    startupRequest = undefined;
    renderLoading();
    void bootstrap();
  });
  card.append(retry);
}

async function mountWorkspace(
  startup: WormholeStartupSnapshot,
  workspace: WormholeWorkspaceSnapshot,
) {
  renderLoading();
  try {
    const { mountWorkspaceApp } = await loadWorkspaceModule();
    mountWorkspaceApp(root, {
      initialAuthState: startup.auth,
      initialSettings: startup.settings,
      initialWorkspace: workspace,
    });
  } catch (error) {
    window.wormhole?.reportRendererFailure('workspace-mount');
    showError(error instanceof Error ? error.message : "Wormhole couldn't load the workspace.");
  }
}

function showUnlock(startup: WormholeStartupSnapshot) {
  const { auth } = startup;
  const method: WormholeAuthFallback =
    auth.mode === 'password' || (auth.mode === 'windowsHello' && auth.fallback === 'password')
      ? 'password'
      : 'pin';
  const isHelloMode = auth.mode === 'windowsHello';
  const fallbackName = method === 'pin' ? 'Wormhole PIN' : 'Wormhole password';
  const card = renderCard('Wormhole is locked', 'Unlock to load your connections.', 'lock');
  window.wormhole?.markStartupReady();
  let busy = false;

  const form = document.createElement('form');
  form.className = 'startup-form';
  const label = document.createElement('label');
  label.htmlFor = 'startup-secret';
  label.textContent = fallbackName;
  const input = document.createElement('input');
  input.autocomplete = 'current-password';
  input.id = 'startup-secret';
  input.placeholder = `Enter your ${method === 'pin' ? 'Wormhole PIN' : 'password'}`;
  input.type = 'password';
  if (method === 'pin') input.inputMode = 'numeric';
  const passwordField = document.createElement('div');
  passwordField.className = 'startup-password-field';
  const visibility = document.createElement('button');
  visibility.className = 'startup-password-toggle';
  visibility.type = 'button';
  visibility.setAttribute('aria-controls', input.id);
  const tooltip = document.createElement('span');
  tooltip.className = 'startup-tooltip';
  tooltip.setAttribute('role', 'tooltip');
  tooltip.style.setProperty('--tooltip-dark', tooltipDarkColor);
  tooltip.style.setProperty('--tooltip-light', tooltipLightColor);
  function setPasswordVisible(visible: boolean) {
    input.type = visible ? 'text' : 'password';
    const label = visible ? 'Hide password' : 'Show password';
    visibility.innerHTML = `
      <svg aria-hidden="true" viewBox="0 0 24 24" fill="none" stroke="currentColor"
        stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
        ${
          visible
            ? '<path d="M10.733 5.076a10.744 10.744 0 0 1 11.205 6.575 1 1 0 0 1 0 .696 10.747 10.747 0 0 1-1.444 2.49M14.084 14.158a3 3 0 0 1-4.242-4.242M17.479 17.499a10.75 10.75 0 0 1-15.417-5.151 1 1 0 0 1 0-.696 10.75 10.75 0 0 1 4.446-5.143M2 2l20 20" />'
            : '<path d="M2.062 12.348a1 1 0 0 1 0-.696 10.75 10.75 0 0 1 19.876 0 1 1 0 0 1 0 .696 10.75 10.75 0 0 1-19.876 0" /><circle cx="12" cy="12" r="3" />'
        }
      </svg>`;
    visibility.setAttribute('aria-label', label);
    tooltip.textContent = label;
    visibility.setAttribute('aria-pressed', String(visible));
  }
  setPasswordVisible(false);
  visibility.addEventListener('click', () => {
    if (!busy) setPasswordVisible(input.type === 'password');
  });
  passwordField.append(input, visibility, tooltip);
  const status = document.createElement('p');
  status.className = 'startup-status';
  const submit = document.createElement('button');
  submit.className = 'startup-button';
  submit.disabled = true;
  submit.type = 'submit';
  submit.textContent = 'Unlock';
  input.addEventListener('input', () => {
    submit.disabled = busy || input.value.length === 0;
  });
  form.append(label, passwordField, status, submit);

  const hello = document.createElement('button');
  hello.className = 'startup-button startup-button-secondary';
  hello.type = 'button';
  hello.textContent = 'Use Windows Hello';
  hello.addEventListener('click', () => void tryWindowsHello());

  async function tryWindowsHello() {
    if (busy || !window.wormhole) return;
    const api = window.wormhole;
    busy = true;
    input.disabled = true;
    visibility.disabled = true;
    setPasswordVisible(false);
    submit.disabled = true;
    status.textContent = 'Waiting for Windows Hello…';
    const checkAvailability = async () => {
      const availability = await api.checkWindowsHello().catch((error: unknown) => {
        hello.remove();
        throw error;
      });
      if (!availability.available) {
        hello.remove();
        status.textContent = `${availability.message} You can use your ${fallbackName} instead.`;
      } else if (!hello.isConnected) {
        card.insertBefore(hello, form);
      }
      return availability.available;
    };
    try {
      if (!(await checkAvailability())) return;
      const result = await api.verifyWindowsHello().catch(() => ({
        succeeded: false,
        message: `Windows Hello couldn't verify you. Try again or use your ${fallbackName}.`,
      }));
      if (!result.succeeded) {
        status.textContent = result.message || `Windows Hello didn't recognize you.`;
        await checkAvailability();
        return;
      }
      try {
        const workspace = await api.loadWorkspace();
        await mountWorkspace(startup, workspace);
      } catch {
        status.textContent = "Wormhole couldn't load the workspace. Try again.";
      }
    } catch {
      status.textContent = `Windows Hello isn't available right now. Use your ${fallbackName}.`;
    } finally {
      busy = false;
      input.disabled = false;
      visibility.disabled = false;
      submit.disabled = input.value.length === 0;
      if (!hello.isConnected) input.focus();
    }
  }

  card.append(form);
  if (!isHelloMode) input.focus();

  form.addEventListener('submit', (event) => {
    event.preventDefault();
    const api = window.wormhole;
    if (busy || !input.value || !api) return;
    busy = true;
    input.disabled = true;
    visibility.disabled = true;
    setPasswordVisible(false);
    submit.disabled = true;
    submit.textContent = 'Checking…';
    status.textContent = 'Checking…';
    void api
      .unlockStartup({ method, secret: input.value })
      .then(async (result) => {
        if (!result.succeeded || !result.workspace) {
          input.value = '';
          status.textContent =
            result.message || (method === 'pin' ? 'Invalid PIN.' : 'Invalid password.');
          return;
        }
        input.value = '';
        await mountWorkspace(startup, result.workspace);
      })
      .catch(() => {
        status.textContent = "Wormhole couldn't unlock. Try again.";
      })
      .finally(() => {
        busy = false;
        input.disabled = false;
        visibility.disabled = false;
        submit.disabled = input.value.length === 0;
        submit.textContent = 'Unlock';
        input.focus();
      });
  });

  if (isHelloMode) void tryWindowsHello();
}

async function bootstrap() {
  // The full React workspace is fetched only after the static frame can paint. Its parsing then
  // overlaps the single native bootstrap process instead of extending the blank-window phase.
  window.setTimeout(() => void loadWorkspaceModule().catch(() => undefined), 0);
  if (!window.wormhole) {
    showError('Wormhole could not start correctly.');
    return;
  }
  try {
    startupRequest ??= window.wormhole.loadStartup(legacyTheme ?? undefined).then((startup) => {
      applyTheme(startup.settings.theme);
      if (startup.themeMigration.handled) clearLegacyTheme();
      return startup;
    });
    const startup = await startupRequest;
    if (startup.auth.configured) {
      showUnlock(startup);
      return;
    }
    if (!startup.workspace) throw new Error('Wormhole could not load the workspace.');
    // Optional vault authentication belongs to actions that need its contents, not startup.
    await mountWorkspace(startup, startup.workspace);
  } catch (error) {
    startupRequest = undefined;
    showError(error instanceof Error ? error.message : "Wormhole couldn't start.");
  }
}

void bootstrap();
