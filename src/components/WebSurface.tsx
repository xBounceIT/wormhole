import {
  useContext,
  useEffect,
  useLayoutEffect,
  useRef,
  useState,
  type MouseEventHandler,
  type ReactNode,
  type RefObject,
  type Ref,
} from 'react';
import {
  AlertCircle,
  ArrowLeft,
  ArrowRight,
  BookmarkPlus,
  Download,
  Globe,
  LoaderCircle,
  LockKeyhole,
  Plus,
  RefreshCcw,
  ShieldAlert,
  ShieldCheck,
  X,
} from 'lucide-react';
import bitwardenIcon from '../../Assets/Bitwarden/bitwarden-icon.png';
import { Button } from '@/components/ui/button';
import { TextTooltip } from '@/components/ui/tooltip';
import { keepHorizontalItemVisible } from '@/horizontal-scroll';
import { BrowserActionsContext } from '../browser-bookmarks';
import { BrowserBookmarkBar } from './BrowserBookmarks';
import {
  BrowserConnectionLoading,
  ConnectionTransition,
  type BrowserLoadingSession,
} from './ConnectionTransition';

type WebSessionSurface = BrowserLoadingSession & {
  id: string;
  protocol: 'sftp' | 'smb' | 'ssh' | 'rdp' | 'http' | 'https' | 'vnc' | 'serial';
  status: 'connecting' | 'connected' | 'failed' | 'closed' | 'placeholder';
  error?: string;
  webUrl?: string;
  webCanGoBack?: boolean;
  webCanGoForward?: boolean;
  webIsLoading?: boolean;
  webBrowser?: WormholeWebBrowserState;
  bitwardenPopupUrl?: string;
  bitwardenVaultAvailable?: boolean;
};

type BrowserTab = WormholeWebBrowserState['tabs'][number];
type BrowserCommand = (
  operation: Parameters<NonNullable<Window['wormhole']>['commandWebSession']>[0]['operation'],
  details?: { tabId?: string; warningId?: string; downloadId?: string; url?: string },
) => void;

type WebSurfaceProps = {
  session: WebSessionSurface;
  isActive: boolean;
  isAuthorized: boolean;
  isOccluded?: boolean;
  captureWhenOccluded?: boolean;
  bitwardenOpen: boolean;
  loadingFallbackShown?: boolean;
  onReconnect: (sessionId: string) => void;
};

export function WebSurface({ loadingFallbackShown, ...props }: WebSurfaceProps) {
  const { session } = props;
  const opening = session.status === 'connecting' || session.status === 'placeholder';
  const loading = <BrowserConnectionLoading session={session} />;
  return (
    <ConnectionTransition
      connected={session.status === 'connected'}
      initialPending={loadingFallbackShown ? loading : undefined}
      pending={opening ? loading : null}
    >
      {(covered) => <WebSurfaceContent {...props} connectionCovered={covered} />}
    </ConnectionTransition>
  );
}

function browserPresentation(
  session: WebSessionSurface,
  isActive: boolean,
  isAuthorized: boolean,
  connectionCovered: boolean,
  isOccluded: boolean,
  captureWhenOccluded: boolean,
) {
  const browser = session.webBrowser;
  const vpnInterrupted =
    browser?.vpnStatus === 'reconnecting' || browser?.vpnStatus === 'disconnected';
  const tab = browser?.tabs.find((candidate) => candidate.id === browser.activeTabId);
  // A WebContentsView is above the renderer, so attach it after the loading layer fades.
  const available =
    isActive && isAuthorized && session.status === 'connected' && !connectionCovered;
  const ready = available && !isOccluded;
  const blank = tab?.url === 'about:blank';
  const warning = tab?.certificateWarning;
  const warningId = warning?.id;
  const showBitwarden = Boolean(session.bitwardenVaultAvailable || session.bitwardenPopupUrl);
  const canShowPage = !blank && !tab?.error && !warning;
  const visible = ready && canShowPage;
  const showPreview = available && isOccluded && captureWhenOccluded && canShowPage;
  const currentAddress =
    tab?.url ||
    session.webUrl ||
    `${session.protocol}://${session.host}${session.port ? `:${session.port}` : ''}`;
  const initialAddress = currentAddress === 'about:blank' ? '' : currentAddress;
  return {
    vpnInterrupted,
    tab,
    available,
    ready,
    blank,
    warning,
    warningId,
    showBitwarden,
    visible,
    showPreview,
    currentAddress,
    initialAddress,
  };
}

function WebSurfaceContent({
  session,
  isActive,
  isAuthorized,
  isOccluded = false,
  captureWhenOccluded = true,
  bitwardenOpen,
  connectionCovered,
  onReconnect,
}: WebSurfaceProps & { connectionCovered: boolean }) {
  const tabListRef = useRef<HTMLDivElement>(null);
  const bitwardenButtonRef = useRef<HTMLButtonElement>(null);
  const addressRef = useRef<HTMLInputElement>(null);
  const certificateBackRef = useRef<HTMLButtonElement>(null);
  const commandRequest = useRef(0);
  const browserActions = useContext(BrowserActionsContext);
  const bookmarks = browserActions?.bookmarks(session.id);
  const browser = session.webBrowser;
  const {
    vpnInterrupted,
    tab,
    available,
    ready,
    blank,
    warning,
    warningId,
    showBitwarden,
    visible,
    showPreview,
    currentAddress,
    initialAddress,
  } = browserPresentation(
    session,
    isActive,
    isAuthorized,
    connectionCovered,
    isOccluded,
    captureWhenOccluded,
  );
  const [address, setAddress] = useState(initialAddress);
  const [commandError, setCommandError] = useState('');
  const pageKey = `${session.id}:${tab?.id ?? ''}`;
  const { surfaceRef, preview } = useWebSurfaceBounds({
    sessionId: session.id,
    pageKey,
    available,
    visible,
    showPreview,
    captureWhenOccluded,
  });

  const [navigation, setNavigation] = useState({ pageKey, currentAddress });
  if (navigation.pageKey !== pageKey || navigation.currentAddress !== currentAddress) {
    setNavigation({ pageKey, currentAddress });
    setAddress(initialAddress);
    setCommandError('');
  }
  useLayoutEffect(() => {
    const list = tabListRef.current;
    const selected = list?.querySelector('[aria-selected="true"]')?.parentElement;
    if (!ready || !list || !selected) return;
    return keepHorizontalItemVisible(list, selected);
  }, [ready, tab?.id]);

  useEffect(() => {
    if (ready && blank) addressRef.current?.focus();
    if (ready && warningId) certificateBackRef.current?.focus();
  }, [ready, blank, tab?.id, warningId]);

  useEffect(
    () =>
      window.wormhole?.onWebEvent((event) => {
        if (event.sessionId === session.id && event.type === 'focus-address' && ready) {
          addressRef.current?.focus();
          addressRef.current?.select();
        }
      }),
    [session.id, ready],
  );

  useEffect(() => {
    if (!ready) {
      void window.wormhole?.closeBitwardenPopup(session.id).catch(() => undefined);
    }
  }, [session.id, ready]);

  function toggleBitwarden() {
    const api = window.wormhole;
    if (!api || !ready || !showBitwarden) return;
    if (bitwardenOpen) {
      void api.closeBitwardenPopup(session.id).catch(() => undefined);
    } else {
      const bounds = bitwardenButtonRef.current?.getBoundingClientRect();
      if (!bounds) return;
      void api
        .openBitwardenPopup({
          sessionId: session.id,
          anchor: {
            x: bounds.x,
            y: bounds.y,
            width: bounds.width,
            height: bounds.height,
          },
        })
        .catch(() => undefined);
    }
  }

  useLayoutEffect(
    () => () => {
      commandRequest.current++;
    },
    [pageKey, currentAddress, isAuthorized],
  );

  const command: BrowserCommand = (operation, details = {}) => {
    const request = ++commandRequest.current;
    setCommandError('');
    void window.wormhole
      ?.commandWebSession({ sessionId: session.id, operation, ...details })
      .catch((error: unknown) => {
        if (request !== commandRequest.current) return;
        setCommandError(
          error instanceof Error ? error.message : 'The browser could not complete this action.',
        );
      });
  };
  const tabs = browser?.tabs ?? [];
  const panelId = `web-browser-${session.id}`;
  // A failed or closed session has no live browser surface, so its toolbar is dead chrome.
  const chromeHidden = session.status === 'failed' || session.status === 'closed';

  return (
    <section
      aria-label="Connection browser"
      className="connection-browser @container relative flex h-full min-h-0 flex-col overflow-hidden bg-[var(--browser-toolbar)]"
      onKeyDown={(event) => {
        if (!ready || !(event.ctrlKey || event.metaKey)) return;
        const key = event.key.toLowerCase();
        if (!['t', 'w', 'l', 'tab'].includes(key)) return;
        event.preventDefault();
        event.stopPropagation();
        if (key === 't') command('new-tab');
        if (key === 'w' && tab) command('close-tab', { tabId: tab.id });
        if (key === 'l') {
          addressRef.current?.focus();
          addressRef.current?.select();
        }
        if (key === 'tab' && tabs.length) {
          const index = tabs.findIndex((candidate) => candidate.id === tab?.id);
          command('select-tab', {
            tabId: tabs[(index + (event.shiftKey ? -1 : 1) + tabs.length) % tabs.length].id,
          });
        }
      }}
    >
      {!chromeHidden ? (
        <>
          <div className="browser-tab-rail flex h-10 shrink-0 items-center gap-0.5 px-2.5">
            <BrowserTabs
              tabs={tabs}
              tab={tab}
              ready={ready}
              tabListRef={tabListRef}
              panelId={panelId}
              command={command}
            />
            <BrowserVpnStatus session={session} tab={tab} ready={ready} command={command} />
          </div>
          <BrowserNavigationToolbar
            ready={ready}
            tab={tab}
            session={session}
            blank={blank}
            command={command}
            currentAddress={currentAddress}
            address={address}
            setAddress={setAddress}
            addressRef={addressRef}
            browserActions={browserActions}
            warning={warning}
            vpnInterrupted={vpnInterrupted}
            visible={visible}
            showBitwarden={showBitwarden}
            bitwardenButtonRef={bitwardenButtonRef}
            bitwardenOpen={bitwardenOpen}
            toggleBitwarden={toggleBitwarden}
          />
          {browserActions && bookmarks ? (
            <BrowserBookmarkBar
              disabled={!ready || vpnInterrupted}
              entries={bookmarks}
              onManage={(trigger) => browserActions.openBookmarks(session.id, trigger)}
              onOpen={(id) => {
                const url = bookmarks.find((entry) => entry.id === id)?.bookmark.url;
                if (url) command('navigate', { url });
              }}
            />
          ) : null}
          {tab?.download ? (
            <BrowserDownloadNotice
              download={tab.download}
              onClose={() =>
                command('close-download', { tabId: tab.id, downloadId: tab.download?.id })
              }
            />
          ) : null}
          {commandError ? (
            <p
              className="shrink-0 border-b border-border px-3 py-2 text-xs text-destructive"
              role="alert"
            >
              {commandError}
            </p>
          ) : null}
        </>
      ) : null}

      <BrowserCanvas
        tab={tab}
        chromeHidden={chromeHidden}
        panelId={panelId}
        surfaceRef={surfaceRef}
        available={available}
        captureWhenOccluded={captureWhenOccluded}
        preview={preview}
        pageKey={pageKey}
        session={session}
        ready={ready}
        command={command}
        certificateBackRef={certificateBackRef}
        onReconnect={onReconnect}
      />
    </section>
  );
}

function BrowserDownloadNotice({
  download,
  onClose,
}: {
  download: NonNullable<BrowserTab['download']>;
  onClose: () => void;
}) {
  const italian = /^it(?:-|$)/i.test(navigator.language);
  const messages = italian
    ? {
        saving: 'Download in corso…',
        completed: 'Download completato',
        cancelled: 'Download annullato',
        failed: 'Download non riuscito. Riprova dalla pagina.',
      }
    : {
        saving: 'Downloading…',
        completed: 'Download complete',
        cancelled: 'Download cancelled',
        failed: 'Download failed. Try again from the page.',
      };
  const failed = download.status === 'failed';
  return (
    <div className="flex min-h-9 shrink-0 items-center gap-2 border-b border-border bg-background px-3 text-xs">
      {failed ? (
        <AlertCircle className="size-4 text-destructive" />
      ) : (
        <Download className="size-4" />
      )}
      <span role={failed ? 'alert' : 'status'} className="flex-1">
        {messages[download.status]}
      </span>
      {download.status === 'saving' ? (
        <Button size="sm" variant="ghost" onClick={onClose}>
          {italian ? 'Annulla' : 'Cancel'}
        </Button>
      ) : (
        <ToolbarButton
          disabled={false}
          label={italian ? 'Chiudi avviso' : 'Dismiss download'}
          onClick={onClose}
        >
          <X />
        </ToolbarButton>
      )}
    </div>
  );
}

function BrowserCanvas({
  tab,
  chromeHidden,
  panelId,
  surfaceRef,
  available,
  captureWhenOccluded,
  preview,
  pageKey,
  session,
  ready,
  command,
  certificateBackRef,
  onReconnect,
}: {
  tab: BrowserTab | undefined;
  chromeHidden: boolean;
  panelId: string;
  surfaceRef: RefObject<HTMLDivElement | null>;
  available: boolean;
  captureWhenOccluded: boolean;
  preview: { id: string; image: string; pageKey: string } | undefined;
  pageKey: string;
  session: WebSessionSurface;
  ready: boolean;
  command: BrowserCommand;
  certificateBackRef: RefObject<HTMLButtonElement | null>;
  onReconnect: (sessionId: string) => void;
}) {
  return (
    <div
      aria-label="Web browser canvas"
      aria-labelledby={tab && !chromeHidden ? `web-tab-${tab.id}` : undefined}
      className="relative min-h-0 flex-1 overflow-hidden"
      id={panelId}
      ref={surfaceRef}
      role="tabpanel"
    >
      {available && captureWhenOccluded && preview?.pageKey === pageKey ? (
        <img
          alt=""
          aria-hidden="true"
          className="pointer-events-none absolute inset-0 size-full"
          src={preview.image}
        />
      ) : null}
      <WebPageStatus
        session={session}
        tab={tab}
        ready={ready}
        command={command}
        certificateBackRef={certificateBackRef}
        onReconnect={onReconnect}
      />
    </div>
  );
}

function BrowserNavigationToolbar({
  ready,
  tab,
  session,
  blank,
  command,
  currentAddress,
  address,
  setAddress,
  addressRef,
  browserActions,
  warning,
  vpnInterrupted,
  visible,
  showBitwarden,
  bitwardenButtonRef,
  bitwardenOpen,
  toggleBitwarden,
}: {
  ready: boolean;
  tab: BrowserTab | undefined;
  session: WebSessionSurface;
  blank: boolean;
  command: BrowserCommand;
  currentAddress: string;
  address: string;
  setAddress: (value: string) => void;
  addressRef: RefObject<HTMLInputElement | null>;
  browserActions: React.ContextType<typeof BrowserActionsContext>;
  warning: BrowserTab['certificateWarning'];
  vpnInterrupted: boolean;
  visible: boolean;
  showBitwarden: boolean;
  bitwardenButtonRef: RefObject<HTMLButtonElement | null>;
  bitwardenOpen: boolean;
  toggleBitwarden: () => void;
}) {
  return (
    <header className="flex min-h-11 shrink-0 items-center gap-1.5 bg-[var(--browser-toolbar)] px-2.5 @max-[340px]:gap-1 @max-[340px]:px-2">
      <BrowserHistoryButtons
        ready={ready}
        tab={tab}
        session={session}
        blank={blank}
        command={command}
      />
      <BrowserAddressField
        ready={ready}
        tab={tab}
        currentAddress={currentAddress}
        address={address}
        setAddress={setAddress}
        addressRef={addressRef}
        command={command}
      />
      {browserActions ? (
        <ToolbarButton
          disabled={
            !ready || !tab || blank || tab.isLoading || !!tab.error || !!warning || vpnInterrupted
          }
          label="Bookmark this page"
          onClick={(event) => {
            if (tab) browserActions.addBookmark(session.id, tab.id, event.currentTarget);
          }}
        >
          <BookmarkPlus />
        </ToolbarButton>
      ) : null}
      {session.protocol === 'https' ? (
        <div className="flex shrink-0 items-center gap-0.5">
          <ToolbarButton
            disabled={!visible}
            label="Decrease text size"
            onClick={() => command('zoom-out')}
          >
            <span aria-hidden="true" className="text-xs font-semibold">
              A−
            </span>
          </ToolbarButton>
          <ToolbarButton
            disabled={!visible}
            label="Increase text size"
            onClick={() => command('zoom-in')}
          >
            <span aria-hidden="true" className="text-xs font-semibold">
              A+
            </span>
          </ToolbarButton>
        </div>
      ) : null}
      {showBitwarden ? (
        <ToolbarButton
          buttonRef={bitwardenButtonRef}
          disabled={!ready}
          label={bitwardenOpen ? 'Close Bitwarden' : 'Open Bitwarden'}
          onClick={() => toggleBitwarden()}
        >
          <img alt="" className="size-4" src={bitwardenIcon} />
        </ToolbarButton>
      ) : null}
    </header>
  );
}

function certificateReason(code: string): string {
  switch (code) {
    case 'ERR_CERT_AUTHORITY_INVALID':
      return 'The certificate was signed by an authority your device does not trust.';
    case 'ERR_CERT_COMMON_NAME_INVALID':
      return 'The certificate does not match the endpoint’s hostname.';
    case 'ERR_CERT_DATE_INVALID':
      return 'The certificate has expired or is not yet valid.';
    case 'ERR_CERT_REVOKED':
      return 'The certificate has been revoked.';
    default:
      return 'The certificate did not pass validation.';
  }
}

function WebTabFavicon({ favicon }: { favicon?: string }) {
  const [failed, setFailed] = useState<string>();
  return favicon && favicon !== failed ? (
    <img
      alt=""
      className="size-3 shrink-0 object-contain"
      draggable={false}
      src={favicon}
      onError={() => setFailed(favicon)}
    />
  ) : (
    <Globe className="size-3 shrink-0 text-muted-foreground" />
  );
}

function ToolbarButton({
  buttonRef,
  children,
  disabled,
  label,
  onClick,
}: {
  buttonRef?: Ref<HTMLButtonElement>;
  children: ReactNode;
  disabled: boolean;
  label: string;
  onClick: MouseEventHandler<HTMLButtonElement>;
}) {
  return (
    <Button
      aria-label={label}
      ref={buttonRef}
      className="size-7 rounded-full p-0 @max-[340px]:size-6"
      disabled={disabled}
      onClick={onClick}
      size="icon"
      type="button"
      variant="ghost"
    >
      {children}
    </Button>
  );
}

function StatusOverlay({ children }: { children: ReactNode }) {
  return (
    <div className="absolute inset-0 z-10 flex flex-col items-center justify-center gap-3 bg-background px-8 text-center">
      {children}
    </div>
  );
}

function browserVpnPresentation(session: WebSessionSurface, tab: BrowserTab | undefined) {
  const browser = session.webBrowser;
  const tunnel = `${browser?.tunnel?.name ? `${browser.tunnel.name}'s ` : ''}${browser?.tunnel?.kind || 'VPN tunnel'}`;
  const pageIssue = tab?.error
    ? 'Page unavailable'
    : tab?.resourceUnavailable
      ? 'Resource unavailable'
      : undefined;
  const vpnLabel = `${tunnel}${session.status === 'connected' && !pageIssue && !tab?.isLoading ? ' ACTIVE' : ''}`;
  const vpnReconnecting = browser?.vpnStatus === 'reconnecting';
  const vpnInterrupted = vpnReconnecting || browser?.vpnStatus === 'disconnected';
  const vpnRecoveryLabel = vpnReconnecting ? 'Reconnecting VPN…' : 'VPN disconnected. Reconnect?';
  const vpnDetails = vpnInterrupted
    ? vpnReconnecting
      ? session.tunnelProgress?.detail || vpnRecoveryLabel
      : vpnRecoveryLabel
    : browser?.restrictedOrigin
      ? `${vpnLabel}. VPN access is limited to ${browser.restrictedOrigin}`
      : browser?.route === 'vpn'
        ? `${vpnLabel}. All tabs use this browser’s VPN tunnel`
        : 'No VPN tunnel is attached to this browser. Tabs use the normal network connection.';
  return {
    vpnLabel,
    pageIssue,
    vpnReconnecting,
    vpnInterrupted,
    vpnRecoveryLabel,
    vpnDetails:
      pageIssue && !vpnInterrupted && browser?.route === 'vpn'
        ? `${pageIssue}. ${vpnDetails}`
        : vpnDetails,
    routed: browser?.route === 'vpn',
  };
}

function BrowserVpnStatus({
  session,
  tab,
  ready,
  command,
}: {
  session: WebSessionSurface;
  tab: BrowserTab | undefined;
  ready: boolean;
  command: BrowserCommand;
}) {
  const {
    vpnLabel,
    pageIssue,
    vpnReconnecting,
    vpnInterrupted,
    vpnRecoveryLabel,
    vpnDetails,
    routed,
  } = browserVpnPresentation(session, tab);
  return (
    <TextTooltip text={vpnDetails}>
      <div aria-live="polite" className="ml-auto min-w-0 max-w-[36%] shrink-0">
        {vpnInterrupted ? (
          <button
            aria-label={vpnRecoveryLabel}
            className="flex h-6 max-w-full items-center gap-1.5 rounded-full bg-red-700 px-2.5 text-[11px] font-medium text-white enabled:cursor-pointer enabled:hover:bg-red-800"
            disabled={!ready || vpnReconnecting}
            onClick={() => command('reconnect-vpn')}
            type="button"
          >
            {vpnReconnecting ? (
              <LoaderCircle aria-hidden="true" className="size-3.5 shrink-0 animate-spin" />
            ) : (
              <AlertCircle aria-hidden="true" className="size-3.5 shrink-0" />
            )}
            <span className="truncate">{vpnRecoveryLabel}</span>
          </button>
        ) : (
          <span className="flex h-6 items-center gap-1.5 rounded-full bg-[var(--browser-toolbar)] px-2.5 text-[11px] font-medium text-muted-foreground">
            {routed && pageIssue ? (
              <ShieldAlert className="size-3.5 shrink-0 text-amber-700 dark:text-amber-400" />
            ) : routed && tab?.isLoading ? (
              <LoaderCircle aria-hidden="true" className="size-3.5 shrink-0 animate-spin" />
            ) : routed ? (
              <ShieldCheck className="size-3.5 shrink-0 text-emerald-600 dark:text-emerald-400" />
            ) : (
              <Globe className="size-3.5 shrink-0" />
            )}
            <span className="truncate">{routed ? (pageIssue ?? vpnLabel) : 'No VPN'}</span>
          </span>
        )}
      </div>
    </TextTooltip>
  );
}

function BrowserTabs({
  tabs,
  tab,
  ready,
  tabListRef,
  panelId,
  command,
}: {
  tabs: BrowserTab[];
  tab: BrowserTab | undefined;
  ready: boolean;
  tabListRef: Ref<HTMLDivElement>;
  panelId: string;
  command: BrowserCommand;
}) {
  const tabIds = tabs.map((item) => `web-tab-${item.id}`);
  return (
    <>
      <div
        className="browser-tab-list relative flex min-w-0 items-start self-stretch overflow-x-auto overflow-y-hidden pt-1"
        ref={tabListRef}
      >
        {tabIds.length > 0 ? (
          <div
            aria-label="Browser tabs"
            aria-owns={tabIds.join(' ')}
            className="pointer-events-none absolute inset-0"
            role="tablist"
          />
        ) : null}
        {tabs.map((item, index) => (
          <div
            className={`flex h-8 w-[clamp(4rem,30cqw,11rem)] shrink-0 items-center rounded-t-[9px] border-t ${item.id === tab?.id ? 'browser-tab-active relative border-t-foreground/20 bg-[var(--browser-toolbar)] text-foreground' : 'border-transparent text-muted-foreground hover:bg-foreground/5 hover:text-foreground motion-safe:transition-colors'}`}
            key={item.id}
          >
            <TextTooltip text={item.title}>
              <button
                aria-controls={panelId}
                aria-selected={item.id === tab?.id}
                className="flex h-full min-w-0 flex-1 items-center gap-2 rounded-t-lg pr-1 pl-3 text-xs font-medium outline-none aria-selected:font-semibold focus-visible:inset-ring-2 focus-visible:inset-ring-ring"
                disabled={!ready}
                id={tabIds[index]}
                onClick={() => command('select-tab', { tabId: item.id })}
                onKeyDown={(event) => {
                  const next =
                    event.key === 'ArrowRight'
                      ? (index + 1) % tabs.length
                      : event.key === 'ArrowLeft'
                        ? (index - 1 + tabs.length) % tabs.length
                        : event.key === 'Home'
                          ? 0
                          : event.key === 'End'
                            ? tabs.length - 1
                            : -1;
                  if (next < 0) return;
                  event.preventDefault();
                  command('select-tab', { tabId: tabs[next].id });
                  document.getElementById(tabIds[next])?.focus();
                }}
                role="tab"
                tabIndex={item.id === tab?.id ? 0 : -1}
                type="button"
              >
                {item.isLoading ? (
                  <LoaderCircle className="size-3 shrink-0 animate-spin" />
                ) : item.certificateWarning || item.error ? (
                  <AlertCircle className="size-3 shrink-0 text-destructive" />
                ) : (
                  <WebTabFavicon favicon={item.favicon} />
                )}
                <span className="truncate">{item.title}</span>
              </button>
            </TextTooltip>
            <button
              aria-label={`Close ${item.title}`}
              className="mr-0.5 grid size-6 shrink-0 place-items-center rounded-full text-muted-foreground outline-none enabled:hover:bg-foreground/10 enabled:hover:text-foreground focus-visible:inset-ring-2 focus-visible:inset-ring-ring disabled:opacity-30"
              disabled={!ready || tabs.length === 1}
              onClick={() => command('close-tab', { tabId: item.id })}
              type="button"
            >
              <X className="size-3" />
            </button>
          </div>
        ))}
      </div>
      <ToolbarButton
        disabled={!ready || tabs.length >= 32}
        label="New tab"
        onClick={() => command('new-tab')}
      >
        <Plus />
      </ToolbarButton>
    </>
  );
}

function BrowserHistoryButtons({
  ready,
  tab,
  session,
  blank,
  command,
}: {
  ready: boolean;
  tab: BrowserTab | undefined;
  session: WebSessionSurface;
  blank: boolean;
  command: BrowserCommand;
}) {
  const warning = tab?.certificateWarning;
  return (
    <div className="flex shrink-0 items-center gap-0.5 @max-[340px]:gap-0">
      <ToolbarButton
        disabled={!ready || (!warning && !(tab?.canGoBack ?? session.webCanGoBack))}
        label="Back"
        onClick={() => command('back')}
      >
        <ArrowLeft />
      </ToolbarButton>
      <ToolbarButton
        disabled={!ready || !!warning || !(tab?.canGoForward ?? session.webCanGoForward)}
        label="Forward"
        onClick={() => command('forward')}
      >
        <ArrowRight />
      </ToolbarButton>
      <ToolbarButton
        disabled={!ready || blank}
        label={tab?.isLoading ? 'Stop loading' : 'Reload'}
        onClick={() => command(tab?.isLoading ? 'stop' : 'reload')}
      >
        {tab?.isLoading ? <X /> : <RefreshCcw />}
      </ToolbarButton>
    </div>
  );
}

function BrowserAddressField({
  ready,
  tab,
  currentAddress,
  address,
  setAddress,
  addressRef,
  command,
}: {
  ready: boolean;
  tab: BrowserTab | undefined;
  currentAddress: string;
  address: string;
  setAddress: (address: string) => void;
  addressRef: Ref<HTMLInputElement>;
  command: BrowserCommand;
}) {
  const warning = tab?.certificateWarning;
  return (
    <form
      className="flex h-[34px] min-w-0 flex-1 items-center gap-2 rounded-full border border-transparent bg-[var(--browser-address)] px-3 focus-within:border-ring focus-within:ring-1 focus-within:ring-ring @max-[340px]:gap-1 @max-[340px]:px-2"
      onSubmit={(event) => {
        event.preventDefault();
        command('navigate', { url: address });
      }}
    >
      {warning || tab?.certificateException ? (
        <ShieldAlert
          aria-label={warning ? 'Certificate warning' : 'Certificate exception active'}
          className="size-3.5 shrink-0 text-amber-800 dark:text-amber-300"
        />
      ) : currentAddress.startsWith('https:') ? (
        <LockKeyhole aria-label="HTTPS" className="size-3.5 shrink-0 text-muted-foreground" />
      ) : (
        <Globe aria-hidden="true" className="size-3.5 shrink-0 text-muted-foreground" />
      )}
      <input
        aria-label="Website address"
        autoCapitalize="none"
        autoComplete="off"
        className="h-full w-full min-w-0 bg-transparent text-[13px] outline-none placeholder:text-muted-foreground"
        disabled={!ready}
        maxLength={8192}
        onChange={(event) => setAddress(event.target.value)}
        onFocus={(event) => event.target.select()}
        placeholder="Enter a website address"
        ref={addressRef}
        spellCheck={false}
        type="text"
        value={address}
      />
    </form>
  );
}

function BrowserCertificateNotice({
  warning,
  certificateBackRef,
  decideCertificate,
}: {
  warning: NonNullable<BrowserTab['certificateWarning']>;
  certificateBackRef: Ref<HTMLButtonElement>;
  decideCertificate: (operation: 'certificate-back' | 'certificate-continue') => void;
}) {
  return (
    <section
      aria-labelledby="browser-certificate-heading"
      className="absolute inset-0 z-10 grid place-items-center overflow-auto bg-background p-4 @sm:p-8"
      onKeyDown={(event) => {
        if (event.key !== 'Escape') return;
        event.preventDefault();
        event.stopPropagation();
        decideCertificate('certificate-back');
      }}
    >
      <div className="w-full max-w-lg rounded-xl border border-border bg-card p-5 text-card-foreground shadow-sm @sm:p-8">
        <div className="mb-5 grid size-11 place-items-center rounded-lg border border-amber-500/25 bg-amber-500/10 text-amber-800 dark:text-amber-300">
          <ShieldAlert aria-hidden="true" className="size-6" />
        </div>
        <h2 className="text-xl font-semibold tracking-tight" id="browser-certificate-heading">
          Wormhole blocked this website
        </h2>
        <p className="mt-2 text-sm leading-relaxed text-muted-foreground">
          Wormhole could not verify the server’s certificate.
        </p>
        <dl className="my-5 space-y-3 rounded-lg border border-border bg-muted/40 p-4 text-sm">
          <div>
            <dt className="text-xs font-medium text-muted-foreground">Endpoint</dt>
            <dd className="mt-1 font-mono break-all">{warning.origin}</dd>
          </div>
          <div>
            <dt className="text-xs font-medium text-muted-foreground">Reason</dt>
            <dd className="mt-1">{certificateReason(warning.code)}</dd>
            <dd className="mt-1 font-mono text-xs break-all text-muted-foreground">
              {warning.code}
            </dd>
          </div>
        </dl>
        <p className="text-sm leading-relaxed text-muted-foreground">
          Continue only if you trust this endpoint. The exception applies to this tab, this
          endpoint, and the certificate Wormhole received.
        </p>
        <div className="mt-6 flex flex-wrap items-center gap-2">
          <Button
            ref={certificateBackRef}
            onClick={() => decideCertificate('certificate-back')}
            type="button"
          >
            <ArrowLeft data-icon="inline-start" /> Go back
          </Button>
          <Button
            onClick={() => decideCertificate('certificate-continue')}
            type="button"
            variant="outline"
          >
            Continue for this session
          </Button>
        </div>
      </div>
    </section>
  );
}

function useWebSurfaceBounds({
  sessionId,
  pageKey,
  available,
  visible,
  showPreview,
  captureWhenOccluded,
}: {
  sessionId: string;
  pageKey: string;
  available: boolean;
  visible: boolean;
  showPreview: boolean;
  captureWhenOccluded: boolean;
}) {
  const surfaceRef = useRef<HTMLDivElement>(null);
  const previewIdRef = useRef<string | undefined>(undefined);
  const [preview, setPreview] = useState<{ id: string; image: string; pageKey: string }>();

  if (preview && (!available || !captureWhenOccluded || preview.pageKey !== pageKey)) {
    setPreview(undefined);
  }

  useLayoutEffect(() => {
    const surface = surfaceRef.current;
    const api = window.wormhole;
    if (!surface || !api) return;

    let frame = 0;
    let current = true;
    let requestId = 0;
    let previousHasBounds: boolean | undefined;
    const previewId = showPreview ? crypto.randomUUID() : undefined;
    previewIdRef.current = previewId;
    const sendBounds = () => {
      frame = 0;
      const bounds = surface.getBoundingClientRect();
      const hasBounds = bounds.width >= 1 && bounds.height >= 1;
      // The renderer scales the captured image as the canvas resizes. Reuse it until occlusion
      // ends, while still reporting when the surface becomes measurable or loses its bounds.
      if (previewId && hasBounds === previousHasBounds) return;
      previousHasBounds = hasBounds;
      const id = ++requestId;
      void api
        .setWebSessionBounds({
          sessionId,
          x: hasBounds ? bounds.x : 0,
          y: hasBounds ? bounds.y : 0,
          width: Math.max(1, bounds.width),
          height: Math.max(1, bounds.height),
          visible: visible && hasBounds,
          capturePreview: showPreview && hasBounds,
          previewId: hasBounds ? previewId : undefined,
        })
        .then(async (image) => {
          if (!image || !previewId || !current || id !== requestId) return;
          const decoded = new Image();
          decoded.src = image;
          await decoded.decode();
          if (current && id === requestId) {
            setPreview((previous) =>
              previous?.id === previewId ? previous : { id: previewId, image, pageKey },
            );
          }
        })
        .catch(() => {
          if (current && id === requestId && showPreview) {
            // A failed image decode must not leave Chromium covering the menu.
            void api
              .setWebSessionBounds({
                sessionId,
                x: bounds.x,
                y: bounds.y,
                width: bounds.width,
                height: bounds.height,
                visible: false,
              })
              .catch(() => undefined);
          }
        });
    };
    const scheduleBounds = () => {
      if (!frame) frame = window.requestAnimationFrame(sendBounds);
    };

    sendBounds();
    const observer = new ResizeObserver(scheduleBounds);
    observer.observe(surface);
    window.addEventListener('resize', scheduleBounds);
    return () => {
      current = false;
      if (frame) window.cancelAnimationFrame(frame);
      observer.disconnect();
      window.removeEventListener('resize', scheduleBounds);
    };
  }, [sessionId, pageKey, available, visible, showPreview, captureWhenOccluded]);

  useLayoutEffect(() => {
    if (!available || !preview || preview.pageKey !== pageKey) return;
    if (showPreview && preview.id !== previewIdRef.current) return;
    let frame = window.requestAnimationFrame(() => {
      // Two frames let the decoded image reach the compositor before hiding its native sibling.
      frame = window.requestAnimationFrame(() => {
        if (!showPreview) {
          setPreview(undefined);
          return;
        }
        const bounds = surfaceRef.current?.getBoundingClientRect();
        if (!bounds || bounds.width < 1 || bounds.height < 1) return;
        void window.wormhole
          ?.setWebSessionBounds({
            sessionId,
            x: bounds.x,
            y: bounds.y,
            width: bounds.width,
            height: bounds.height,
            visible: false,
            previewId: preview.id,
          })
          .catch(() => undefined);
      });
    });
    return () => window.cancelAnimationFrame(frame);
  }, [available, pageKey, preview, sessionId, showPreview]);

  useLayoutEffect(() => {
    const api = window.wormhole;
    return () => {
      // Keep a backgrounded tab's remote content below the renderer. Closing is owned by the
      // session lifecycle, not by this component: navigation away from Sessions must preserve tabs.
      void api
        ?.setWebSessionBounds({
          sessionId,
          x: 0,
          y: 0,
          width: 1,
          height: 1,
          visible: false,
        })
        .catch(() => undefined);
    };
  }, [sessionId]);

  return { surfaceRef, preview };
}

function WebPageStatus({
  session,
  tab,
  ready,
  certificateBackRef,
  command,
  onReconnect,
}: {
  session: WebSessionSurface;
  tab: BrowserTab | undefined;
  ready: boolean;
  certificateBackRef: Ref<HTMLButtonElement>;
  command: BrowserCommand;
  onReconnect: WebSurfaceProps['onReconnect'];
}) {
  const browser = session.webBrowser;
  const blank = tab?.url === 'about:blank';
  const warning = tab?.certificateWarning;
  function decideCertificate(operation: 'certificate-back' | 'certificate-continue') {
    if (tab && warning) command(operation, { tabId: tab.id, warningId: warning.id });
  }
  return (
    <>
      {ready && blank ? (
        <StatusOverlay>
          <Globe className="size-9 text-muted-foreground/50 dark:text-foreground" />
          <p className="text-sm font-medium">New tab</p>
          <p className="max-w-md text-xs leading-relaxed text-muted-foreground">
            Enter an address above to browse
            {browser?.route === 'vpn' ? ' through this VPN tunnel' : ''}.
          </p>
          {browser?.restrictedOrigin ? (
            <p className="text-xs text-muted-foreground">
              Available host: {browser.restrictedOrigin}
            </p>
          ) : null}
        </StatusOverlay>
      ) : null}
      {ready && warning ? (
        <BrowserCertificateNotice
          warning={warning}
          certificateBackRef={certificateBackRef}
          decideCertificate={decideCertificate}
        />
      ) : null}
      {ready && !warning && tab?.error ? (
        <StatusOverlay>
          <AlertCircle className="size-8 text-destructive" />
          <p className="text-sm font-medium">This page could not load</p>
          <p className="max-w-md text-xs leading-relaxed text-muted-foreground">{tab.error}</p>
          <Button onClick={() => command('reload')} size="sm" type="button">
            Reload page
          </Button>
        </StatusOverlay>
      ) : null}
      {session.status === 'failed' ? (
        <StatusOverlay>
          <AlertCircle className="size-8 text-destructive" />
          <p className="text-sm font-medium">Connection failed</p>
          <p className="max-w-md text-center text-xs leading-relaxed text-muted-foreground">
            {session.error || 'The browser could not open this connection.'}
          </p>
          <Button onClick={() => onReconnect(session.id)} size="sm" type="button">
            <RefreshCcw data-icon="inline-start" />
            Retry
          </Button>
        </StatusOverlay>
      ) : null}
      {session.status === 'closed' ? (
        <StatusOverlay>
          <Globe className="size-8 text-muted-foreground" />
          <p className="text-sm font-medium">Disconnected</p>
          <Button onClick={() => onReconnect(session.id)} size="sm" type="button">
            Reconnect
          </Button>
        </StatusOverlay>
      ) : null}
    </>
  );
}
