import type { ProxyConfig, Session } from 'electron';

// A single unusable proxy and no implicit loopback bypass keep Chromium fail-closed.
export const blockedWebTunnelProxy = {
  mode: 'fixed_servers',
  proxyRules: 'socks5://127.0.0.1:0',
  proxyBypassRules: '<-loopback>',
} satisfies ProxyConfig;

export async function applyWebTunnelProxy(session: Session, config: ProxyConfig): Promise<void> {
  await session.setProxy(config);
  // A new partition can still resolve its first request through the system proxy
  // after setProxy resolves. Wait for Chromium to apply the fixed rules before use.
  await session.forceReloadProxyConfig();
}

export type WebTunnelEndpoint = {
  readonly port: number;
  connect(port: number): Promise<void>;
  disconnect(): Promise<void>;
  close(): Promise<void>;
};

type BrowserProxyState = {
  endpoint?: WebTunnelEndpoint;
  pending: Promise<void>;
  retired: Set<WebTunnelEndpoint>;
  sessions: Set<Session>;
};

export class WebTunnelProxy {
  private readonly sessions = new WeakMap<Session, BrowserProxyState>();

  attach(
    session: Session,
    endpoint: WebTunnelEndpoint,
    config: ProxyConfig,
    companions: Session[] = [],
  ): Promise<void> {
    let state = this.sessions.get(session);
    if (!state) {
      state = { pending: Promise.resolve(), retired: new Set(), sessions: new Set() };
      this.sessions.set(session, state);
    }
    return this.update(state, endpoint, config, new Set([session, ...companions]));
  }

  detach(session: Session, endpoint: WebTunnelEndpoint): Promise<void> {
    const state = this.sessions.get(session);
    if (state?.endpoint !== endpoint) return Promise.resolve();
    return this.update(state, undefined, blockedWebTunnelProxy, new Set());
  }

  private update(
    state: BrowserProxyState,
    endpoint: WebTunnelEndpoint | undefined,
    config: ProxyConfig,
    sessions: Set<Session>,
  ): Promise<void> {
    const previous = state.endpoint;
    const previousSessions = state.sessions;
    state.endpoint = endpoint;
    state.sessions = new Set([...previousSessions, ...sessions]);
    // A background page can outlive its browser. Disconnect immediately and keep the old port
    // reserved until Chromium drops the obsolete proxy configuration and cached connections.
    const pending = Promise.all([
      state.pending.catch(() => undefined),
      previous?.disconnect(),
    ]).then(async () => {
      if (previous) state.retired.add(previous);
      const affected = new Set([...previousSessions, ...sessions]);
      // Wait for every partition to drop the old port before the relay may release it.
      for (const session of affected) {
        await applyWebTunnelProxy(session, sessions.has(session) ? config : blockedWebTunnelProxy);
      }
      if (!state.retired.size) return;
      for (const session of affected) await session.closeAllConnections();
      for (const retired of state.retired) {
        await retired.close();
        state.retired.delete(retired);
      }
    });
    state.pending = pending;
    return pending.then(() => {
      if (state.pending === pending) state.sessions = sessions;
    });
  }
}

export function parseWebTunnelSocksPort(endpoint: string): number {
  const match = /^127\.0\.0\.1:(\d{1,5})$/.exec(endpoint);
  const port = Number(match?.[1]);
  if (!port || port > 65535) throw new Error('The VPN returned an invalid SOCKS endpoint.');
  return port;
}
