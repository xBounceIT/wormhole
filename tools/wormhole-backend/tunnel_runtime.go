package main

import (
	"bufio"
	"context"
	"database/sql"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	tunnelStartTimeout        = 5 * time.Minute
	tunnelDialTimeout         = 45 * time.Second
	tunnelSidecarStderrLimit  = 4 * 1024
	tunnelSidecarDrainTimeout = 500 * time.Millisecond
)

var physicalTransportAdapterIDsForTunnel = physicalTransportAdapterIDs

// tunnelRuntime is a ref-counted lease over a process-local shared VPN sidecar. Every long-lived
// Go backend coalesces concurrent sessions for the same config and closes the sidecar when its
// final lease closes. No route or VPN secret crosses the Go/renderer boundary.
type tunnelRuntime struct {
	name        string
	kind        int64
	released    chan struct{}
	entry       *sharedTunnelEntry
	pool        *tunnelRuntimePool
	releaseOnce sync.Once
}

type tunnelProcess struct {
	identity     string
	stdin        io.WriteCloser
	command      *exec.Cmd
	socks        string
	browserSocks string
	exited       chan struct{}
	closeOnce    sync.Once
}

type tunnelConfigSnapshot struct {
	fallbackIdentity      string
	configurationIdentity string
	identity              string
	chain                 []string
	databasePath          string
	id                    string
	name                  string
	updatedAt             string
	kind                  int64
	settings              json.RawMessage
	prompt                tunnelPromptHandler
	progress              tunnelProgressHandler
}

type tunnelPrompt struct {
	Title                   string
	Message                 string
	Secret                  bool
	Browser                 bool
	URLs                    []string
	IgnoreCertificateErrors bool
	Completion              string
	RedirectPrefix          string
	ExpectedState           string
	CookieName              string
	RequireHTTPOnly         bool
	Confirmation            bool
	AcceptLabel             string
}

type tunnelPromptHandler func(context.Context, tunnelPrompt) (string, error)

type tunnelProgressHandler func(context.Context, string, string) error

type tunnelPromptContextKey struct{}

func withTunnelPromptHandler(ctx context.Context, handler tunnelPromptHandler) context.Context {
	return context.WithValue(ctx, tunnelPromptContextKey{}, handler)
}

func tunnelPromptHandlerFromContext(ctx context.Context) tunnelPromptHandler {
	handler, _ := ctx.Value(tunnelPromptContextKey{}).(tunnelPromptHandler)
	return handler
}

func requestTunnelPrompt(ctx context.Context, prompt tunnelPrompt) (string, error) {
	handler := tunnelPromptHandlerFromContext(ctx)
	if handler == nil {
		return "", errors.New("this VPN tunnel requires interactive authentication")
	}
	return handler(ctx, prompt)
}

type tunnelProgressContextKey struct{}

func withTunnelProgressHandler(ctx context.Context, handler tunnelProgressHandler) context.Context {
	return context.WithValue(ctx, tunnelProgressContextKey{}, handler)
}

func tunnelProgressHandlerFromContext(ctx context.Context) tunnelProgressHandler {
	handler, _ := ctx.Value(tunnelProgressContextKey{}).(tunnelProgressHandler)
	return handler
}

func reportTunnelProgress(ctx context.Context, phase, detail string) error {
	handler := tunnelProgressHandlerFromContext(ctx)
	if handler == nil {
		return nil
	}
	return handler(ctx, phase, detail)
}

type sharedTunnelEntry struct {
	refreshTrustIdentity func() (string, error)
	initialIdentity      string
	identity             string
	key                  string
	updatedAt            string
	ready                chan struct{}
	settled              chan struct{}
	process              *tunnelProcess
	err                  error
	refs                 int
	cancel               context.CancelFunc
	establish            context.Context
	progressHandlers     []tunnelProgressSubscription
	promptHandlers       []tunnelPromptSubscription
	lastPhase            string
	lastDetail           string
	hasProgress          bool
}

type tunnelProgressSubscription struct {
	id      uint64
	handler tunnelProgressHandler
}

type tunnelPromptSubscription struct {
	id      uint64
	ctx     context.Context
	handler tunnelPromptHandler
}

type tunnelRuntimePool struct {
	mu             sync.Mutex
	entries        map[string]*sharedTunnelEntry
	nextProgressID uint64
	nextPromptID   uint64
	loadSettings   bool
	probe          func(context.Context, *tunnelProcess) error
	start          func(context.Context, tunnelConfigSnapshot) (*tunnelProcess, error)
}

var processTunnelPool *tunnelRuntimePool

func init() {
	pool := newTunnelRuntimePool(startTunnelProcess)
	pool.loadSettings = true
	pool.probe = probeTunnelProcess
	processTunnelPool = pool
}

func newTunnelRuntimePool(
	start func(context.Context, tunnelConfigSnapshot) (*tunnelProcess, error),
) *tunnelRuntimePool {
	return &tunnelRuntimePool{entries: make(map[string]*sharedTunnelEntry), start: start}
}

type tunnelForwarder struct {
	listener  net.Listener
	tunnel    *tunnelRuntime
	socks     string
	target    string
	closed    chan struct{}
	closeOnce sync.Once
}

func startSocksForwarder(socksEndpoint, target string) (*tunnelForwarder, error) {
	if !isLoopbackSocksEndpoint(socksEndpoint) {
		return nil, errors.New("VPN proxy endpoint is invalid")
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, errors.New("could not bind the VPN tunnel forwarder")
	}
	forwarder := &tunnelForwarder{
		listener: listener, socks: socksEndpoint, target: target, closed: make(chan struct{}),
	}
	go forwarder.serve()
	return forwarder, nil
}

func startTunnelForwarder(tunnel *tunnelRuntime, target string) (*tunnelForwarder, error) {
	if tunnel == nil {
		return nil, errors.New("VPN tunnel is not ready")
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, errors.New("could not bind the VPN tunnel forwarder")
	}
	forwarder := &tunnelForwarder{listener: listener, tunnel: tunnel, target: target, closed: make(chan struct{})}
	go forwarder.serve()
	return forwarder, nil
}

func (forwarder *tunnelForwarder) address() (string, int) {
	address := forwarder.listener.Addr().(*net.TCPAddr)
	return "127.0.0.1", address.Port
}

func (forwarder *tunnelForwarder) serve() {
	for {
		client, err := forwarder.listener.Accept()
		if err != nil {
			return
		}
		go forwardTunnelConnection(forwarder, client)
	}
}

func forwardTunnelConnection(forwarder *tunnelForwarder, client net.Conn) {
	defer client.Close()
	ctx, cancel := context.WithTimeout(context.Background(), tunnelDialTimeout)
	defer cancel()
	var remote net.Conn
	var err error
	if forwarder.socks != "" {
		remote, err = dialSocks5(ctx, forwarder.socks, "tcp", forwarder.target)
	} else {
		remote, err = forwarder.tunnel.dialContext(ctx, "tcp", forwarder.target)
	}
	if err != nil {
		return
	}
	defer remote.Close()
	bridgeTunnelConnections(client, remote)
}

func bridgeTunnelConnections(client, remote net.Conn) {
	done := make(chan struct{})
	go func() {
		_, _ = io.Copy(remote, client)
		_ = remote.Close()
		_ = client.Close()
		close(done)
	}()
	_, _ = io.Copy(client, remote)
	// Either half finishing must tear down both sockets. Waiting before closing them can
	// deadlock forever when (for example) the client stops reading but keeps its upload half
	// open, leaving the opposite io.Copy blocked with no peer activity.
	_ = remote.Close()
	_ = client.Close()
	<-done
}

func (forwarder *tunnelForwarder) close() {
	if forwarder == nil {
		return
	}
	forwarder.closeOnce.Do(func() {
		close(forwarder.closed)
		_ = forwarder.listener.Close()
	})
}

func startTunnelRuntime(ctx context.Context, databasePath, id string) (*tunnelRuntime, error) {
	return startTunnelRuntimeScoped(ctx, databasePath, id, "")
}

// startTunnelRuntimeScoped uses the normal shared config key unless scope is non-empty. A scoped
// runtime is still lifecycle-managed by the same pool, but cannot join an already-live tunnel.
// Diagnostics use this to prove that the saved config can establish from scratch.
func startTunnelRuntimeScoped(ctx context.Context, databasePath, id, scope string) (*tunnelRuntime, error) {
	chain, _ := ctx.Value(sshJumpPathKey{}).([]string)
	for _, visited := range chain {
		if strings.EqualFold(id, visited) {
			return nil, errors.New("SSH tunnel chain contains a cycle")
		}
	}
	if len(chain) >= maxSSHJumpDepth {
		return nil, errors.New("SSH tunnel chain exceeds the maximum depth of 3")
	}
	tunnelMutationMu.RLock()
	snapshot, err := loadTunnelSnapshot(databasePath, id)
	if err != nil {
		tunnelMutationMu.RUnlock()
		return nil, err
	}
	if processTunnelPool.loadSettings {
		snapshot, err = loadTunnelSnapshotSettings(snapshot)
	}
	tunnelMutationMu.RUnlock()
	if err != nil {
		return nil, err
	}
	if processTunnelPool.loadSettings && snapshot.kind == 8 {
		tunnelMutationMu.RLock()
		snapshot.identity, snapshot.configurationIdentity, err = sshJumpIdentitiesUnlocked(databasePath, snapshot.id, chain)
		tunnelMutationMu.RUnlock()
		if err != nil {
			clearBytes(snapshot.settings)
			return nil, err
		}
	} else if processTunnelPool.loadSettings {
		snapshot.identity = sshJumpSnapshotIdentity(snapshot, nil, "", true) + snapshot.fallbackIdentity
	}
	snapshot.chain = append(append([]string(nil), chain...), snapshot.id)
	absoluteDatabasePath, err := filepath.Abs(databasePath)
	if err != nil {
		absoluteDatabasePath = databasePath
	}
	snapshot.prompt = tunnelPromptHandlerFromContext(ctx)
	snapshot.progress = tunnelProgressHandlerFromContext(ctx)
	key := strings.ToLower(filepath.Clean(absoluteDatabasePath)) + "\x00" + snapshot.id
	if scope != "" {
		key += "\x00dedicated\x00" + scope
	}
	return processTunnelPool.acquire(ctx, key, snapshot)
}

func loadTunnelSnapshot(databasePath, id string) (tunnelConfigSnapshot, error) {
	database, err := openDatabase(databasePath, true)
	if err != nil {
		return tunnelConfigSnapshot{}, err
	}
	if database == nil {
		return tunnelConfigSnapshot{}, errors.New("VPN tunnel was not found")
	}
	defer database.Close()
	var snapshot tunnelConfigSnapshot
	snapshot.databasePath = databasePath
	if err := database.QueryRow("SELECT Id, Name, Kind, UpdatedAt FROM TunnelConfigs WHERE lower(Id) = lower(?);", id).
		Scan(&snapshot.id, &snapshot.name, &snapshot.kind, &snapshot.updatedAt); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return tunnelConfigSnapshot{}, errors.New("VPN tunnel was not found")
		}
		return tunnelConfigSnapshot{}, errors.New("could not read VPN tunnel")
	}
	snapshot.id = normalizeTunnelID(snapshot.id)
	return snapshot, nil
}

// Read only the protected configuration; identity checks do not need editor summaries or
// the two full connection-tree scans used to display a jump host's name and inherited pin.
func loadTunnelSnapshotSettings(snapshot tunnelConfigSnapshot) (tunnelConfigSnapshot, error) {
	if snapshot.id == "" {
		return snapshot, errors.New("VPN tunnel id is invalid")
	}
	database, err := openDatabase(snapshot.databasePath, true)
	if err != nil {
		return snapshot, err
	}
	if database == nil {
		return snapshot, errors.New("VPN tunnel was not found")
	}
	defer database.Close()
	snapshot.settings, err = readTunnelSettings(database, snapshot.databasePath, snapshot.id)
	if err == nil {
		return pinFortinetFallback(snapshot)
	}
	return snapshot, err
}

func (pool *tunnelRuntimePool) acquire(
	ctx context.Context,
	key string,
	snapshot tunnelConfigSnapshot,
) (*tunnelRuntime, error) {
	pool.mu.Lock()
	entry := pool.entries[key]
	var subscriptionID uint64
	var promptSubscriptionID uint64
	var replayPhase, replayDetail string
	reusedReady := false
	joinedEstablishment := false
	identityMatches := entry != nil && (entry.identity == snapshot.identity || (entry.process == nil && entry.initialIdentity == snapshot.identity))
	if entry != nil && (entry.updatedAt != snapshot.updatedAt || !identityMatches || (entry.process != nil && !entry.process.alive())) {
		delete(pool.entries, key)
		entry = nil
	}
	if entry == nil {
		establish, cancel := context.WithTimeout(context.Background(), tunnelStartTimeout)
		entry = &sharedTunnelEntry{
			key: key, updatedAt: snapshot.updatedAt, identity: snapshot.identity, initialIdentity: snapshot.identity, ready: make(chan struct{}), settled: make(chan struct{}), refs: 1,
			cancel: cancel,
		}
		entry.establish = withTunnelProgressHandler(context.WithValue(establish, sshJumpPathKey{}, snapshot.chain), pool.progress(entry))
		entry.establish = withTunnelPromptHandler(entry.establish, pool.prompt(entry))
		if snapshot.kind == 8 {
			entry.refreshTrustIdentity = func() (string, error) {
				identity, configuration, err := sshJumpIdentitiesUnlocked(snapshot.databasePath, snapshot.id, nil)
				if err == nil && configuration != snapshot.configurationIdentity {
					err = errors.New("SSH tunnel configuration changed while confirming its host key")
				}
				return identity, err
			}
			entry.establish = context.WithValue(entry.establish, sshJumpTrustRefreshKey{}, func() error {
				return pool.refreshPendingSSHTrust(entry)
			})
		}
		if snapshot.progress != nil {
			subscriptionID = pool.subscribeProgressLocked(entry, snapshot.progress)
		}
		if snapshot.prompt != nil {
			promptSubscriptionID = pool.subscribePromptLocked(entry, ctx, snapshot.prompt)
		}
		snapshot.prompt = pool.prompt(entry)
		pool.entries[key] = entry
		go pool.establish(entry, snapshot)
	} else {
		entry.refs++
		if snapshot.progress != nil {
			if entry.process != nil && entry.err == nil {
				replayPhase = "ready"
			} else {
				subscriptionID = pool.subscribeProgressLocked(entry, snapshot.progress)
				if entry.hasProgress {
					replayPhase, replayDetail = entry.lastPhase, entry.lastDetail
				}
			}
		}
		if snapshot.prompt != nil && entry.process == nil && entry.err == nil {
			promptSubscriptionID = pool.subscribePromptLocked(entry, ctx, snapshot.prompt)
		}
		reusedReady = entry.process != nil && entry.err == nil
		joinedEstablishment = !reusedReady
	}
	pool.mu.Unlock()
	if joinedEstablishment {
		clearBytes(snapshot.settings)
		snapshot.settings = nil
	}
	if reusedReady && pool.probe != nil {
		if err := pool.probe(ctx, entry.process); err != nil {
			pool.evict(entry)
			pool.release(entry)
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			return pool.acquire(ctx, key, snapshot)
		}
	}
	if reusedReady {
		clearBytes(snapshot.settings)
		snapshot.settings = nil
	}
	if replayPhase != "" && snapshot.progress != nil {
		_ = snapshot.progress(ctx, replayPhase, replayDetail)
	}

	select {
	case <-entry.ready:
		pool.unsubscribeProgress(entry, subscriptionID)
		pool.unsubscribePrompt(entry, promptSubscriptionID)
		if entry.err != nil {
			pool.release(entry)
			return nil, entry.err
		}
		return &tunnelRuntime{name: snapshot.name, kind: snapshot.kind, entry: entry, pool: pool, released: make(chan struct{})}, nil
	case <-ctx.Done():
		pool.unsubscribeProgress(entry, subscriptionID)
		pool.unsubscribePrompt(entry, promptSubscriptionID)
		pool.release(entry)
		return nil, ctx.Err()
	}
}

func (pool *tunnelRuntimePool) evict(entry *sharedTunnelEntry) {
	pool.mu.Lock()
	if current := pool.entries[entry.key]; current == entry {
		delete(pool.entries, entry.key)
	}
	pool.mu.Unlock()
}

// Called under tunnelMutationMu when TOFU commits. Refresh pending dependents too: an
// upstream SSH pin changes the whole chain's identity while its prompt can still be open.
func (pool *tunnelRuntimePool) refreshPendingSSHTrust(required *sharedTunnelEntry) error {
	pool.mu.Lock()
	var pending []*sharedTunnelEntry
	for _, entry := range pool.entries {
		if entry.process == nil && entry.refreshTrustIdentity != nil {
			pending = append(pending, entry)
		}
	}
	pool.mu.Unlock()
	for _, entry := range pending {
		identity, err := entry.refreshTrustIdentity()
		if err != nil {
			if entry == required {
				return err
			}
			continue
		}
		pool.mu.Lock()
		if entry.process == nil {
			entry.identity = identity
		}
		pool.mu.Unlock()
	}
	return nil
}

func probeTunnelProcess(ctx context.Context, process *tunnelProcess) error {
	if process == nil || !process.alive() || !isLoopbackSocksEndpoint(process.socks) {
		return errors.New("VPN tunnel is not healthy")
	}
	probeContext, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	connection, err := (&net.Dialer{}).DialContext(probeContext, "tcp", process.socks)
	if err != nil {
		return err
	}
	_ = connection.Close()
	return nil
}

func (pool *tunnelRuntimePool) subscribeProgressLocked(
	entry *sharedTunnelEntry,
	handler tunnelProgressHandler,
) uint64 {
	pool.nextProgressID++
	id := pool.nextProgressID
	entry.progressHandlers = append(entry.progressHandlers, tunnelProgressSubscription{id: id, handler: handler})
	return id
}

func (pool *tunnelRuntimePool) unsubscribeProgress(entry *sharedTunnelEntry, id uint64) {
	if id == 0 {
		return
	}
	pool.mu.Lock()
	for index, subscription := range entry.progressHandlers {
		if subscription.id == id {
			entry.progressHandlers = append(entry.progressHandlers[:index], entry.progressHandlers[index+1:]...)
			break
		}
	}
	pool.mu.Unlock()
}

func (pool *tunnelRuntimePool) subscribePromptLocked(
	entry *sharedTunnelEntry,
	ctx context.Context,
	handler tunnelPromptHandler,
) uint64 {
	pool.nextPromptID++
	id := pool.nextPromptID
	entry.promptHandlers = append(entry.promptHandlers, tunnelPromptSubscription{id: id, ctx: ctx, handler: handler})
	return id
}

func (pool *tunnelRuntimePool) unsubscribePrompt(entry *sharedTunnelEntry, id uint64) {
	if id == 0 {
		return
	}
	pool.mu.Lock()
	for index, subscription := range entry.promptHandlers {
		if subscription.id == id {
			entry.promptHandlers = append(entry.promptHandlers[:index], entry.promptHandlers[index+1:]...)
			break
		}
	}
	pool.mu.Unlock()
}

func (pool *tunnelRuntimePool) prompt(entry *sharedTunnelEntry) tunnelPromptHandler {
	return func(ctx context.Context, prompt tunnelPrompt) (string, error) {
		tried := make(map[uint64]struct{})
		for {
			if err := ctx.Err(); err != nil {
				return "", err
			}
			pool.mu.Lock()
			var selected tunnelPromptSubscription
			for _, subscription := range entry.promptHandlers {
				if _, alreadyTried := tried[subscription.id]; alreadyTried || subscription.ctx.Err() != nil {
					continue
				}
				selected = subscription
				break
			}
			pool.mu.Unlock()
			if selected.handler == nil {
				return "", errors.New("this VPN tunnel requires interactive authentication")
			}

			promptContext, cancel := context.WithCancel(selected.ctx)
			stop := context.AfterFunc(ctx, cancel)
			value, err := selected.handler(promptContext, prompt)
			stop()
			cancel()
			if ctx.Err() != nil {
				return "", ctx.Err()
			}
			if err == nil {
				return value, nil
			}
			if selected.ctx.Err() == nil {
				return "", err
			}
			// The connection that owned this prompt disappeared while a second connection was
			// joining the same establishment. Retry through another live subscriber without starting
			// a second sidecar.
			tried[selected.id] = struct{}{}
			pool.unsubscribePrompt(entry, selected.id)
		}
	}
}

func (pool *tunnelRuntimePool) progress(entry *sharedTunnelEntry) tunnelProgressHandler {
	return func(ctx context.Context, phase, detail string) error {
		pool.mu.Lock()
		entry.lastPhase, entry.lastDetail, entry.hasProgress = phase, detail, true
		handlers := append([]tunnelProgressSubscription(nil), entry.progressHandlers...)
		pool.mu.Unlock()
		for _, subscription := range handlers {
			if err := subscription.handler(ctx, phase, detail); err != nil {
				pool.unsubscribeProgress(entry, subscription.id)
			}
		}
		// A broken progress consumer must never abort the shared VPN establishment for every
		// other waiter. Failed subscriptions are detached above, matching the .NET fan-out.
		return nil
	}
}

func (pool *tunnelRuntimePool) establish(entry *sharedTunnelEntry, snapshot tunnelConfigSnapshot) {
	process, err := pool.start(entry.establish, snapshot)
	if err == nil {
		logInfo("VPN tunnel ready (provider=%s, sidecar=%d)", tunnelName(snapshot.kind), process.sidecarPID())
		_ = pool.progress(entry)(entry.establish, "ready", "")
	}
	pool.mu.Lock()
	entry.cancel()
	entry.process = process
	if process != nil && process.identity != "" {
		entry.identity = process.identity
	}
	entry.err = err
	entry.progressHandlers = nil
	entry.promptHandlers = nil
	if err != nil {
		if current := pool.entries[entry.key]; current == entry {
			delete(pool.entries, entry.key)
		}
	}
	orphaned := entry.refs == 0
	close(entry.ready)
	pool.mu.Unlock()
	if orphaned && process != nil {
		process.close()
	}
	close(entry.settled)
}

func (pool *tunnelRuntimePool) release(entry *sharedTunnelEntry) {
	pool.mu.Lock()
	entry.refs--
	if entry.refs > 0 {
		pool.mu.Unlock()
		return
	}
	if current := pool.entries[entry.key]; current == entry {
		delete(pool.entries, entry.key)
	}
	process := entry.process
	settled := entry.settled
	if process == nil {
		entry.cancel()
	}
	pool.mu.Unlock()
	if process != nil {
		process.close()
		logInfo("VPN final reference released (sidecar=%d)", process.sidecarPID())
	} else if settled != nil {
		select {
		case <-settled:
		case <-time.After(7 * time.Second):
			// A custom or future starter that ignores cancellation must not deadlock shutdown.
		}
	}
}

func startSingleTunnelProcess(ctx context.Context, snapshot tunnelConfigSnapshot) (*tunnelProcess, error) {
	defer func() { clearBytes(snapshot.settings) }()
	// Probe before invoking vendor authentication, including cached SSO/refresh
	// paths. Never substitute a direct route on failure.
	var openVPNPath string
	if tunnelRequiresOpenVPN(snapshot.kind) {
		var err error
		openVPNPath, err = requireOpenVPN(ctx)
		if err != nil {
			return nil, err
		}
	}
	if err := reportTunnelProgress(ctx, "preparing", ""); err != nil {
		return nil, err
	}
	if snapshot.prompt != nil {
		ctx = withTunnelPromptHandler(ctx, snapshot.prompt)
	}
	if snapshot.settings == nil {
		database, err := openDatabase(snapshot.databasePath, true)
		if err != nil {
			return nil, err
		}
		if database == nil {
			return nil, errors.New("VPN tunnel was not found")
		}
		defer database.Close()
		snapshot.settings, err = readTunnelSettings(database, snapshot.databasePath, snapshot.id)
		if err != nil {
			return nil, err
		}
	}
	if err := reportTunnelProgress(ctx, "authenticating", ""); err != nil {
		return nil, err
	}
	var settings json.RawMessage
	var upstream *tunnelRuntime
	var err error
	if snapshot.kind == 8 {
		settings, upstream, snapshot.identity, err = prepareSSHJump(ctx, snapshot)
	} else {
		settings, err = prepareTunnelAuthentication(ctx, snapshot.kind, snapshot.settings, snapshot)
	}
	keepUpstream := false
	defer func() {
		if !keepUpstream {
			upstream.close()
		}
	}()
	if err != nil {
		return nil, err
	}
	defer clearBytes(settings)
	executable, config, err := tunnelSidecarCommand(snapshot.kind, settings)
	if err != nil {
		return nil, err
	}
	defer clearBytes(config)
	path := openVPNPath
	if path == "" {
		path, err = findTunnelSidecar(executable)
		if err != nil {
			return nil, err
		}
	}

	if err := reportTunnelProgress(ctx, "starting", ""); err != nil {
		return nil, err
	}
	command := exec.Command(path)
	stdin, err := command.StdinPipe()
	if err != nil {
		return nil, errors.New("could not start VPN tunnel")
	}
	stdout, err := command.StdoutPipe()
	if err != nil {
		return nil, errors.New("could not start VPN tunnel")
	}
	// exec drains stderr until EOF and joins its copier before Wait returns.
	// Closing a full diagnostics pipe can kill a verbose Unix sidecar with SIGPIPE.
	diagnostics := &boundedStderrBuilder{limit: tunnelSidecarStderrLimit}
	command.Stderr = diagnostics
	// A descendant can inherit the pipe after the sidecar exits. Bound that
	// final drain so process.exited still releases tunnel leases promptly.
	command.WaitDelay = tunnelSidecarDrainTimeout
	if err := startOwnedHelper(command); err != nil {
		return nil, errors.New("could not start VPN tunnel")
	}
	process := &tunnelProcess{stdin: stdin, command: command, exited: make(chan struct{}), identity: snapshot.identity}
	go func() {
		_ = command.Wait()
		close(process.exited)
	}()
	if _, err := stdin.Write(config); err != nil {
		process.close()
		return nil, errors.New("could not configure VPN tunnel")
	}
	if _, err := stdin.Write([]byte("\n")); err != nil {
		process.close()
		return nil, errors.New("could not configure VPN tunnel")
	}

	ready := make(chan tunnelPorts, 1)
	readErr := make(chan error, 1)
	if snapshot.kind == 8 {
		go readSSHJumpReady(ctx, bufio.NewReaderSize(stdout, 8192), stdin, ready, readErr)
	} else if executable == "wormhole-ovpnproxy" {
		go readOpenVPNTunnel(bufio.NewReaderSize(stdout, 1024), ready, readErr, func(stage string) {
			logInfo("VPN SOCKS dial failed (provider=%s, sidecar=%d, stage=%s)", tunnelName(snapshot.kind), process.sidecarPID(), stage)
		})
	} else {
		go readTunnelReady(bufio.NewReaderSize(stdout, 1024), ready, readErr, sidecarHasBrowserRoutes(executable))
	}
	select {
	case ports := <-ready:
		if snapshot.kind == 8 {
			identity, err := sshJumpIdentity(snapshot.databasePath, snapshot.id, nil)
			if err != nil || identity != snapshot.identity {
				process.close()
				return nil, errors.New("SSH tunnel changed while authentication was in progress")
			}
		}
		process.socks = net.JoinHostPort("127.0.0.1", ports.vpn)
		if sidecarHasBrowserRoutes(executable) && ports.browser != "" {
			process.browserSocks = net.JoinHostPort("127.0.0.1", ports.browser)
		}
		if upstream != nil {
			keepUpstream = true
			go func() { <-process.exited; upstream.close() }()
			go func() {
				select {
				case <-upstream.exited():
					process.close()
				case <-process.exited:
				}
			}()
		}
		return process, nil
	case <-ctx.Done():
		process.close()
		return nil, ctx.Err()
	case <-process.exited:
		process.close()
		return nil, tunnelSidecarStartupFailure(snapshot, settings, executable, diagnostics.text(), process.command.ProcessState.ExitCode())
	case err := <-readErr:
		process.close()
		select {
		case <-process.exited:
			// The sidecar died before reporting readiness. Surface the classified startup
			// failure instead of the raw pipe EOF, which would leak to the UI as "EOF".
			return nil, tunnelSidecarStartupFailure(snapshot, settings, executable, diagnostics.text(), process.command.ProcessState.ExitCode())
		default:
			return nil, err
		}
	}
}

func tunnelSidecarStartupFailure(
	snapshot tunnelConfigSnapshot,
	settings json.RawMessage,
	executable string,
	stderr string,
	exitCode int,
) error {
	var values map[string]json.RawMessage
	_ = json.Unmarshal(settings, &values)
	defer clearTunnelSettingsMap(values)
	lower := strings.ToLower(stderr)
	authFailure := strings.Contains(lower, "auth_failed") || strings.Contains(lower, "auth failed") ||
		strings.Contains(lower, "authentication failed") || strings.Contains(lower, "authentication rejected") ||
		strings.Contains(lower, "login failed")
	transientTransport := strings.Contains(lower, "connection_timeout") || strings.Contains(lower, "transport_error") ||
		strings.Contains(lower, "network_recv") || strings.Contains(lower, "eof_error") ||
		strings.Contains(lower, "timed out") || strings.Contains(lower, "timeout") ||
		strings.Contains(lower, "connection refused") || strings.Contains(lower, "no such host")

	if snapshot.id != "" {
		switch snapshot.kind {
		case 3:
			if tunnelSettingBool(values, "_WormholeWatchguardTypedOTP") && (authFailure || transientTransport) {
				return errors.New("WatchGuard couldn't complete the connection with the one-time code; AuthPoint may be rate-limiting a recent login or push approval, so wait about 30 seconds and retry with a fresh code (or type 'p' to approve with a push)")
			}
			if tunnelSettingBool(values, "_WormholeWatchguardCacheHit") && !authFailure &&
				!strings.Contains(lower, "dynamic-challenge") && !transientTransport {
				removeProtectedTunnelFileIfCurrent(snapshot, watchguardCachePath(snapshot, providerCacheIdentity(3, values)))
				return errors.New("couldn't start the VPN tunnel: the cached WatchGuard profile was rejected and has been cleared; reconnect to download a fresh profile")
			}
		case 4:
			// A missing portal hash does not mean the cached profile is stale.
			// Only discard it when OpenVPN supplies evidence of a profile or
			// certificate problem, never after an OTP or transport failure.
			profileRejected := strings.Contains(lower, "ovpn_load_profile failed") ||
				strings.Contains(lower, "verify error") || strings.Contains(lower, "cert_verify_fail")
			if tunnelSettingBool(values, "_WormholeStormshieldOptimisticCache") &&
				profileRejected && !authFailure && !transientTransport {
				path := stormshieldCachePath(snapshot, providerCacheIdentity(4, values))
				if path != "" {
					removeProtectedTunnelFileIfCurrent(snapshot, path)
				}
				return errors.New("couldn't start the VPN tunnel: the unverified Stormshield profile cache has been cleared; reconnect with a fresh one-time code to download the current profile")
			}
			if tunnelSettingNumber(values, "Mode") == 0 && tunnelSettingBool(values, "UseOtp") {
				base := tunnelSidecarFailureMessage(executable, stderr, exitCode)
				return fmt.Errorf("%w; the Stormshield one-time code may have been used or expired during this attempt, so retry with a new code", base)
			}
		case 5:
			if authFailure {
				removeProtectedTunnelFileIfCurrent(snapshot, azureRefreshPath(snapshot, providerCacheIdentity(5, values)))
				return errors.New("couldn't start the VPN tunnel: Azure rejected the Microsoft access token; cached sign-in was cleared, so reconnect to authenticate again")
			}
		}
	}
	return tunnelSidecarFailureMessage(executable, stderr, exitCode)
}

type tunnelSidecarError struct {
	message  string
	reason   string
	exitCode int
}

func (e *tunnelSidecarError) Error() string { return e.message }

// tunnelSidecarFailureMessage turns sidecar startup stderr into a safe, actionable error for the
// UI. Raw diagnostics can contain credentials or authentication cookies and must
// never cross IPC or enter application logs. Debug mode adds process metadata only.
func tunnelSidecarFailureMessage(executable, stderr string, exitCode int) error {
	detail := strings.TrimSpace(stderr)

	lower := strings.ToLower(detail)
	var message string
	reason := "sidecar"
	switch {
	case executable == "wormhole-fortiproxy" && strings.Contains(lower, "fatal: fortinet start: login: fortigate denied ssl vpn host check (http 403)"):
		reason = "fortinet-hostcheck-forbidden"
		message = tunnelBrowserFailureMessages[reason]
	case executable == "wormhole-fortiproxy" && strings.Contains(lower, "fatal: fortinet start: login: fortigate saml authentication id exchange failed (http "):
		message = "FortiGate returned an HTTP error while exchanging the SAML sign-in ID"
	case executable == "wormhole-fortiproxy" && strings.Contains(lower, "fatal: fortinet start: login: fortigate did not issue an ssl vpn session cookie"):
		message = "FortiGate did not issue an SSL VPN session cookie after sign-in"
	case strings.Contains(lower, "forcepoint tls connection failed"):
		reason = "tls"
		message = "Forcepoint TLS connection failed; verify the SSL endpoint and the trusted server certificate or SHA-256 pin"
	case strings.Contains(lower, "forcepoint ssvtp version"):
		reason = "ssvtp-version"
		message = "the Forcepoint gateway did not negotiate the supported SSL VPN protocol (SSVTP version 9)"
	case strings.Contains(lower, "forcepoint requires local security checks") || strings.Contains(lower, "forcepoint endpoint control"):
		reason = "endpoint-control"
		message = "the Forcepoint gateway requires endpoint security checks unsupported by the autonomous tunnel"
	case strings.Contains(lower, "unsupported authentication challenge") && strings.Contains(lower, "forcepoint"):
		reason = "unsupported-authentication"
		message = "this Forcepoint SSL tunnel supports username and password authentication only"
	case strings.Contains(lower, "binding not linked"):
		reason = "missing-engine"
		message = "this build is missing the OpenVPN engine, so OpenVPN-based tunnels can't start. Rebuild the sidecar with scripts/Fetch-OvpnProxy.ps1 -RequireReal"
	case strings.Contains(lower, "no such host"):
		reason = "dns"
		message = "we couldn't resolve the VPN gateway host — double-check the server address"
	case strings.Contains(lower, "connection refused"):
		reason = "connection-refused"
		message = "the VPN gateway refused the connection — it may be offline or blocking this client"
	case strings.Contains(lower, "timeout") || strings.Contains(lower, "timed out"):
		reason = "timeout"
		message = "the VPN gateway didn't respond in time — it may be unreachable or overloaded"
	case strings.Contains(lower, "auth_failed") || strings.Contains(lower, "auth failed") ||
		strings.Contains(lower, "authentication") || strings.Contains(lower, "login"):
		if strings.Contains(lower, "fail") || strings.Contains(lower, "reject") ||
			strings.Contains(lower, "denied") || strings.Contains(lower, "invalid") {
			reason = "authentication"
			message = "the VPN gateway rejected the username, password, or authentication step"
		}
	case strings.Contains(lower, "profile_ovpn is required") ||
		strings.Contains(lower, "profile is missing") || strings.Contains(lower, "is missing"):
		reason = "missing-profile"
		message = "the VPN profile is incomplete or missing — check the profile and its key material"
	}
	if message != "" {
		message = "couldn't start the VPN tunnel: " + message
	} else {
		message = "couldn't start the VPN tunnel. Check the gateway settings and try again"
	}
	if debug := strings.TrimSpace(os.Getenv("WORMHOLE_TUNNEL_DEBUG")); debug != "" && debug != "0" {
		message = fmt.Sprintf("%s (VPN sidecar %s, exit code %d)", message, executable, exitCode)
	}
	return &tunnelSidecarError{message: message, reason: reason, exitCode: exitCode}
}

func prepareTunnelAuthentication(
	ctx context.Context,
	kind int64,
	raw json.RawMessage,
	snapshots ...tunnelConfigSnapshot,
) (json.RawMessage, error) {
	if kind == 7 {
		return prepareForcepointAuthentication(ctx, raw, snapshots...)
	}
	if kind == 9 {
		return prepareFortinetIPsecAuthentication(ctx, raw)
	}
	if kind == 4 {
		return prepareStormshieldProfile(ctx, raw, snapshots...)
	}
	if kind == 3 {
		return prepareWatchguardProfile(ctx, raw, snapshots...)
	}
	if kind == 5 {
		return prepareAzureVPN(ctx, raw, snapshots...)
	}
	if kind != 2 {
		return raw, nil
	}
	return prepareFortinetAuthentication(ctx, raw)
}

type tunnelPorts struct{ vpn, browser string }

func readTunnelReady(reader *bufio.Reader, ready chan<- tunnelPorts, failures chan<- error, allowBrowser bool) bool {
	lineBytes, err := reader.ReadSlice('\n')
	if err != nil {
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			failures <- errors.New("VPN sidecar exited before reporting readiness")
			return false
		}
		failures <- errors.New("VPN sidecar readiness check failed")
		return false
	}
	line := string(lineBytes)
	parts := strings.Fields(line)
	if (len(parts) != 2 && !(allowBrowser && len(parts) == 3)) || parts[0] != "READY" {
		failures <- errors.New("VPN sidecar returned an invalid readiness response")
		return false
	}
	for i := 1; i < len(parts); i++ {
		port, err := strconv.Atoi(parts[i])
		if err != nil || port < 1 || port > 65535 {
			failures <- errors.New("VPN sidecar returned an invalid readiness response")
			return false
		}
		parts[i] = strconv.Itoa(port)
	}
	ports := tunnelPorts{vpn: parts[1]}
	if len(parts) == 3 {
		if parts[1] == parts[2] {
			failures <- errors.New("VPN sidecar returned duplicate SOCKS ports")
			return false
		}
		ports.browser = parts[2]
	}
	ready <- ports
	return true
}

func readOpenVPNTunnel(reader *bufio.Reader, ready chan<- tunnelPorts, failures chan<- error, emit func(string)) {
	if !readTunnelReady(reader, ready, failures, true) {
		return
	}
	// Bound both parser memory and the number of log writes per failure stage.
	last := make(map[string]time.Time, 3)
	for {
		line, err := reader.ReadSlice('\n')
		if errors.Is(err, bufio.ErrBufferFull) {
			// Discard the remainder of an oversized record without logging it.
			for errors.Is(err, bufio.ErrBufferFull) {
				_, err = reader.ReadSlice('\n')
			}
			if err == nil {
				continue
			}
		}
		if err != nil {
			return
		}
		var stage string
		switch strings.TrimSuffix(strings.TrimSuffix(string(line), "\n"), "\r") {
		case "DIAL_FAILURE dns":
			stage = "dns"
		case "DIAL_FAILURE connect":
			stage = "connect"
		case "DIAL_FAILURE address-family":
			stage = "address-family"
		default:
			continue
		}
		now := time.Now()
		if now.Sub(last[stage]) >= time.Second {
			last[stage] = now
			emit(stage)
		}
	}
}

func (runtime *tunnelRuntime) close() {
	if runtime == nil {
		return
	}
	runtime.releaseOnce.Do(func() {
		if runtime.released != nil {
			close(runtime.released)
		}
		runtime.pool.release(runtime.entry)
	})
}

func (runtime *tunnelRuntime) socksEndpoint(browserRoute bool) string {
	if runtime == nil || runtime.entry == nil || runtime.entry.process == nil {
		return ""
	}
	process := runtime.entry.process
	if browserRoute && process.browserSocks != "" {
		return process.browserSocks
	}
	return process.socks
}

func (runtime *tunnelRuntime) exited() <-chan struct{} {
	if runtime == nil || runtime.entry == nil || runtime.entry.process == nil {
		closed := make(chan struct{})
		close(closed)
		return closed
	}
	return runtime.entry.process.exited
}

func (runtime *tunnelRuntime) dialContext(ctx context.Context, network, address string) (net.Conn, error) {
	if runtime == nil || runtime.entry == nil || runtime.entry.process == nil || runtime.entry.process.socks == "" {
		return nil, errors.New("VPN tunnel is not ready")
	}
	process := runtime.entry.process
	if !process.alive() {
		return nil, errors.New("connection tunnel closed")
	}
	select {
	case <-runtime.released:
		return nil, errors.New("connection tunnel lease was released")
	default:
	}
	dialContext, cancel := context.WithCancel(ctx)
	defer cancel()
	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-runtime.released:
			cancel()
		case <-process.exited:
			cancel()
		case <-done:
		}
	}()
	connection, err := dialSocks5(dialContext, process.socks, network, address)
	if err == nil && !process.alive() {
		_ = connection.Close()
		return nil, errors.New("connection tunnel closed while dialing")
	}
	select {
	case <-runtime.released:
		if connection != nil {
			_ = connection.Close()
		}
		return nil, errors.New("connection tunnel lease was released while dialing")
	default:
	}
	return connection, err
}

func isLoopbackSocksEndpoint(endpoint string) bool {
	host, portText, err := net.SplitHostPort(endpoint)
	if err != nil || host != "127.0.0.1" {
		return false
	}
	port, err := strconv.Atoi(portText)
	return err == nil && port >= 1 && port <= 65535
}

func (process *tunnelProcess) alive() bool {
	if process == nil {
		return false
	}
	select {
	case <-process.exited:
		return false
	default:
		return true
	}
}

func (process *tunnelProcess) close() {
	if process == nil {
		return
	}
	process.closeOnce.Do(func() {
		if process.stdin != nil {
			_ = process.stdin.Close()
		}
		if process.exited == nil {
			return
		}
		select {
		case <-process.exited:
		case <-time.After(3 * time.Second):
			if process.command != nil && process.command.Process != nil {
				_ = process.command.Process.Kill()
			}
			select {
			case <-process.exited:
			case <-time.After(3 * time.Second):
				// A failed OS-level kill must not deadlock application shutdown forever.
			}
		}
	})
}

func tunnelSidecarCommand(kind int64, raw json.RawMessage) (string, []byte, error) {
	if kind == 8 {
		return "wormhole-sshproxy", append([]byte(nil), raw...), nil
	}
	var settings map[string]json.RawMessage
	if err := json.Unmarshal(raw, &settings); err != nil {
		return "", nil, errors.New("VPN tunnel settings are invalid")
	}
	defer clearTunnelSettingsMap(settings)
	stringValue := func(key string) string { return tunnelSettingString(settings, key) }
	numberValue := func(key string, fallback int64) int64 {
		value := tunnelSettingNumber(settings, key)
		if value < 1 || value > 65535 {
			return fallback
		}
		return value
	}
	encode := func(value any) ([]byte, error) {
		payload, err := json.Marshal(value)
		if err != nil {
			return nil, errors.New("VPN tunnel settings are invalid")
		}
		return payload, nil
	}

	switch kind {
	case 0:
		payload, err := encode(map[string]any{
			"browser_split_tunnel":   true,
			"interface_private_key":  stringValue("InterfacePrivateKey"),
			"interface_address":      stringValue("InterfaceAddress"),
			"mtu":                    optionalJSONNumber(settings, "Mtu"),
			"dns":                    stringListSetting(settings, "Dns"),
			"peer_public_key":        stringValue("PeerPublicKey"),
			"peer_preshared_key":     optionalJSONString(settings, "PeerPresharedKey"),
			"peer_endpoint":          stringValue("PeerEndpoint"),
			"allowed_ips":            stringListSetting(settings, "AllowedIps"),
			"persistent_keepalive_s": optionalJSONNumber(settings, "PersistentKeepaliveSeconds"),
		})
		return "wormhole-wgproxy", payload, err
	case 1:
		config := openVPNConfig(stringValue("ProfileOvpn"), stringValue("Username"), stringValue("Password"))
		payload, err := encode(config)
		return "wormhole-ovpnproxy", payload, err
	case 9:
		if fortinetUserAuth(settings) == 3 && (stringValue("SamlUid") == "" || stringValue("SamlToken") == "") {
			return "", nil, errors.New("Fortinet IPsec requires SAML authentication")
		}
		config := map[string]any{
			"host": stringValue("Host"), "port": numberValue("Port", 500), "browser_split_tunnel": true,
			"pre_shared_key": stringValue("PreSharedKey"), "local_id": stringValue("LocalId"), "remote_id": stringValue("RemoteId"),
			"options": fortinetIPsecPublicOptions(settings),
		}
		if fortinetUserAuth(settings) == 3 {
			config["saml_uid"] = stringValue("SamlUid")
			config["saml_token"] = stringValue("SamlToken")
		}
		if fortinetUserAuth(settings) == 1 || fortinetUserAuth(settings) == 2 {
			config["username"] = stringValue("Username")
			config["password"] = stringValue("Password")
		}
		if tunnelSettingNumber(settings, "AuthMethod") == 1 {
			delete(config, "pre_shared_key")
			config["client_cert"] = stringValue("ClientCert")
			config["client_key"] = stringValue("ClientKey")
			config["ca_cert"] = stringValue("CaCert")
		}
		payload, err := encode(config)
		return "wormhole-fortiipsecproxy", payload, err
	case 2:
		useSSO := tunnelSettingBool(settings, "UseSingleSignOn")
		if useSSO && strings.TrimSpace(stringValue("SamlAuthId")) == "" && strings.TrimSpace(stringValue("SvpnCookie")) == "" {
			return "", nil, errors.New("Fortinet single sign-on did not return an authentication token")
		}
		payload, err := encode(map[string]any{
			"host":                     stringValue("Host"),
			"port":                     numberValue("Port", 443),
			"username":                 valueUnless(useSSO, stringValue("Username")),
			"password":                 valueUnless(useSSO, stringValue("Password")),
			"realm":                    valueUnless(useSSO, optionalJSONString(settings, "Realm")),
			"totp_secret":              valueUnless(useSSO, optionalJSONString(settings, "TotpSecret")),
			"saml_auth_id":             valueUnless(!useSSO, optionalJSONString(settings, "SamlAuthId")),
			"browser_split_tunnel":     true,
			"svpn_cookie":              valueUnless(!useSSO, optionalJSONString(settings, "SvpnCookie")),
			"trust_server_certificate": tunnelSettingBool(settings, "TrustServerCertificate"),
			"server_cert_sha256_pin":   optionalJSONString(settings, "ServerCertSha256Pin"),
		})
		return "wormhole-fortiproxy", payload, err
	case 3:
		profile := stringValue("ProfileOvpn")
		if strings.TrimSpace(profile) == "" {
			return "", nil, errors.New("WatchGuard did not return an OpenVPN profile")
		}
		username := strings.TrimSpace(stringValue("Username"))
		if domain := strings.TrimSpace(stringValue("Domain")); domain != "" &&
			!watchguardUsesSingleSignOn(settings) && !strings.Contains(username, "\\") {
			username = domain + "\\" + username
		}
		password := stringValue("Password")
		challenge := strings.TrimSpace(stringValue("ChallengeResponse"))
		// The native OpenVPN credential API accepts NUL-terminated strings.
		if strings.ContainsRune(username, '\x00') || strings.ContainsRune(password, '\x00') || strings.ContainsRune(challenge, '\x00') {
			return "", nil, errors.New("WatchGuard credentials contain an invalid character")
		}
		config := openVPNConfig(profile, username, password)
		if challenge != "" {
			config["challenge_response"] = challenge
		}
		payload, err := encode(config)
		return "wormhole-ovpnproxy", payload, err
	case 4:
		profile := stringValue("ProfileOvpn")
		if strings.TrimSpace(profile) == "" {
			return "", nil, errors.New("Stormshield OpenVPN profile is missing")
		}
		adapters, err := physicalTransportAdapterIDsForTunnel()
		if err != nil {
			return "", nil, err
		}
		config := openVPNConfig(profile, stringValue("Username"), stringValue("Password"))
		config["public_dns_fallback"] = true
		if len(adapters) > 0 {
			remotes := extractOpenVPNTransportRemotes(profile)
			if len(remotes) == 0 {
				return "", nil, errors.New("Stormshield OpenVPN profile contains no transport remote")
			}
			config["transport_adapter_ids"] = adapters
			config["transport_remotes"] = remotes
		}
		payload, err := encode(config)
		return "wormhole-ovpnproxy", payload, err
	case 5:
		profile := stringValue("ProfileOvpn")
		if strings.TrimSpace(profile) == "" || strings.TrimSpace(stringValue("Password")) == "" {
			return "", nil, errors.New("Azure VPN authentication is incomplete")
		}
		payload, err := encode(openVPNConfig(profile, "AzureAD", stringValue("Password")))
		return "wormhole-ovpnproxy", payload, err
	case 6:
		payload, err := encode(map[string]any{
			"host":                     stringValue("Host"),
			"port":                     numberValue("Port", 443),
			"username":                 stringValue("Username"),
			"password":                 stringValue("Password"),
			"browser_split_tunnel":     true,
			"group":                    optionalJSONString(settings, "Group"),
			"secondary_password":       optionalJSONString(settings, "SecondaryPassword"),
			"totp_secret":              optionalJSONString(settings, "TotpSecret"),
			"trust_server_certificate": tunnelSettingBool(settings, "TrustServerCertificate"),
			"server_cert_sha256_pin":   optionalJSONString(settings, "ServerCertSha256Pin"),
		})
		return "wormhole-ciscoproxy", payload, err
	case 7:
		payload, err := encode(map[string]any{
			"browser_split_tunnel":   true,
			"vpn_protocol":           "forcepoint-ssl",
			"host":                   stringValue("Host"),
			"port":                   numberValue("Port", 443),
			"username":               stringValue("Username"),
			"password":               stringValue("Password"),
			"mtu":                    optionalJSONNumber(settings, "Mtu"),
			"server_cert_sha256_pin": optionalJSONString(settings, "ServerCertSha256Pin"),
		})
		return "wormhole-ciscoproxy", payload, err
	default:
		return "", nil, errors.New("VPN tunnel type is unsupported")
	}
}

func valueUnless(condition bool, value any) any {
	if condition {
		return nil
	}
	return value
}

func sidecarHasBrowserRoutes(name string) bool {
	switch name {
	case "wormhole-ovpnproxy", "wormhole-wgproxy", "wormhole-ciscoproxy", "wormhole-fortiproxy", "wormhole-fortiipsecproxy":
		return true
	}
	return false
}

func openVPNConfig(profile, username, password string) map[string]any {
	return map[string]any{"profile_ovpn": profile, "username": username, "password": password, "dial_failure_events": true, "browser_split_tunnel": true}
}

func optionalJSONString(settings map[string]json.RawMessage, key string) any {
	if value := strings.TrimSpace(tunnelSettingString(settings, key)); value != "" {
		return value
	}
	return nil
}

func optionalJSONNumber(settings map[string]json.RawMessage, key string) any {
	if value := tunnelSettingNumber(settings, key); value > 0 {
		return value
	}
	return nil
}

func stringListSetting(settings map[string]json.RawMessage, key string) []string {
	var values []string
	if err := json.Unmarshal(settings[key], &values); err == nil {
		return values
	}
	value := strings.TrimSpace(tunnelSettingString(settings, key))
	if value == "" {
		return []string{}
	}
	return strings.FieldsFunc(value, func(r rune) bool { return r == ',' || r == ';' || r == '\n' })
}

func findTunnelSidecar(name string) (string, error) {
	providerName := strings.TrimPrefix(name, "wormhole-")
	override := strings.TrimSpace(os.Getenv("WORMHOLE_" + strings.ToUpper(strings.ReplaceAll(providerName, "-", "_")) + "_PATH"))
	if override != "" {
		if info, err := os.Stat(override); err == nil && !info.IsDir() {
			return override, nil
		}
	}
	executable, err := os.Executable()
	if err != nil {
		return "", errors.New("VPN sidecar is unavailable")
	}
	file := name
	if filepath.Ext(executable) == ".exe" {
		file += ".exe"
	}
	path := filepath.Join(filepath.Dir(executable), file)
	if info, err := os.Stat(path); err == nil && !info.IsDir() {
		return path, nil
	}
	return "", fmt.Errorf("VPN sidecar %s is unavailable", file)
}

func dialSocks5(ctx context.Context, proxyAddress, network, targetAddress string) (net.Conn, error) {
	if network != "tcp" {
		return nil, errors.New("VPN tunnel only supports TCP connections")
	}
	connection, err := (&net.Dialer{}).DialContext(ctx, "tcp", proxyAddress)
	if err != nil {
		return nil, err
	}
	deadline := time.Now().Add(tunnelStartTimeout)
	if contextDeadline, ok := ctx.Deadline(); ok && contextDeadline.Before(deadline) {
		deadline = contextDeadline
	}
	_ = connection.SetDeadline(deadline)
	cancellationDone := make(chan struct{})
	stopCancellation := context.AfterFunc(ctx, func() {
		_ = connection.SetDeadline(time.Now())
		close(cancellationDone)
	})
	var stopCancellationOnce sync.Once
	stopCancellationAndWait := func() {
		stopCancellationOnce.Do(func() {
			if !stopCancellation() {
				<-cancellationDone
			}
		})
	}
	defer stopCancellationAndWait()
	fail := func(err error) (net.Conn, error) {
		_ = connection.Close()
		return nil, err
	}
	if _, err := connection.Write([]byte{5, 1, 0}); err != nil {
		return fail(err)
	}
	response := make([]byte, 2)
	if _, err := io.ReadFull(connection, response); err != nil || response[0] != 5 || response[1] != 0 {
		return fail(errors.New("VPN SOCKS5 authentication failed"))
	}
	host, portText, err := net.SplitHostPort(targetAddress)
	if err != nil {
		return fail(err)
	}
	port, err := strconv.ParseUint(portText, 10, 16)
	if err != nil {
		return fail(err)
	}
	request := []byte{5, 1, 0}
	if ip := net.ParseIP(host); ip != nil {
		if ipv4 := ip.To4(); ipv4 != nil {
			request = append(request, 1)
			request = append(request, ipv4...)
		} else {
			request = append(request, 4)
			request = append(request, ip.To16()...)
		}
	} else {
		if len(host) == 0 || len(host) > 255 {
			return fail(errors.New("VPN target host is invalid"))
		}
		request = append(request, 3, byte(len(host)))
		request = append(request, host...)
	}
	portBytes := make([]byte, 2)
	binary.BigEndian.PutUint16(portBytes, uint16(port))
	request = append(request, portBytes...)
	if _, err := connection.Write(request); err != nil {
		return fail(err)
	}
	header := make([]byte, 4)
	if _, err := io.ReadFull(connection, header); err != nil || header[0] != 5 || header[1] != 0 {
		return fail(errors.New("VPN SOCKS5 connection failed"))
	}
	remaining := 0
	switch header[3] {
	case 1:
		remaining = 4
	case 4:
		remaining = 16
	case 3:
		length := []byte{0}
		if _, err := io.ReadFull(connection, length); err != nil {
			return fail(err)
		}
		remaining = int(length[0])
		if remaining == 0 {
			return fail(errors.New("VPN SOCKS5 response is invalid"))
		}
	default:
		return fail(errors.New("VPN SOCKS5 response is invalid"))
	}
	if _, err := io.ReadFull(connection, make([]byte, remaining+2)); err != nil {
		return fail(err)
	}
	stopCancellationAndWait()
	if err := ctx.Err(); err != nil {
		return fail(err)
	}
	_ = connection.SetDeadline(time.Time{})
	return connection, nil
}
