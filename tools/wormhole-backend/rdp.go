package main

import (
	"bufio"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
)

// The RDP controller is intentionally a small process supervisor rather than an RDP
// implementation. Windows uses the existing mstscax ActiveX host in a native helper process;
// macOS uses the bundled FreeRDP client; Linux uses the host OS client. Keeping the supervisor in Go
// gives Electron one platform-neutral session contract and keeps process/secret handling out of
// the renderer.

const (
	rdpMaxCommandBytes = 256 * 1024
	rdpMaxHostLength   = 253
	rdpMaxCoordinate   = 1_000_000
	rdpMaxDimension    = 16_384
	rdpDefaultPort     = 3389
)

var rdpDisconnectGrace = 10 * time.Second

const rdpTerminalExitGrace = 2 * time.Second

type rdpBounds struct {
	X          int            `json:"x"`
	Y          int            `json:"y"`
	Width      int            `json:"width"`
	Height     int            `json:"height"`
	Occlusions []rdpOcclusion `json:"occlusions,omitempty"`
}

type rdpOcclusion struct {
	X      int `json:"x"`
	Y      int `json:"y"`
	Width  int `json:"width"`
	Height int `json:"height"`
	Radius int `json:"radius"`
}

func (b rdpBounds) valid() bool {
	return b.X >= -rdpMaxCoordinate && b.X <= rdpMaxCoordinate &&
		b.Y >= -rdpMaxCoordinate && b.Y <= rdpMaxCoordinate &&
		b.Width >= 1 && b.Height >= 1 &&
		b.Width <= rdpMaxDimension && b.Height <= rdpMaxDimension
}

type rdpProfile struct {
	NodeID               string `json:"nodeId,omitempty"`
	TunnelConfigID       string `json:"tunnelConfigId,omitempty"`
	Name                 string `json:"name,omitempty"`
	Host                 string `json:"host"`
	Port                 int    `json:"port,omitempty"`
	Username             string `json:"username,omitempty"`
	Domain               string `json:"domain,omitempty"`
	Password             string `json:"password,omitempty"`
	GatewayHostname      string `json:"gatewayHostname,omitempty"`
	GatewayUsername      string `json:"gatewayUsername,omitempty"`
	GatewayPassword      string `json:"gatewayPassword,omitempty"`
	ScreenSize           string `json:"screenSize,omitempty"`
	FullScreen           bool   `json:"fullScreen,omitempty"`
	ColorDepth           int    `json:"colorDepth,omitempty"`
	UseAllMonitors       bool   `json:"useAllMonitors,omitempty"`
	AudioMode            int    `json:"audioMode,omitempty"`
	AudioCaptureMode     int    `json:"audioCaptureMode,omitempty"`
	KeyboardHookMode     int    `json:"keyboardHookMode,omitempty"`
	RedirectClipboard    bool   `json:"redirectClipboard"`
	RedirectPrinters     bool   `json:"redirectPrinters,omitempty"`
	RedirectSmartCards   bool   `json:"redirectSmartCards,omitempty"`
	RedirectPorts        bool   `json:"redirectPorts,omitempty"`
	RedirectDevices      bool   `json:"redirectDevices,omitempty"`
	RedirectDrives       string `json:"redirectDrives,omitempty"`
	ConnectionSpeed      int    `json:"connectionSpeed,omitempty"`
	DesktopBackground    bool   `json:"desktopBackground,omitempty"`
	FontSmoothing        bool   `json:"fontSmoothing,omitempty"`
	DesktopComposition   bool   `json:"desktopComposition,omitempty"`
	WindowDrag           bool   `json:"windowDrag,omitempty"`
	MenuAnimation        bool   `json:"menuAnimation,omitempty"`
	VisualStyles         bool   `json:"visualStyles,omitempty"`
	BitmapCaching        bool   `json:"bitmapCaching,omitempty"`
	AutoReconnect        bool   `json:"autoReconnect,omitempty"`
	ServerAuthentication *int   `json:"serverAuthentication,omitempty"`
	GatewayUsageMethod   int    `json:"gatewayUsageMethod,omitempty"`
	GatewayBypassLocal   bool   `json:"gatewayBypassLocal,omitempty"`
	GatewayUseSameCreds  bool   `json:"gatewayUseSameCreds,omitempty"`
	UseExternalClient    bool   `json:"useExternalClient,omitempty"`
	SocksEndpoint        string `json:"socksEndpoint,omitempty"`
	TunnelEnabled        *bool  `json:"tunnelEnabled,omitempty"`
	CredentialsProvided  bool   `json:"credentialsProvided,omitempty"`
}

type rdpCommand struct {
	Visible                  *bool      `json:"visible,omitempty"`
	Op                       string     `json:"op"`
	RequestID                string     `json:"requestId,omitempty"`
	SessionID                string     `json:"sessionId"`
	LifecycleID              string     `json:"lifecycleId,omitempty"`
	OwnerWindow              string     `json:"ownerWindow,omitempty"`
	Bounds                   rdpBounds  `json:"bounds,omitempty"`
	Profile                  rdpProfile `json:"profile,omitempty"`
	Input                    *rdpInput  `json:"input,omitempty"`
	CertificateAccepted      bool       `json:"certificateAccepted,omitempty"`
	LifecycleGeneration      uint64     `json:"lifecycleGeneration,omitempty"`
	NativeCredentialBridge   bool       `json:"nativeCredentialBridge,omitempty"`
	tunnel                   *tunnelRuntime
	forwarder                *tunnelForwarder
	credentials              *rdpNativeHandoff
	requireContentProtection bool
}

type rdpEvent struct {
	Type                string          `json:"type"`
	RequestID           string          `json:"requestId,omitempty"`
	SessionID           string          `json:"sessionId,omitempty"`
	LifecycleID         string          `json:"lifecycleId,omitempty"`
	Backend             string          `json:"backend,omitempty"`
	Code                int             `json:"code,omitempty"`
	Attempt             int             `json:"attempt,omitempty"`
	Max                 int             `json:"max,omitempty"`
	Message             string          `json:"message,omitempty"`
	CredentialFailure   bool            `json:"credentialFailure,omitempty"`
	External            bool            `json:"external"`
	LifecycleGeneration uint64          `json:"lifecycleGeneration,omitempty"`
	Frame               *rdpFrame       `json:"frame,omitempty"`
	PaintID             uint32          `json:"paintId,omitempty"`
	Certificate         *rdpCertificate `json:"certificate,omitempty"`
	NativeControl       []byte          `json:"nativeControl,omitempty"`
}

type rdpNativeEvent struct {
	rdpEvent
	ExtendedDisconnectReason int `json:"extendedDisconnectReason,omitempty"`
}

type rdpSystemClientCapability struct {
	Supported bool   `json:"supported"`
	Reason    string `json:"reason,omitempty"`
}

func evaluateRdpSystemClientCapability(
	profile rdpProfile,
	tunnelEnabled bool,
	goos string,
	locateClient func() (string, error),
) rdpSystemClientCapability {
	if goos != "windows" {
		return rdpSystemClientCapability{Reason: "System Remote Desktop is available only on Windows."}
	}
	if tunnelEnabled {
		return rdpSystemClientCapability{Reason: "System Remote Desktop cannot safely use this connection's VPN tunnel."}
	}
	if profile.GatewayUsageMethod != 0 || strings.TrimSpace(profile.GatewayHostname) != "" {
		return rdpSystemClientCapability{Reason: "System Remote Desktop routing is unavailable for RDP Gateway profiles."}
	}
	if _, err := locateClient(); err != nil {
		return rdpSystemClientCapability{Reason: "The system Remote Desktop client is unavailable."}
	}
	return rdpSystemClientCapability{Supported: true}
}

type rdpProcess struct {
	sessionID           string
	lifecycleID         string
	backend             string
	process             *exec.Cmd
	stdin               io.WriteCloser
	stdinMu             sync.Mutex
	stopOnce            sync.Once
	startResponseMu     sync.Mutex
	startRequestID      string
	startResponded      bool
	disconnectMu        sync.Mutex
	disconnectRequestID string
	disconnectSettled   bool
	nativeEventsDone    chan struct{}
	nativeExitDone      chan struct{}
	terminal            bool
	disconnectRequested bool
	external            bool
	framebuffer         bool
	nativeHandoff       *rdpNativeHandoff
	lifecycleGeneration uint64
	tunnel              *tunnelRuntime
	forwarder           *tunnelForwarder
}

type rdpController struct {
	databasePath          string
	nativeHostPath        string
	freerdpPath           string
	nativeCredentialApply rdpNativeApply
	processes             map[string]*rdpProcess
	mu                    sync.Mutex
	output                func(rdpEvent)
	workers               sync.WaitGroup
}

var (
	systemRdpClientExecutableForController = systemRdpClientExecutable
	newExternalRdpCommand                  = exec.Command
)

func runRdpController(databasePath, nativeHostPath, freerdpPath string) error {
	return runRdpControllerIO(databasePath, nativeHostPath, freerdpPath, os.Stdin)
}

func runRdpControllerIO(databasePath, nativeHostPath, freerdpPath string, input io.Reader) error {
	controller := &rdpController{
		databasePath:   databasePath,
		nativeHostPath: strings.TrimSpace(nativeHostPath),
		freerdpPath:    strings.TrimSpace(freerdpPath),
		processes:      make(map[string]*rdpProcess),
	}

	scanner := bufio.NewScanner(input)
	scanner.Buffer(make([]byte, 32*1024), rdpMaxCommandBytes)
	for scanner.Scan() {
		var command rdpCommand
		if err := json.Unmarshal(scanner.Bytes(), &command); err != nil {
			requestID, sessionID := rdpRequestMetadata(scanner.Bytes())
			controller.emit(rdpEvent{Type: "error", RequestID: requestID, SessionID: sessionID, Message: "invalid RDP command"})
			continue
		}
		controller.handle(command)
	}
	controller.closeAll()
	return scanner.Err()
}

func (c *rdpController) handle(command rdpCommand) {
	switch command.Op {
	case "start":
		c.start(command)
	case "resize":
		c.forward(command)
	case "show", "hide", "focus", "disconnect", "input", "certificate":
		c.forward(command)
	case "shutdown":
		c.closeAll()
		c.emit(rdpEvent{Type: "ack", RequestID: command.RequestID, LifecycleID: command.LifecycleID})
	default:
		c.emit(rdpEvent{Type: "error", RequestID: command.RequestID, SessionID: command.SessionID, LifecycleID: command.LifecycleID, Message: "unsupported RDP command"})
	}
}

func (c *rdpController) start(command rdpCommand) {
	if strings.TrimSpace(command.SessionID) == "" {
		c.emit(rdpEvent{Type: "error", RequestID: command.RequestID, LifecycleID: command.LifecycleID, Message: "RDP session ID is required"})
		return
	}
	normalizeRdpExternalClientForOS(&command.Profile, runtime.GOOS)
	if command.requireContentProtection && (runtime.GOOS != "windows" || command.Profile.UseExternalClient) {
		c.emit(rdpEvent{Type: "error", RequestID: command.RequestID, SessionID: command.SessionID, LifecycleID: command.LifecycleID, Message: "RDP content protection is unavailable"})
		return
	}
	if command.Profile.UseExternalClient && strings.TrimSpace(command.Profile.NodeID) != "" {
		profile, err := refreshSavedSystemRdpProfile(
			command.Profile,
			func(nodeID string) (rdpProfile, rdpSystemClientCapability, error) {
				return resolveRdpSystemClientProfileFromDatabase(c.databasePath, nodeID)
			},
		)
		if err != nil {
			c.emit(rdpEvent{Type: "error", RequestID: command.RequestID, SessionID: command.SessionID, Message: err.Error()})
			return
		}
		command.Profile = profile
	}
	if strings.TrimSpace(command.Profile.Host) == "" || len([]rune(strings.TrimSpace(command.Profile.Host))) > rdpMaxHostLength {
		c.emit(rdpEvent{Type: "error", RequestID: command.RequestID, SessionID: command.SessionID, LifecycleID: command.LifecycleID, Message: "RDP host is invalid"})
		return
	}
	host, port, err := normalizeRdpTarget(command.Profile.Host, command.Profile.Port)
	if err != nil {
		c.emit(rdpEvent{Type: "error", RequestID: command.RequestID, SessionID: command.SessionID, LifecycleID: command.LifecycleID, Message: err.Error()})
		return
	}
	// Normalize once before dispatch so the ActiveX host receives a clean Server value and the
	// same host:port parsing rules as FreeRDP. This also lets the Electron host field accept the
	// familiar `server:3390` form without needing a second port editor in the first UI slice.
	command.Profile.Host = host
	command.Profile.Port = port
	if err := validateRdpProfile(command.Profile); err != nil {
		c.emit(rdpEvent{Type: "error", RequestID: command.RequestID, SessionID: command.SessionID, LifecycleID: command.LifecycleID, Message: err.Error()})
		return
	}
	if command.Profile.UseExternalClient {
		tunnelEnabled := command.Profile.TunnelEnabled != nil && *command.Profile.TunnelEnabled
		if command.Profile.TunnelEnabled == nil && command.Profile.TunnelConfigID != "" {
			tunnelEnabled = true
		}
		capability := evaluateRdpSystemClientCapability(command.Profile, tunnelEnabled, runtime.GOOS, systemRdpClientExecutableForController)
		if !capability.Supported {
			c.emit(rdpEvent{Type: "error", RequestID: command.RequestID, SessionID: command.SessionID, Message: capability.Reason})
			return
		}
	}
	if command.Bounds.Width == 0 || command.Bounds.Height == 0 {
		// The first surface measurement can arrive after the start request. A one-pixel seed keeps
		// the native host alive until the renderer sends its first real resize.
		command.Bounds = rdpBounds{Width: 1, Height: 1}
	}
	if !command.Bounds.valid() && !(command.Bounds.Width == 1 && command.Bounds.Height == 1) {
		c.emit(rdpEvent{Type: "error", RequestID: command.RequestID, SessionID: command.SessionID, LifecycleID: command.LifecycleID, Message: "RDP surface bounds are invalid"})
		return
	}

	c.mu.Lock()
	existing := c.processes[command.SessionID]
	if existing != nil && !existing.terminal {
		c.mu.Unlock()
		c.emit(rdpEvent{Type: "error", RequestID: command.RequestID, SessionID: command.SessionID, LifecycleID: command.LifecycleID, Message: "RDP session is already running"})
		return
	}
	if existing != nil {
		// A native ActiveX host exits after a terminal disconnect/fatal error. Replace the old
		// process immediately so Retry is not lost in the small interval before Wait returns.
		delete(c.processes, command.SessionID)
	}
	c.mu.Unlock()
	if existing != nil {
		existing.stopOnce.Do(func() { stopRdpProcess(existing) })
	}
	// Establish only after every validation/duplicate-session return above. From this point the
	// selected launcher owns command.tunnel/forwarder and closes them on every failure path.
	if err := c.routeRdpThroughTunnel(&command, host, port); err != nil {
		c.emit(rdpEvent{Type: "error", RequestID: command.RequestID, SessionID: command.SessionID, LifecycleID: command.LifecycleID, Message: err.Error()})
		return
	}

	if runtime.GOOS == "windows" && command.Profile.UseExternalClient {
		c.startExternalRdp(command)
		return
	}
	if runtime.GOOS == "windows" {
		c.startNative(command, validateNativeRdpCrashPolicy)
		return
	}
	c.startFreeRdp(command)
}

func refreshSavedSystemRdpProfile(
	profile rdpProfile,
	resolve func(string) (rdpProfile, rdpSystemClientCapability, error),
) (rdpProfile, error) {
	if !profile.UseExternalClient || strings.TrimSpace(profile.NodeID) == "" {
		return profile, nil
	}
	resolved, capability, err := resolve(profile.NodeID)
	if err != nil {
		return rdpProfile{}, err
	}
	if !capability.Supported {
		return rdpProfile{}, errors.New(capability.Reason)
	}
	// Never trust a profile snapshot that crossed the Electron boundary for a saved system-client
	// launch. The controller owns the final database read and strips credentials defensively.
	resolved.UseExternalClient = true
	resolved.Username = ""
	resolved.Domain = ""
	resolved.Password = ""
	resolved.GatewayUsername = ""
	resolved.GatewayPassword = ""
	return resolved, nil
}

func (c *rdpController) routeRdpThroughTunnel(command *rdpCommand, host string, port int) error {
	if command.Profile.TunnelEnabled != nil && !*command.Profile.TunnelEnabled {
		return nil
	}
	tunnelID := normalizeTunnelID(command.Profile.TunnelConfigID)
	if command.Profile.TunnelConfigID != "" && tunnelID == "" {
		return errors.New("RDP tunnel configuration is invalid")
	}
	enabled := tunnelID != ""
	nodeID := strings.TrimSpace(command.Profile.NodeID)
	// Electron's tunnel broker hands an already-resolved saved route to this supervisor with
	// both identifiers plus its loopback SOCKS endpoint. Without that handoff, the tunnel ID is
	// still an unauthorized override of the saved connection.
	if nodeID != "" && tunnelID != "" && command.Profile.SocksEndpoint == "" {
		return errors.New("RDP tunnel configuration cannot override a saved connection")
	}
	if nodeID != "" && tunnelID == "" {
		var err error
		tunnelID, enabled, err = resolveNodeTunnel(c.databasePath, nodeID)
		if err != nil {
			return err
		}
	}
	if !enabled {
		if nodeID == "" && command.Profile.TunnelEnabled != nil && *command.Profile.TunnelEnabled {
			return errors.New("RDP connection enables a VPN tunnel but no tunnel is configured")
		}
		return nil
	}
	if tunnelID == "" {
		return errors.New("RDP connection enables a VPN tunnel but no tunnel is configured")
	}
	if command.Profile.SocksEndpoint != "" && !isLoopbackSocksEndpoint(command.Profile.SocksEndpoint) {
		return errors.New("RDP VPN proxy endpoint is invalid")
	}
	if command.Profile.UseExternalClient {
		return errors.New("RDP external client cannot be used with a VPN tunnel")
	}
	if command.Profile.GatewayHostname != "" && command.Profile.GatewayUsageMethod != 0 {
		return errors.New("RDP Gateway cannot be used with a VPN tunnel")
	}
	if command.Profile.ServerAuthentication != nil && *command.Profile.ServerAuthentication == 1 {
		return errors.New("strict RDP server authentication cannot be used with a VPN tunnel")
	}
	var runtime *tunnelRuntime
	var forwarder *tunnelForwarder
	var err error
	if command.Profile.SocksEndpoint != "" {
		forwarder, err = startSocksForwarder(
			command.Profile.SocksEndpoint, net.JoinHostPort(host, strconv.Itoa(port)),
		)
	} else {
		ctx, cancel := context.WithTimeout(context.Background(), tunnelStartTimeout)
		defer cancel()
		runtime, err = startTunnelRuntime(ctx, c.databasePath, tunnelID)
		if err == nil {
			forwarder, err = startTunnelForwarder(runtime, net.JoinHostPort(host, strconv.Itoa(port)))
		}
	}
	if err != nil {
		if runtime != nil {
			runtime.close()
		}
		return err
	}
	command.tunnel = runtime
	command.forwarder = forwarder
	command.Profile.Host, command.Profile.Port = forwarder.address()
	return nil
}

func resolveNodeTunnel(databasePath, nodeID string) (string, bool, error) {
	database, err := openDatabase(databasePath, true)
	if err != nil {
		return "", false, err
	}
	if database == nil {
		return "", false, errors.New("RDP connection was not found")
	}
	defer database.Close()
	columns, err := tableColumns(database, "Nodes")
	if err != nil {
		return "", false, err
	}
	if _, ok := columns["TunnelEnabled"]; !ok {
		return "", false, nil
	}
	column := func(name string) string {
		if _, ok := columns[name]; ok {
			return name
		}
		return "NULL"
	}
	current := normalizeID(nodeID)
	seen := map[string]struct{}{}
	resolved := false
	enabled := false
	tunnelID := ""
	leaf := true
	for current != "" {
		if _, duplicate := seen[current]; duplicate {
			return "", false, errors.New("RDP connection tree contains a cycle")
		}
		seen[current] = struct{}{}
		var parent, config sql.NullString
		var enabledValue sql.NullInt64
		err := database.QueryRow("SELECT "+column("ParentId")+", "+column("TunnelEnabled")+", "+column("TunnelConfigId")+" FROM Nodes WHERE lower(Id) = lower(?);", current).Scan(&parent, &enabledValue, &config)
		if errors.Is(err, sql.ErrNoRows) {
			if leaf {
				return "", false, errors.New("RDP connection was not found")
			}
			break
		}
		if err != nil {
			return "", false, errors.New("could not resolve RDP VPN tunnel")
		}
		if !resolved && enabledValue.Valid {
			resolved = true
			enabled = enabledValue.Int64 != 0
		}
		if tunnelID == "" && config.Valid {
			tunnelID = normalizeTunnelID(config.String)
		}
		if !parent.Valid {
			break
		}
		current = normalizeID(parent.String)
		leaf = false
	}
	return tunnelID, resolved && enabled, nil
}

// resolveNodeDisplayName walks the node tree from nodeID upward and returns the first non-empty
// Name. It is only used for the "ask whether to use the tunnel" dialog, so any failure falls
// back to a neutral label.
func resolveNodeDisplayName(databasePath, nodeID string) string {
	database, err := openDatabase(databasePath, true)
	if err != nil || database == nil {
		return "the target"
	}
	defer database.Close()
	columns, err := tableColumns(database, "Nodes")
	if err != nil || len(columns) == 0 {
		return "the target"
	}
	column := func(name string) string {
		if _, ok := columns[name]; ok {
			return name
		}
		return "NULL"
	}
	current := normalizeID(nodeID)
	seen := map[string]struct{}{}
	leaf := true
	for current != "" {
		if _, duplicate := seen[current]; duplicate {
			return "the target"
		}
		seen[current] = struct{}{}
		var parent, name sql.NullString
		err := database.QueryRow(
			"SELECT "+column("ParentId")+", "+column("Name")+" FROM Nodes WHERE lower(Id) = lower(?);",
			current,
		).Scan(&parent, &name)
		if errors.Is(err, sql.ErrNoRows) {
			if leaf {
				return "the target"
			}
			break
		}
		if err != nil {
			return "the target"
		}
		if name.Valid && strings.TrimSpace(name.String) != "" {
			return strings.TrimSpace(name.String)
		}
		if !parent.Valid {
			break
		}
		current = normalizeID(parent.String)
		leaf = false
	}
	return "the target"
}

// tunnelConfigName returns the human-readable name of a tunnel configuration, falling back to a
// neutral label when the row cannot be read.
func tunnelConfigName(databasePath, id string) string {
	if id == "" {
		return "the configured VPN tunnel"
	}
	database, err := openDatabase(databasePath, true)
	if err != nil || database == nil {
		return "the configured VPN tunnel"
	}
	defer database.Close()
	var name sql.NullString
	if err := database.QueryRow(
		"SELECT Name FROM TunnelConfigs WHERE lower(Id) = lower(?);",
		id,
	).Scan(&name); err != nil || !name.Valid || strings.TrimSpace(name.String) == "" {
		return "the configured VPN tunnel"
	}
	return strings.TrimSpace(name.String)
}

func (c *rdpController) startNative(command rdpCommand, validateCrashPolicy func(int) error) {
	handoff := false
	defer func() {
		if !handoff {
			command.forwarder.close()
			command.tunnel.close()
		}
	}()
	hostPath := c.nativeHostPath
	if hostPath == "" {
		hostPath = bundledSibling("wormhole-rdp-host-" + architectureName() + executableSuffix())
	}
	if hostPath == "" {
		c.emit(rdpEvent{Type: "error", RequestID: command.RequestID, SessionID: command.SessionID, LifecycleID: command.LifecycleID, Backend: "activex", Message: "the embedded Remote Desktop component is missing"})
		return
	}

	cmd := exec.Command(hostPath)
	cmd.Env = rdpChildEnvironment(os.Environ())
	process, err := cmd.StdinPipe()
	if err != nil {
		c.emit(rdpEvent{Type: "error", RequestID: command.RequestID, SessionID: command.SessionID, LifecycleID: command.LifecycleID, Backend: "activex", Message: "could not open the embedded Remote Desktop component"})
		return
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		_ = process.Close()
		c.emit(rdpEvent{Type: "error", RequestID: command.RequestID, SessionID: command.SessionID, LifecycleID: command.LifecycleID, Backend: "activex", Message: "could not attach the embedded Remote Desktop component"})
		return
	}
	cmd.Stderr = io.Discard
	if err := startOwnedHelper(cmd); err != nil {
		_ = process.Close()
		_ = stdout.Close()
		c.emit(rdpEvent{Type: "error", RequestID: command.RequestID, SessionID: command.SessionID, LifecycleID: command.LifecycleID, Backend: "activex", Message: "could not start the embedded Remote Desktop component"})
		return
	}
	if command.requireContentProtection && validateCrashPolicy(cmd.Process.Pid) != nil {
		_ = cmd.Process.Kill()
		_ = process.Close()
		_ = stdout.Close()
		_ = cmd.Wait()
		c.emit(rdpEvent{Type: "error", RequestID: command.RequestID, SessionID: command.SessionID, LifecycleID: command.LifecycleID, Backend: "activex", Message: "native RDP crash capture could not be disabled"})
		return
	}

	running := &rdpProcess{
		sessionID: command.SessionID, lifecycleID: command.LifecycleID, backend: "activex", process: cmd, stdin: process,
		startRequestID: command.RequestID, nativeEventsDone: make(chan struct{}), nativeExitDone: make(chan struct{}),
		lifecycleGeneration: command.LifecycleGeneration, tunnel: command.tunnel, forwarder: command.forwarder,
	}
	credentials := command.credentials
	if credentials == nil {
		credentials = legacyRdpNativeHandoff(&command.Profile)
	}
	command.NativeCredentialBridge = credentials != nil && (credentials.primaryProvided || credentials.gatewayProvided)
	command.Profile.CredentialsProvided = credentials != nil && credentials.primaryProvided
	if command.NativeCredentialBridge {
		running.nativeHandoff = credentials
		running.nativeHandoff.start(15*time.Second, func() {
			if cmd.Process != nil {
				_ = cmd.Process.Kill()
			}
		})
	}
	c.mu.Lock()
	c.processes[command.SessionID] = running
	c.mu.Unlock()
	handoff = true
	if command.requireContentProtection {
		// An older adapter rejects this opcode before opening an unprotected
		// surface. An optional field on ordinary start could be ignored.
		command.Op = "startProtected"
	}
	if err := running.write(command); err != nil {
		c.mu.Lock()
		if current, ok := c.processes[command.SessionID]; ok && current == running {
			delete(c.processes, command.SessionID)
		}
		c.mu.Unlock()
		stopRdpProcess(running)
		_ = stdout.Close()
		_ = cmd.Wait()
		c.emit(rdpEvent{Type: "error", RequestID: command.RequestID, SessionID: command.SessionID, LifecycleID: command.LifecycleID, Backend: "activex", Message: "could not initialize the embedded Remote Desktop component"})
		return
	}
	go c.readNativeEvents(running, stdout)
	c.supervise(running)
}

func (c *rdpController) startExternalRdp(command rdpCommand) {
	defer func() {
		command.forwarder.close()
		command.tunnel.close()
	}()
	// mstsc has no supported secret-bearing command-line contract. Deliberately pass only the
	// target; Windows credential roaming or the native prompt owns authentication for this mode.
	executable, err := systemRdpClientExecutableForController()
	if err != nil {
		c.emit(rdpEvent{Type: "error", RequestID: command.RequestID, SessionID: command.SessionID, Backend: "activex", Message: "the system Remote Desktop client is unavailable"})
		return
	}
	args := buildSystemRdpInvocation(command.Profile)
	cmd := newExternalRdpCommand(executable, args...)
	cmd.Env = rdpChildEnvironment(os.Environ())
	cmd.Stdin = nil
	cmd.Stdout = io.Discard
	cmd.Stderr = io.Discard
	if err := cmd.Start(); err != nil {
		c.emit(rdpEvent{Type: "error", RequestID: command.RequestID, SessionID: command.SessionID, LifecycleID: command.LifecycleID, Backend: "activex", Message: "could not start the system Remote Desktop client"})
		return
	}
	running := &rdpProcess{sessionID: command.SessionID, lifecycleID: command.LifecycleID, backend: "activex", process: cmd, external: true, lifecycleGeneration: command.LifecycleGeneration}
	c.mu.Lock()
	c.processes[command.SessionID] = running
	c.mu.Unlock()
	c.emit(rdpEvent{Type: "started", RequestID: command.RequestID, SessionID: command.SessionID, LifecycleID: command.LifecycleID, Backend: "activex", External: true, LifecycleGeneration: command.LifecycleGeneration})
	c.emit(rdpEvent{Type: "connected", SessionID: command.SessionID, LifecycleID: command.LifecycleID, Backend: "activex", External: true, LifecycleGeneration: command.LifecycleGeneration})
	c.supervise(running)
}

func buildSystemRdpInvocation(profile rdpProfile) []string {
	return []string{"/v:" + formatRdpTarget(profile.Host, profile.Port)}
}

func (c *rdpController) readNativeEvents(process *rdpProcess, stdout io.ReadCloser) {
	defer stdout.Close()
	defer close(process.nativeEventsDone)
	scanner := bufio.NewScanner(stdout)
	scanner.Buffer(make([]byte, 8*1024), 64*1024)
	var reportInvalidEvent sync.Once
	for scanner.Scan() {
		var nativeEvent rdpNativeEvent
		if err := json.Unmarshal(scanner.Bytes(), &nativeEvent); err != nil {
			reportInvalidEvent.Do(func() { logOperationFailure("decode RDP helper event", err) })
			continue
		}
		event := nativeEvent.rdpEvent
		if event.Type == "nativeControl" {
			apply := c.nativeCredentialApply
			if apply == nil {
				apply = applyNativeRdpCredentials
			}
			valid := runningNativeControl(process, event, apply)
			clear(event.NativeControl)
			if !valid {
				stopRdpProcess(process)
				return
			}
			continue
		}
		// An adapter cannot announce successful initialization before its local
		// credential capability has been consumed, or leak that capability.
		if len(event.NativeControl) != 0 || !process.nativeHandoff.applied() {
			stopRdpProcess(process)
			return
		}
		classifyNativeRdpEvent(&event, nativeEvent.ExtendedDisconnectReason)
		event.SessionID = process.sessionID
		event.LifecycleID = process.lifecycleID
		event.Backend = process.backend
		event.External = process.external
		event.LifecycleGeneration = process.lifecycleGeneration
		process.recordStartResponse(event)
		if !c.shouldForwardProcessEvent(process, event) {
			continue
		}
		if !c.finalizeRequestedRdpDisconnect(process, event) {
			continue
		}
		if isRdpTerminalLifecycleEvent(event) {
			if !c.markProcessTerminal(process) {
				continue
			}
			if event.Type == "disconnected" {
				logInfo("RDP native disconnect (reason=%d, extended=%d)", nativeEvent.Code, nativeEvent.ExtendedDisconnectReason)
			}
			scheduleRdpTerminalCleanup(process, rdpTerminalExitGrace)
		}
		// The helper may include a request id for command acknowledgements, but it must never
		// echo profile or password fields across this boundary.
		c.emit(event)
	}
	if err := scanner.Err(); err != nil {
		logOperationFailure("read RDP helper stream", err)
	}
}

func runningNativeControl(process *rdpProcess, event rdpEvent, apply rdpNativeApply) bool {
	if process.nativeHandoff == nil || event.RequestID != process.startRequestID || len(event.NativeControl) == 0 {
		return false
	}
	if err := process.nativeHandoff.consume(event.NativeControl, apply); err != nil {
		return false
	}
	return process.write(rdpCommand{Op: "connect", RequestID: process.startRequestID, SessionID: process.sessionID, LifecycleID: process.lifecycleID}) == nil
}

func isRdpTerminalLifecycleEvent(event rdpEvent) bool {
	return event.RequestID == "" && (event.Type == "disconnected" || event.Type == "fatalError" || event.Type == "error")
}

func scheduleRdpTerminalCleanup(process *rdpProcess, grace time.Duration) {
	go func() {
		timer := time.NewTimer(grace)
		defer timer.Stop()
		select {
		case <-process.nativeExitDone:
		case <-timer.C:
			// Close the retired helper even if ActiveX teardown stalls on its STA. Only
			// this process is affected; a replacement session may already have started.
			process.stopOnce.Do(func() { stopRdpProcess(process) })
		}
	}()
}

func (process *rdpProcess) recordStartResponse(event rdpEvent) {
	if event.RequestID == "" || event.RequestID != process.startRequestID {
		return
	}
	process.startResponseMu.Lock()
	process.startResponded = true
	process.startResponseMu.Unlock()
}

func (process *rdpProcess) unansweredStartRequestID() string {
	process.startResponseMu.Lock()
	defer process.startResponseMu.Unlock()
	if process.startResponded {
		return ""
	}
	return process.startRequestID
}

func (c *rdpController) finalizeRequestedRdpDisconnect(process *rdpProcess, event rdpEvent) bool {
	if event.RequestID == "" || (event.Type != "ack" && event.Type != "error") {
		return true
	}
	c.mu.Lock()
	disconnectRequested := process.disconnectRequested
	c.mu.Unlock()
	if !disconnectRequested {
		return true
	}
	if !process.isDisconnectRequest(event.RequestID) {
		return true
	}
	return c.completeRequestedRdpDisconnect(process, event.RequestID)
}

func (process *rdpProcess) beginDisconnect(requestID string) bool {
	process.disconnectMu.Lock()
	defer process.disconnectMu.Unlock()
	if process.disconnectRequestID != "" {
		return false
	}
	process.disconnectRequestID = requestID
	return true
}

func (process *rdpProcess) claimDisconnect(requestID string) bool {
	process.disconnectMu.Lock()
	defer process.disconnectMu.Unlock()
	if process.disconnectSettled || process.disconnectRequestID != requestID {
		return false
	}
	process.disconnectSettled = true
	return true
}

func (process *rdpProcess) isDisconnectRequest(requestID string) bool {
	process.disconnectMu.Lock()
	defer process.disconnectMu.Unlock()
	return process.disconnectRequestID == requestID
}

func (c *rdpController) completeRequestedRdpDisconnect(process *rdpProcess, requestID string) bool {
	if !process.claimDisconnect(requestID) {
		return false
	}
	process.stopOnce.Do(func() {
		stopRdpProcess(process)
	})
	return true
}

func (c *rdpController) scheduleRequestedRdpDisconnectFallback(process *rdpProcess, requestID string) {
	go func() {
		timer := time.NewTimer(rdpDisconnectGrace)
		defer timer.Stop()
		<-timer.C
		if !c.completeRequestedRdpDisconnect(process, requestID) {
			return
		}
		c.emit(rdpEvent{
			Type: "ack", RequestID: requestID, SessionID: process.sessionID,
			LifecycleID: process.lifecycleID, Backend: process.backend,
			LifecycleGeneration: process.lifecycleGeneration,
		})
	}()
}

func classifyNativeRdpEvent(event *rdpEvent, extendedDisconnectReason int) {
	event.CredentialFailure = event.Type == "logonError" && isWindowsRdpCredentialFailure(event.Code)
	if event.Type != "disconnected" {
		return
	}
	// ActiveX disconnect reasons are not process exit codes. Windows uses 1/2/3 for
	// normal disconnects, and an explicit server logoff can accompany a generic error.
	// https://learn.microsoft.com/windows/win32/termserv/extendeddisconnectreasoncode
	switch extendedDisconnectReason {
	case 1, 2, 11, 12: // Application/user disconnect or logoff.
	case 0:
		if event.Code < 0 || event.Code > 3 {
			return
		}
	default:
		// An extended server error must still fail when the primary reason is NoInfo.
		if event.Code == 0 {
			event.Code = -1
		}
		return
	}
	event.Code = 0
	event.Message = ""
}

func isWindowsRdpCredentialFailure(code int) bool {
	switch code {
	case -1, // ERROR_CODE_ACCESS_DENIED
		0,           // LOGON_FAILED_BAD_PASSWORD
		1,           // LOGON_FAILED_UPDATE_PASSWORD
		2,           // LOGON_FAILED_OTHER
		-1073741714, // STATUS_ACCOUNT_RESTRICTION
		-1073741715, // STATUS_LOGON_FAILURE
		-1073741276: // STATUS_PASSWORD_MUST_CHANGE
		return true
	default:
		return false
	}
}

func (c *rdpController) startFreeRdp(command rdpCommand) {
	if runtime.GOOS == "darwin" {
		c.startFramebufferRdp(command)
		return
	}
	handoff := false
	defer func() {
		if !handoff {
			command.forwarder.close()
			command.tunnel.close()
		}
	}()
	client, err := locateFreeRdp(c.freerdpPath)
	if err != nil {
		c.emit(rdpEvent{Type: "error", RequestID: command.RequestID, SessionID: command.SessionID, LifecycleID: command.LifecycleID, Backend: "freerdp", Message: err.Error()})
		return
	}
	args, input, err := buildFreeRdpInvocation(command)
	if err != nil {
		c.emit(rdpEvent{Type: "error", RequestID: command.RequestID, SessionID: command.SessionID, LifecycleID: command.LifecycleID, Backend: "freerdp", Message: err.Error()})
		return
	}

	cmd := exec.Command(client, args...)
	cmd.Env = rdpChildEnvironment(os.Environ())
	cmd.Stdin = strings.NewReader(input)
	cmd.Stdout = io.Discard
	cmd.Stderr = io.Discard
	if err := cmd.Start(); err != nil {
		c.emit(rdpEvent{Type: "error", RequestID: command.RequestID, SessionID: command.SessionID, LifecycleID: command.LifecycleID, Backend: "freerdp", Message: "could not start the system Remote Desktop client"})
		return
	}
	running := &rdpProcess{sessionID: command.SessionID, lifecycleID: command.LifecycleID, backend: "freerdp", process: cmd, lifecycleGeneration: command.LifecycleGeneration, tunnel: command.tunnel, forwarder: command.forwarder}
	c.mu.Lock()
	c.processes[command.SessionID] = running
	c.mu.Unlock()
	handoff = true
	c.emit(rdpEvent{Type: "started", RequestID: command.RequestID, SessionID: command.SessionID, LifecycleID: command.LifecycleID, Backend: "freerdp", LifecycleGeneration: command.LifecycleGeneration})
	// FreeRDP's X11/SDL clients do not expose a stable machine-readable connected event across
	// versions. Treat successful process launch as surface readiness; a non-zero exit still turns
	// the session into a failure, while a normal exit becomes a clean disconnect.
	c.emit(rdpEvent{Type: "connected", SessionID: command.SessionID, LifecycleID: command.LifecycleID, Backend: "freerdp", LifecycleGeneration: command.LifecycleGeneration})
	c.supervise(running)
}

func (c *rdpController) emit(event rdpEvent) {
	event.NativeControl = nil
	if c.output != nil {
		c.output(event)
	} else {
		writeRdpEvent(event)
	}
}
func (c *rdpController) supervise(process *rdpProcess) {
	c.workers.Add(1)
	go func() { defer c.workers.Done(); c.waitForExit(process) }()
}

func (c *rdpController) waitForExit(process *rdpProcess) {
	err := process.process.Wait()
	if process.nativeExitDone != nil {
		close(process.nativeExitDone)
	}
	if process.nativeEventsDone != nil {
		<-process.nativeEventsDone
	}
	c.mu.Lock()
	wasCurrent := false
	disconnectRequested := process.disconnectRequested
	terminal := process.terminal
	if current, ok := c.processes[process.sessionID]; ok && current == process {
		delete(c.processes, process.sessionID)
		wasCurrent = true
	}
	c.mu.Unlock()
	if process.stdin != nil {
		_ = process.stdin.Close()
	}
	process.nativeHandoff.close()
	process.forwarder.close()
	process.tunnel.close()
	if !wasCurrent || (terminal && !disconnectRequested) {
		// The native terminal event already reported the reason. A later process exit
		// (including a forced cleanup) must not overwrite it or a fast replacement.
		return
	}
	unansweredStart := process.unansweredStartRequestID()
	if unansweredStart != "" && !disconnectRequested {
		c.emit(rdpEvent{
			Type: "error", RequestID: unansweredStart, SessionID: process.sessionID,
			Backend: process.backend, Message: "the Remote Desktop component stopped before initialization completed",
			LifecycleID: process.lifecycleID, LifecycleGeneration: process.lifecycleGeneration,
		})
	}
	code := rdpProcessExitCode(err, disconnectRequested)
	if unansweredStart != "" && !disconnectRequested && code == 0 {
		code = -1
	}
	c.emit(rdpEvent{Type: "exited", SessionID: process.sessionID, LifecycleID: process.lifecycleID, Backend: process.backend, Code: code, External: process.external, LifecycleGeneration: process.lifecycleGeneration})
}

func (c *rdpController) shouldForwardProcessEvent(process *rdpProcess, event rdpEvent) bool {
	if event.RequestID != "" {
		return true
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	current := c.processes[process.sessionID]
	return current == process && !process.terminal && !process.disconnectRequested
}

func rdpProcessExitCode(err error, disconnectRequested bool) int {
	if err == nil || disconnectRequested {
		return 0
	}
	var exitError *exec.ExitError
	if errors.As(err, &exitError) {
		return exitError.ExitCode()
	}
	return -1
}

func (c *rdpController) forward(command rdpCommand) {
	c.mu.Lock()
	process := c.processes[command.SessionID]
	terminal := process != nil && process.terminal
	c.mu.Unlock()
	if process == nil || terminal {
		if isRdpNoopWithoutProcess(command.Op) {
			c.emit(rdpEvent{Type: "ack", RequestID: command.RequestID, SessionID: command.SessionID, LifecycleID: command.LifecycleID})
			return
		}
		c.emit(rdpEvent{Type: "error", RequestID: command.RequestID, SessionID: command.SessionID, LifecycleID: command.LifecycleID, Message: "RDP session is not running"})
		return
	}
	if command.LifecycleID != "" && process.lifecycleID != "" && command.LifecycleID != process.lifecycleID {
		c.emit(rdpEvent{Type: "error", RequestID: command.RequestID, SessionID: command.SessionID, LifecycleID: command.LifecycleID, Message: "RDP session was superseded"})
		return
	}
	if process.external {
		if command.Op == "disconnect" {
			c.markProcessDisconnectRequested(process)
			c.stop(command.SessionID)
		}
		c.emit(rdpEvent{Type: "ack", RequestID: command.RequestID, SessionID: command.SessionID, LifecycleID: command.LifecycleID, Backend: process.backend})
		return
	}
	if process.backend == "freerdp" {
		if command.Op == "disconnect" {
			c.markProcessDisconnectRequested(process)
			c.stop(command.SessionID)
		} else if process.framebuffer {
			if err := process.writeFramebuffer(command); err != nil {
				c.emit(rdpEvent{Type: "error", RequestID: command.RequestID, SessionID: command.SessionID, LifecycleID: command.LifecycleID, Backend: process.backend, Message: "could not update the embedded RDP surface"})
				return
			}
		}
		c.emit(rdpEvent{Type: "ack", RequestID: command.RequestID, SessionID: command.SessionID, LifecycleID: command.LifecycleID, Backend: process.backend})
		return
	}
	if command.Op == "disconnect" {
		// Allow an immediate Retry to replace this process while the native helper performs its
		// orderly STA teardown and before waitForExit observes the closed pipe.
		c.markProcessDisconnectRequested(process)
		if !process.beginDisconnect(command.RequestID) {
			c.emit(rdpEvent{Type: "error", RequestID: command.RequestID, SessionID: command.SessionID, Backend: process.backend, Message: "RDP disconnect is already in progress"})
			return
		}
	}
	if err := process.write(command); err != nil {
		if command.Op == "disconnect" {
			c.completeRequestedRdpDisconnect(process, command.RequestID)
			c.emit(rdpEvent{Type: "ack", RequestID: command.RequestID, SessionID: command.SessionID, LifecycleID: command.LifecycleID, Backend: process.backend})
			return
		}
		c.emit(rdpEvent{Type: "error", RequestID: command.RequestID, SessionID: command.SessionID, LifecycleID: command.LifecycleID, Backend: process.backend, Message: "the Remote Desktop component is not responding"})
		return
	}
	if process.backend == "activex" {
		// The native helper acknowledges after the STA command has completed. Do not synthesize a
		// second acknowledgement here; duplicate request IDs can otherwise race the real helper
		// response across the Go/Electron boundary.
		if command.Op == "disconnect" {
			c.scheduleRequestedRdpDisconnectFallback(process, command.RequestID)
		}
		return
	}
	c.emit(rdpEvent{Type: "ack", RequestID: command.RequestID, SessionID: command.SessionID, LifecycleID: command.LifecycleID, Backend: process.backend})
}

func (c *rdpController) markProcessTerminal(process *rdpProcess) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.processes[process.sessionID] != process || process.terminal {
		return false
	}
	process.terminal = true
	return true
}

func (c *rdpController) markProcessDisconnectRequested(process *rdpProcess) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if current, ok := c.processes[process.sessionID]; ok && current == process {
		process.terminal = true
		process.disconnectRequested = true
	}
}

func (c *rdpController) stop(sessionID string) {
	c.mu.Lock()
	process := c.processes[sessionID]
	c.mu.Unlock()
	if process == nil {
		return
	}
	process.stopOnce.Do(func() {
		stopRdpProcess(process)
	})
}

func stopRdpProcess(process *rdpProcess) {
	if process.stdin != nil {
		_ = process.stdin.Close()
	}
	if process.process != nil && process.process.Process != nil {
		_ = process.process.Process.Kill()
	}
	process.nativeHandoff.close()
	process.forwarder.close()
	process.tunnel.close()
}

func (c *rdpController) closeAll() {
	c.mu.Lock()
	ids := make([]string, 0, len(c.processes))
	for id := range c.processes {
		ids = append(ids, id)
	}
	c.mu.Unlock()
	for _, id := range ids {
		c.stop(id)
	}
}

func (p *rdpProcess) write(command rdpCommand) error {
	p.stdinMu.Lock()
	defer p.stdinMu.Unlock()
	if p.stdin == nil {
		return errors.New("RDP host stdin is closed")
	}
	// Native adapters receive metadata only, even for unexpected command paths.
	command.Profile.Password = ""
	command.Profile.GatewayPassword = ""
	data, err := json.Marshal(command)
	if err != nil {
		return err
	}
	data = append(data, '\n')
	_, err = p.stdin.Write(data)
	return err
}

func writeRdpEvent(event rdpEvent) {
	event.NativeControl = nil // native COM capabilities never cross back to Electron
	switch event.Type {
	case "error", "logonError", "fatalError":
		logError("RDP %s (backend=%s, code=%d, credentialFailure=%t)",
			event.Type, event.Backend, event.Code, event.CredentialFailure)
	case "disconnected", "exited":
		if event.Code != 0 {
			logError("RDP connection %s with an error (backend=%s, code=%d)", event.Type, event.Backend, event.Code)
		}
	}
	rdpOutputMu.Lock()
	defer rdpOutputMu.Unlock()
	if err := json.NewEncoder(os.Stdout).Encode(event); err != nil {
		reportRdpWriteFailure.Do(func() { logOperationFailure("write RDP stream", err) })
	}
}

var reportRdpWriteFailure sync.Once

func rdpRequestMetadata(data []byte) (string, string) {
	var envelope struct {
		RequestID string `json:"requestId"`
		SessionID string `json:"sessionId"`
	}
	if err := json.Unmarshal(data, &envelope); err != nil {
		return "", ""
	}
	return envelope.RequestID, envelope.SessionID
}

func locateFreeRdp(explicit string) (string, error) {
	if explicit != "" {
		if path, err := exec.LookPath(explicit); err == nil {
			return path, nil
		}
		if info, err := os.Stat(explicit); err == nil && !info.IsDir() {
			return explicit, nil
		}
		return "", errors.New("configured Remote Desktop client was not found")
	}
	executable, _ := os.Executable()
	for _, candidate := range freeRdpCandidatesForExecutable(runtime.GOOS, executable) {
		if path, err := exec.LookPath(candidate); err == nil {
			return path, nil
		}
	}
	return "", errors.New("no compatible Remote Desktop client is installed; install a supported system client and try again")
}

func freeRdpCandidatesForExecutable(goos, executable string) []string {
	candidates := freeRdpCandidatesForOS(goos)
	if goos == "darwin" && executable != "" {
		// The Go backend and the FreeRDP directory are siblings in Contents/Resources
		// (or dist-electron in development). Finder's PATH does not affect discovery.
		bundled := filepath.Join(filepath.Dir(executable), "freerdp", "sdl-freerdp")
		return append([]string{bundled}, candidates...)
	}
	return candidates
}

func freeRdpCandidatesForOS(goos string) []string {
	if goos == "darwin" {
		return []string{
			"sdl-freerdp",
			"sdl-freerdp3",
			"xfreerdp",
			"xfreerdp3",
			"/opt/homebrew/bin/sdl-freerdp",
			"/opt/homebrew/bin/sdl-freerdp3",
			"/opt/homebrew/bin/xfreerdp",
			"/opt/homebrew/bin/xfreerdp3",
			"/usr/local/bin/sdl-freerdp",
			"/usr/local/bin/sdl-freerdp3",
			"/usr/local/bin/xfreerdp",
			"/usr/local/bin/xfreerdp3",
		}
	}
	return []string{"xfreerdp", "xfreerdp3"}
}

func isRdpNoopWithoutProcess(operation string) bool {
	return operation == "resize" || operation == "hide" || operation == "disconnect"
}

func buildFreeRdpArguments(command rdpCommand) ([]string, error) {
	profile := command.Profile
	host, port, err := normalizeRdpTarget(profile.Host, profile.Port)
	if err != nil {
		return nil, err
	}
	args := []string{"/v:" + formatRdpTarget(host, port)}
	width, height := freeRdpSize(profile, command.Bounds)
	args = append(args, "/w:"+strconv.Itoa(width), "/h:"+strconv.Itoa(height))
	if profile.ColorDepth == 15 {
		profile.ColorDepth = 16
	}
	if profile.ColorDepth == 16 || profile.ColorDepth == 24 || profile.ColorDepth == 32 {
		args = append(args, "/bpp:"+strconv.Itoa(profile.ColorDepth))
	}
	if profile.Username != "" {
		args = append(args, "/u:"+profile.Username)
	}
	if profile.Domain != "" {
		args = append(args, "/d:"+profile.Domain)
	}
	if profile.Password != "" || (command.credentials != nil && command.credentials.primaryProvided) {
		args = append(args, "/p:"+profile.Password)
	}
	if profile.GatewayHostname != "" && profile.GatewayUsageMethod != 0 {
		args = append(args, "/g:"+profile.GatewayHostname)
		if profile.GatewayUsername != "" {
			args = append(args, "/gu:"+profile.GatewayUsername)
		}
		if profile.GatewayPassword != "" || (command.credentials != nil && command.credentials.gatewayProvided) {
			args = append(args, "/gp:"+profile.GatewayPassword)
		}
	}
	args = append(args, "/audio-mode:"+strconv.Itoa(profile.AudioMode))
	if profile.AudioCaptureMode == 1 {
		args = append(args, "/microphone")
	}
	if profile.UseAllMonitors {
		args = append(args, "/multimon")
	}
	if !profile.FullScreen && isDynamicRdpScreenSize(profile.ScreenSize) {
		// Let the X11/SDL client renegotiate the remote desktop when its parent/window size
		// changes. The initial /w and /h still make the first frame match the measured surface.
		args = append(args, "+dynamic-resolution")
	}
	if profile.AutoReconnect {
		args = append(args, "+auto-reconnect")
	}
	args = appendToggle(args, "clipboard", profile.RedirectClipboard)
	if profile.RedirectPrinters {
		args = append(args, "/printer")
	}
	if profile.RedirectSmartCards {
		args = append(args, "/smartcard")
	}
	if profile.RedirectPorts {
		args = append(args, "/serial")
	}
	if profile.RedirectDevices {
		args = append(args, "/usb:auto")
	}
	args = appendToggle(args, "wallpaper", profile.DesktopBackground)
	args = appendToggle(args, "fonts", profile.FontSmoothing)
	args = appendToggle(args, "aero", profile.DesktopComposition)
	args = appendToggle(args, "window-drag", profile.WindowDrag)
	args = appendToggle(args, "menu-anims", profile.MenuAnimation)
	args = appendToggle(args, "themes", profile.VisualStyles)
	if profile.RedirectDrives != "" {
		if strings.EqualFold(strings.TrimSpace(profile.RedirectDrives), "all") {
			args = append(args, "/drives")
		} else {
			for _, drive := range strings.Split(normalizeRdpDriveList(profile.RedirectDrives), ",") {
				if drive != "" {
					args = append(args, "/drive:"+drive+","+drive+":\\")
				}
			}
		}
	}
	if profile.BitmapCaching {
		args = append(args, "/cache:bitmap:on")
	} else {
		args = append(args, "/cache:bitmap:off")
	}
	args = append(args, "/network:"+freeRdpNetworkName(profile.ConnectionSpeed))
	usesParentWindow := freeRdpUsesParentWindow(runtime.GOOS, command.OwnerWindow)
	if usesParentWindow {
		args = append(args, "/parent-window:"+command.OwnerWindow)
	}
	if profile.FullScreen && !usesParentWindow {
		args = append(args, "/f")
	}
	serverAuthentication := 2
	if profile.ServerAuthentication != nil {
		serverAuthentication = *profile.ServerAuthentication
	}
	if serverAuthentication == 0 {
		// /cert-ignore is supported by both the FreeRDP 2 and 3 command-line clients.
		args = append(args, "/cert-ignore")
	}
	return args, nil
}

func buildFreeRdpInvocation(command rdpCommand) ([]string, string, error) {
	arguments, err := buildFreeRdpArguments(command)
	if err != nil {
		return nil, "", err
	}
	// FreeRDP accepts one complete argument per stdin line. Supplying every argument through this
	// channel keeps connection and Gateway passwords out of the operating-system process list.
	return []string{"/args-from:stdin"}, strings.Join(arguments, "\n") + "\n", nil
}

func rdpChildEnvironment(base []string) []string {
	// RDP helpers need the ordinary desktop environment, but never a Bitwarden session inherited
	// from the process that launched Wormhole. Reuse the case-insensitive Windows-safe scrubber.
	return bitwardenCliMergeEnv(base, nil)
}

func freeRdpNetworkName(speed int) string {
	switch speed {
	case 1:
		return "modem"
	case 2:
		return "broadband-low"
	case 3:
		return "satellite"
	case 4:
		return "broadband-high"
	case 5:
		return "wan"
	case 6:
		return "lan"
	default:
		return "auto"
	}
}

func validateRdpProfile(profile rdpProfile) error {
	settings := workspaceRdpSettings{
		Domain: profile.Domain, ScreenSize: profile.ScreenSize, FullScreen: profile.FullScreen,
		ColorDepth: profile.ColorDepth, UseAllMonitors: profile.UseAllMonitors,
		AudioMode: profile.AudioMode, AudioCaptureMode: profile.AudioCaptureMode,
		KeyboardHookMode: profile.KeyboardHookMode, RedirectClipboard: profile.RedirectClipboard,
		RedirectPrinters: profile.RedirectPrinters, RedirectSmartCards: profile.RedirectSmartCards,
		RedirectPorts: profile.RedirectPorts, RedirectDevices: profile.RedirectDevices,
		RedirectDrives: profile.RedirectDrives, ConnectionSpeed: profile.ConnectionSpeed,
		DesktopBackground: profile.DesktopBackground, FontSmoothing: profile.FontSmoothing,
		DesktopComposition: profile.DesktopComposition, WindowDrag: profile.WindowDrag,
		MenuAnimation: profile.MenuAnimation, VisualStyles: profile.VisualStyles,
		BitmapCaching: profile.BitmapCaching, AutoReconnect: profile.AutoReconnect,
		GatewayUsageMethod: profile.GatewayUsageMethod, GatewayHostname: profile.GatewayHostname,
		GatewayBypassLocal: profile.GatewayBypassLocal, GatewayUseSameCreds: profile.GatewayUseSameCreds,
		UseExternalClient: profile.UseExternalClient,
	}
	if profile.ServerAuthentication == nil {
		settings.ServerAuthentication = 2
	} else {
		settings.ServerAuthentication = *profile.ServerAuthentication
	}
	if _, err := normalizeWorkspaceRdpSettings(&settings); err != nil {
		return err
	}
	if !validRdpText(profile.Username, 513) || !validRdpText(profile.GatewayUsername, 513) ||
		!validRdpText(profile.Password, 4096) || !validRdpText(profile.GatewayPassword, 4096) {
		return errors.New("RDP credential values are invalid")
	}
	return nil
}

func freeRdpUsesParentWindow(goos, ownerWindow string) bool {
	return goos == "linux" && ownerWindow != ""
}

func appendToggle(args []string, name string, enabled bool) []string {
	prefix := "-"
	if enabled {
		prefix = "+"
	}
	return append(args, prefix+name)
}

func freeRdpSize(profile rdpProfile, bounds rdpBounds) (int, int) {
	if !profile.FullScreen && isDynamicRdpScreenSize(profile.ScreenSize) && bounds.Width >= 640 && bounds.Height >= 480 {
		return bounds.Width, bounds.Height
	}
	if size := strings.TrimSpace(profile.ScreenSize); size != "" {
		parts := strings.FieldsFunc(size, func(r rune) bool { return r == 'x' || r == 'X' })
		if len(parts) == 2 {
			width, widthErr := strconv.Atoi(strings.TrimSpace(parts[0]))
			height, heightErr := strconv.Atoi(strings.TrimSpace(parts[1]))
			if widthErr == nil && heightErr == nil && width >= 640 && height >= 480 {
				return width, height
			}
		}
	}
	return 1280, 800
}

func isDynamicRdpScreenSize(screenSize string) bool {
	switch strings.ToLower(strings.TrimSpace(screenSize)) {
	case "", "full connection content", "full screen", "fittowindow":
		return true
	default:
		return false
	}
}

func normalizeRdpTarget(rawHost string, rawPort int) (string, int, error) {
	host := strings.TrimSpace(rawHost)
	if host == "" {
		return "", 0, errors.New("RDP host is empty")
	}
	if !validRdpHostText(host) {
		return "", 0, errors.New("RDP host is invalid")
	}
	port := rawPort
	if port == 0 {
		port = rdpDefaultPort
	}
	if port < 1 || port > 65535 {
		return "", 0, errors.New("RDP port is invalid")
	}
	if strings.HasPrefix(host, "[") {
		close := strings.IndexByte(host, ']')
		if close < 0 || close == 1 {
			return "", 0, errors.New("RDP host is invalid")
		}
		remainder := host[close+1:]
		if remainder != "" {
			if !strings.HasPrefix(remainder, ":") {
				return "", 0, errors.New("RDP host is invalid")
			}
			parsed, err := parseRdpPort(remainder[1:])
			if err != nil {
				return "", 0, err
			}
			if rawPort == 0 {
				port = parsed
			}
		}
		host = host[1:close]
	} else if strings.Count(host, ":") == 1 {
		parts := strings.SplitN(host, ":", 2)
		if parts[0] == "" {
			return "", 0, errors.New("RDP host is invalid")
		}
		parsed, err := parseRdpPort(parts[1])
		if err != nil {
			return "", 0, err
		}
		host = parts[0]
		if rawPort == 0 {
			port = parsed
		}
	} else if strings.Count(host, ":") > 1 && net.ParseIP(host) == nil {
		return "", 0, errors.New("RDP host is invalid")
	}
	if host == "" {
		return "", 0, errors.New("RDP host is invalid")
	}
	return host, port, nil
}

func parseRdpPort(rawPort string) (int, error) {
	port, err := strconv.Atoi(rawPort)
	if err != nil || port < 1 || port > 65535 {
		return 0, errors.New("RDP port is invalid")
	}
	return port, nil
}

func formatRdpTarget(host string, port int) string {
	if strings.Contains(host, ":") && !strings.HasPrefix(host, "[") {
		return "[" + host + "]:" + strconv.Itoa(port)
	}
	return host + ":" + strconv.Itoa(port)
}

func bundledSibling(name string) string {
	executable, err := os.Executable()
	if err != nil {
		return ""
	}
	path := filepath.Join(filepath.Dir(executable), name)
	if info, err := os.Stat(path); err == nil && !info.IsDir() {
		return path
	}
	return ""
}

func architectureName() string {
	if runtime.GOARCH == "arm64" {
		return "arm64"
	}
	return "x64"
}

func executableSuffix() string {
	if runtime.GOOS == "windows" {
		return ".exe"
	}
	return ""
}
