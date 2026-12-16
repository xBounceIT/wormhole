package main

import (
	"bufio"
	"bytes"
	"context"
	"database/sql"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	_ "modernc.org/sqlite"
)

func TestTunnelBrokerSharesSidecarAndReleasesLastLease(t *testing.T) {
	databasePath := filepath.Join(t.TempDir(), "wormhole.db")
	database, err := sql.Open("sqlite", databasePath)
	if err != nil {
		t.Fatal(err)
	}
	_, err = database.Exec(`
CREATE TABLE TunnelConfigs (Id TEXT PRIMARY KEY, Name TEXT, Kind INTEGER, CreatedAt TEXT, UpdatedAt TEXT);
INSERT INTO TunnelConfigs (Id, Name, Kind, CreatedAt, UpdatedAt) VALUES
    ('11111111-2222-3333-4444-555555555555', 'Shared', 1, 'one', 'one');`)
	_ = database.Close()
	if err != nil {
		t.Fatal(err)
	}

	starts := 0
	process := newTestTunnelProcess()
	process.browserSocks = "127.0.0.1:1081"
	previousPool := processTunnelPool
	processTunnelPool = newTunnelRuntimePool(func(context.Context, tunnelConfigSnapshot) (*tunnelProcess, error) {
		starts++
		return process, nil
	})
	defer func() { processTunnelPool = previousPool }()

	outputReader, outputWriter := io.Pipe()
	defer outputReader.Close()
	defer outputWriter.Close()
	manager := newVncManager(nil, &backendLineWriter{writer: bufio.NewWriter(outputWriter)})
	manager.databasePath = databasePath
	defer manager.close()
	responses := json.NewDecoder(outputReader)

	for index, leaseID := range []string{"web-one", "ssh-two"} {
		manager.handle(backendCommand{
			ID: "acquire-" + leaseID, Action: "tunnel.acquire", SessionID: leaseID,
			BrowserRoute:   index == 0,
			TunnelConfigID: "11111111-2222-3333-4444-555555555555",
		})
		response := readTunnelResponse(t, responses, "acquire-"+leaseID)
		wantEndpoint := process.socks
		if index == 0 {
			wantEndpoint = process.browserSocks
		}
		if !response.OK || response.SocksEndpoint != wantEndpoint || response.LeaseID != leaseID {
			t.Fatalf("acquire response = %#v", response)
		}
		if starts != 1 {
			t.Fatalf("sidecar starts after lease %d = %d, want 1", index+1, starts)
		}
	}

	go manager.handle(backendCommand{ID: "release-one", Action: "tunnel.release", SessionID: "web-one"})
	release := readTunnelResponse(t, responses, "release-one")
	if !release.OK {
		t.Fatalf("first release = %#v", release)
	}
	if !process.alive() {
		t.Fatal("first broker release closed a sidecar with another live lease")
	}
	go manager.handle(backendCommand{ID: "release-two", Action: "tunnel.release", SessionID: "ssh-two"})
	release = readTunnelResponse(t, responses, "release-two")
	if !release.OK {
		t.Fatalf("second release = %#v", release)
	}
	if process.alive() {
		t.Fatal("last broker release was acknowledged before the sidecar exited")
	}
}

func TestTunnelBrokerProbeDialsTheRequestedTargetThroughTheActiveLease(t *testing.T) {
	proxy, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer proxy.Close()
	targets := make(chan string, 1)
	go func() {
		connection, acceptErr := proxy.Accept()
		if acceptErr != nil {
			return
		}
		defer connection.Close()
		greeting := make([]byte, 3)
		if _, acceptErr = io.ReadFull(connection, greeting); acceptErr != nil {
			return
		}
		_, _ = connection.Write([]byte{5, 0})
		header := make([]byte, 5)
		if _, acceptErr = io.ReadFull(connection, header); acceptErr != nil || header[3] != 3 {
			return
		}
		host := make([]byte, int(header[4]))
		port := make([]byte, 2)
		if _, acceptErr = io.ReadFull(connection, host); acceptErr != nil {
			return
		}
		if _, acceptErr = io.ReadFull(connection, port); acceptErr != nil {
			return
		}
		targets <- net.JoinHostPort(string(host), strconv.Itoa(int(binary.BigEndian.Uint16(port))))
		_, _ = connection.Write([]byte{5, 0, 0, 1, 127, 0, 0, 1, 0, 1})
	}()

	process := newTestTunnelProcess()
	process.socks = proxy.Addr().String()
	pool := newTunnelRuntimePool(func(context.Context, tunnelConfigSnapshot) (*tunnelProcess, error) {
		return process, nil
	})
	lease, err := pool.acquire(context.Background(), "probe", tunnelConfigSnapshot{id: "probe"})
	if err != nil {
		t.Fatal(err)
	}

	outputReader, outputWriter := io.Pipe()
	defer outputReader.Close()
	defer outputWriter.Close()
	manager := newVncManager(nil, &backendLineWriter{writer: bufio.NewWriter(outputWriter)})
	manager.tunnelLeases["probe-lease"] = lease
	defer manager.close()
	responses := json.NewDecoder(outputReader)
	manager.handle(backendCommand{
		ID: "probe-target", Action: "tunnel.probe", SessionID: "probe-lease",
		Host: "server.internal", Port: 8443,
	})
	response := readTunnelResponse(t, responses, "probe-target")
	if !response.OK {
		t.Fatalf("probe response = %#v", response)
	}
	select {
	case target := <-targets:
		if target != "server.internal:8443" {
			t.Fatalf("SOCKS target = %q", target)
		}
	case <-time.After(time.Second):
		t.Fatal("probe target was not observed")
	}
}

func TestTunnelBrokerProbeRejectsMissingLease(t *testing.T) {
	outputReader, outputWriter := io.Pipe()
	defer outputReader.Close()
	defer outputWriter.Close()
	manager := newVncManager(nil, &backendLineWriter{writer: bufio.NewWriter(outputWriter)})
	defer manager.close()
	responses := json.NewDecoder(outputReader)
	go manager.handle(backendCommand{
		ID: "probe-missing", Action: "tunnel.probe", SessionID: "missing",
		Host: "server.internal", Port: 443,
	})
	response := readTunnelResponse(t, responses, "probe-missing")
	if response.OK || !strings.Contains(response.Error, "not active") {
		t.Fatalf("missing lease probe response = %#v", response)
	}
}

func TestTunnelBrokerProbeRejectsInvalidTargetsBeforeDialing(t *testing.T) {
	for _, command := range []backendCommand{
		{ID: "invalid", Action: "tunnel.probe", SessionID: "lease", Port: 443},
		{ID: "invalid", Action: "tunnel.probe", SessionID: "lease", Host: "bad host", Port: 443},
		{ID: "invalid", Action: "tunnel.probe", SessionID: "lease", Host: "server.internal:443", Port: 443},
		{ID: "invalid", Action: "tunnel.probe", SessionID: "lease", Host: "server.internal", Port: 0},
		{ID: "invalid", Action: "tunnel.probe", SessionID: "lease", Host: "server.internal", Port: 65536},
	} {
		if err := validateBackendCommand(command); err == nil {
			t.Fatalf("invalid probe target was accepted: %#v", command)
		}
	}
	for _, host := range []string{"server.internal", "127.0.0.1", "[2001:db8::1]"} {
		if err := validateBackendCommand(backendCommand{
			ID: "valid", Action: "tunnel.probe", SessionID: "lease", Host: host, Port: 443,
		}); err != nil {
			t.Fatalf("valid probe target %q was rejected: %v", host, err)
		}
	}
}

func TestTunnelRuntimePoolHandsPromptToRemainingConcurrentLease(t *testing.T) {
	firstPromptStarted := make(chan struct{})
	starts := 0
	process := newTestTunnelProcess()
	pool := newTunnelRuntimePool(func(ctx context.Context, _ tunnelConfigSnapshot) (*tunnelProcess, error) {
		starts++
		answer, err := requestTunnelPrompt(ctx, tunnelPrompt{Title: "OTP"})
		if err != nil {
			return nil, err
		}
		if answer != "654321" {
			return nil, errors.New("unexpected prompt response")
		}
		return process, nil
	})

	firstContext, cancelFirst := context.WithCancel(context.Background())
	firstContext = withTunnelPromptHandler(firstContext, func(ctx context.Context, _ tunnelPrompt) (string, error) {
		close(firstPromptStarted)
		<-ctx.Done()
		return "", ctx.Err()
	})
	firstResult := make(chan *tunnelRuntime, 1)
	go func() {
		runtime, _ := pool.acquire(firstContext, "shared", tunnelConfigSnapshot{updatedAt: "one", prompt: tunnelPromptHandlerFromContext(firstContext)})
		firstResult <- runtime
	}()
	select {
	case <-firstPromptStarted:
	case <-time.After(time.Second):
		t.Fatal("first lease did not receive the shared authentication prompt")
	}

	secondPrompts := 0
	secondContext := withTunnelPromptHandler(context.Background(), func(_ context.Context, _ tunnelPrompt) (string, error) {
		secondPrompts++
		return "654321", nil
	})
	secondResult := make(chan *tunnelRuntime, 1)
	go func() {
		runtime, _ := pool.acquire(secondContext, "shared", tunnelConfigSnapshot{updatedAt: "one", prompt: tunnelPromptHandlerFromContext(secondContext)})
		secondResult <- runtime
	}()
	deadline := time.Now().Add(time.Second)
	for {
		pool.mu.Lock()
		entry := pool.entries["shared"]
		joined := entry != nil && entry.refs == 2
		pool.mu.Unlock()
		if joined || time.Now().After(deadline) {
			if !joined {
				t.Fatal("second lease did not join the in-flight tunnel establishment")
			}
			break
		}
		time.Sleep(time.Millisecond)
	}

	cancelFirst()
	if first := <-firstResult; first != nil {
		first.close()
	}
	second := <-secondResult
	if second == nil {
		t.Fatal("remaining lease did not acquire the shared tunnel")
	}
	if starts != 1 || secondPrompts != 1 {
		t.Fatalf("starts=%d second prompts=%d, want 1/1", starts, secondPrompts)
	}
	second.close()
}

func TestTunnelBrokerDedicatedAcquireDoesNotReuseLiveSidecar(t *testing.T) {
	databasePath := filepath.Join(t.TempDir(), "wormhole.db")
	database, err := sql.Open("sqlite", databasePath)
	if err != nil {
		t.Fatal(err)
	}
	_, err = database.Exec(`
CREATE TABLE TunnelConfigs (Id TEXT PRIMARY KEY, Name TEXT, Kind INTEGER, CreatedAt TEXT, UpdatedAt TEXT);
INSERT INTO TunnelConfigs (Id, Name, Kind, CreatedAt, UpdatedAt) VALUES
    ('11111111-2222-3333-4444-555555555555', 'Diagnostic', 0, 'one', 'one');`)
	_ = database.Close()
	if err != nil {
		t.Fatal(err)
	}

	starts := 0
	previousPool := processTunnelPool
	processTunnelPool = newTunnelRuntimePool(func(context.Context, tunnelConfigSnapshot) (*tunnelProcess, error) {
		starts++
		return newTestTunnelProcess(), nil
	})
	defer func() { processTunnelPool = previousPool }()

	outputReader, outputWriter := io.Pipe()
	defer outputReader.Close()
	defer outputWriter.Close()
	manager := newVncManager(nil, &backendLineWriter{writer: bufio.NewWriter(outputWriter)})
	manager.databasePath = databasePath
	defer manager.close()
	responses := json.NewDecoder(outputReader)

	for _, command := range []backendCommand{
		{ID: "shared", Action: "tunnel.acquire", SessionID: "live", TunnelConfigID: "11111111-2222-3333-4444-555555555555"},
		{ID: "diagnostic", Action: "tunnel.acquire", SessionID: "test", TunnelConfigID: "11111111-2222-3333-4444-555555555555", Dedicated: true},
	} {
		manager.handle(command)
		if response := readTunnelResponse(t, responses, command.ID); !response.OK {
			t.Fatalf("%s acquire = %#v", command.ID, response)
		}
	}
	if starts != 2 {
		t.Fatalf("sidecar starts = %d, want a fresh diagnostic start in addition to the live tunnel", starts)
	}
}

func TestTunnelBrokerOwnsLoopbackForwarderForLeaseLifetime(t *testing.T) {
	databasePath := filepath.Join(t.TempDir(), "wormhole.db")
	database, err := sql.Open("sqlite", databasePath)
	if err != nil {
		t.Fatal(err)
	}
	_, err = database.Exec(`
CREATE TABLE TunnelConfigs (Id TEXT PRIMARY KEY, Name TEXT, Kind INTEGER, CreatedAt TEXT, UpdatedAt TEXT);
INSERT INTO TunnelConfigs VALUES ('11111111-2222-3333-4444-555555555555', 'Web', 0, 'one', 'one');`)
	_ = database.Close()
	if err != nil {
		t.Fatal(err)
	}

	process := newTestTunnelProcess()
	previousPool := processTunnelPool
	processTunnelPool = newTunnelRuntimePool(func(context.Context, tunnelConfigSnapshot) (*tunnelProcess, error) {
		return process, nil
	})
	defer func() { processTunnelPool = previousPool }()

	outputReader, outputWriter := io.Pipe()
	defer outputReader.Close()
	defer outputWriter.Close()
	manager := newVncManager(nil, &backendLineWriter{writer: bufio.NewWriter(outputWriter)})
	manager.databasePath = databasePath
	defer manager.close()
	responses := json.NewDecoder(outputReader)

	manager.handle(backendCommand{
		ID: "acquire", Action: "tunnel.acquire", SessionID: "web",
		TunnelConfigID: "11111111-2222-3333-4444-555555555555",
	})
	if response := readTunnelResponse(t, responses, "acquire"); !response.OK {
		t.Fatalf("acquire response = %#v", response)
	}
	go manager.handle(backendCommand{
		ID: "forward", Action: "tunnel.forward", SessionID: "web",
		Host: "appliance.internal", Port: 443,
	})
	forward := readTunnelResponse(t, responses, "forward")
	if !forward.OK || forward.ForwardHost != "127.0.0.1" || forward.ForwardPort < 1 {
		t.Fatalf("forward response = %#v", forward)
	}
	address := net.JoinHostPort(forward.ForwardHost, strconv.Itoa(forward.ForwardPort))
	connection, err := net.DialTimeout("tcp", address, time.Second)
	if err != nil {
		t.Fatalf("forwarder did not accept a local connection: %v", err)
	}
	_ = connection.Close()

	go manager.handle(backendCommand{ID: "release", Action: "tunnel.release", SessionID: "web"})
	if response := readTunnelResponse(t, responses, "release"); !response.OK {
		t.Fatalf("release response = %#v", response)
	}
	if connection, err = net.DialTimeout("tcp", address, 100*time.Millisecond); err == nil {
		_ = connection.Close()
		t.Fatal("lease release left the loopback forwarder accepting connections")
	}
}

// readTunnelLine decodes the next raw backend output line.
func readTunnelLine(t *testing.T, responses *json.Decoder) json.RawMessage {
	t.Helper()
	var raw json.RawMessage
	if err := responses.Decode(&raw); err != nil {
		t.Fatalf("decode backend output: %v", err)
	}
	return raw
}

// readTunnelEvent decodes output lines until an event of the given type is seen, skipping
// responses and unrelated events that may precede it.
func readTunnelEvent(t *testing.T, responses *json.Decoder, eventType string) backendEvent {
	t.Helper()
	for {
		raw := readTunnelLine(t, responses)
		var event backendEvent
		if err := json.Unmarshal(raw, &event); err != nil {
			t.Fatalf("decode backend event: %v", err)
		}
		if event.Type == eventType {
			return event
		}
	}
}

// readTunnelResponse decodes output lines until the response for the given command ID arrives,
// skipping events such as tunnel.progress or tunnel.route that are emitted before it.
func readTunnelResponse(t *testing.T, responses *json.Decoder, id string) backendResponse {
	t.Helper()
	for {
		raw := readTunnelLine(t, responses)
		var header struct {
			Type string `json:"type"`
			ID   string `json:"id"`
		}
		if err := json.Unmarshal(raw, &header); err != nil {
			t.Fatalf("decode backend line: %v", err)
		}
		if header.Type != "" {
			continue
		}
		if header.ID != id {
			t.Fatalf("backend response ID = %q, want %q", header.ID, id)
		}
		var response backendResponse
		if err := json.Unmarshal(raw, &response); err != nil {
			t.Fatalf("decode backend response: %v", err)
		}
		return response
	}
}

func TestTunnelBrokerAsksWhetherToUseTunnel(t *testing.T) {
	databasePath := filepath.Join(t.TempDir(), "wormhole.db")
	database, err := sql.Open("sqlite", databasePath)
	if err != nil {
		t.Fatal(err)
	}
	_, err = database.Exec(`
CREATE TABLE Nodes (Id TEXT PRIMARY KEY, ParentId TEXT, Name TEXT, TunnelEnabled INTEGER, TunnelConfigId TEXT);
INSERT INTO Nodes (Id, ParentId, Name, TunnelEnabled, TunnelConfigId) VALUES
    ('node-1', NULL, 'Web Server', 1, '11111111-2222-3333-4444-555555555555');
CREATE TABLE TunnelConfigs (Id TEXT PRIMARY KEY, Name TEXT, Kind INTEGER, CreatedAt TEXT, UpdatedAt TEXT);
INSERT INTO TunnelConfigs (Id, Name, Kind, CreatedAt, UpdatedAt) VALUES
    ('11111111-2222-3333-4444-555555555555', 'Office VPN', 0, 'one', 'one');`)
	_ = database.Close()
	if err != nil {
		t.Fatal(err)
	}
	_, settingsPath := authPaths(databasePath)
	if err := os.MkdirAll(filepath.Dir(settingsPath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(settingsPath, []byte(`{"PromptBeforeTunnelConnect": true}`), 0o600); err != nil {
		t.Fatal(err)
	}

	starts := 0
	process := newTestTunnelProcess()
	previousPool := processTunnelPool
	processTunnelPool = newTunnelRuntimePool(func(context.Context, tunnelConfigSnapshot) (*tunnelProcess, error) {
		starts++
		return process, nil
	})
	defer func() { processTunnelPool = previousPool }()

	outputReader, outputWriter := io.Pipe()
	defer outputReader.Close()
	defer outputWriter.Close()
	manager := newVncManager(nil, &backendLineWriter{writer: bufio.NewWriter(outputWriter)})
	manager.databasePath = databasePath
	defer manager.close()
	responses := json.NewDecoder(outputReader)

	manager.handle(backendCommand{ID: "acquire-direct", Action: "tunnel.acquire", SessionID: "lease-direct", NodeID: "node-1"})
	route := readTunnelEvent(t, responses, "tunnel.route")
	if route.SessionID != "lease-direct" || route.LeaseID != "lease-direct" ||
		route.ConnectionName != "Web Server" || route.TunnelName != "Office VPN" {
		t.Fatalf("route event = %#v", route)
	}
	database, err = openDatabase(databasePath, false)
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	// An edit after the prompt opens must not change the configuration bound to its answer.
	if _, err := database.Exec(`UPDATE Nodes SET TunnelConfigId = 'aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee' WHERE Id = 'node-1'`); err != nil {
		t.Fatal(err)
	}
	go manager.handle(backendCommand{ID: "answer-direct", Action: "tunnel.route-response", SessionID: "lease-direct", PromptID: route.PromptID, Value: "direct"})
	answer := readTunnelResponse(t, responses, "answer-direct")
	if !answer.OK {
		t.Fatalf("route response = %#v", answer)
	}
	response := readTunnelResponse(t, responses, "acquire-direct")
	if !response.OK || response.SocksEndpoint != "" {
		t.Fatalf("direct acquire response = %#v", response)
	}
	if response.ConfiguredTunnelID == nil || *response.ConfiguredTunnelID != "11111111-2222-3333-4444-555555555555" {
		t.Fatalf("direct choice lost its original route snapshot: %#v", response)
	}
	if starts != 0 {
		t.Fatalf("direct route started the sidecar %d times", starts)
	}
	if _, err := database.Exec(`UPDATE Nodes SET TunnelConfigId = '11111111-2222-3333-4444-555555555555' WHERE Id = 'node-1'`); err != nil {
		t.Fatal(err)
	}

	manager.handle(backendCommand{ID: "acquire-tunnel", Action: "tunnel.acquire", SessionID: "lease-tunnel", NodeID: "node-1"})
	route = readTunnelEvent(t, responses, "tunnel.route")
	go manager.handle(backendCommand{ID: "answer-tunnel", Action: "tunnel.route-response", SessionID: "lease-tunnel", PromptID: route.PromptID, Value: "tunnel"})
	_ = readTunnelResponse(t, responses, "answer-tunnel")
	response = readTunnelResponse(t, responses, "acquire-tunnel")
	if !response.OK || response.SocksEndpoint != "127.0.0.1:1080" {
		t.Fatalf("tunnel acquire response = %#v", response)
	}
	if response.ConfiguredTunnelID == nil || *response.ConfiguredTunnelID != "11111111-2222-3333-4444-555555555555" {
		t.Fatalf("active tunnel lost its configured route snapshot: %#v", response)
	}
	if starts != 1 {
		t.Fatalf("sidecar starts = %d, want 1", starts)
	}

	manager.handle(backendCommand{ID: "acquire-cancel", Action: "tunnel.acquire", SessionID: "lease-cancel", NodeID: "node-1"})
	route = readTunnelEvent(t, responses, "tunnel.route")
	go manager.handle(backendCommand{ID: "answer-cancel", Action: "tunnel.route-response", SessionID: "lease-cancel", PromptID: route.PromptID, Value: "cancel"})
	_ = readTunnelResponse(t, responses, "answer-cancel")
	response = readTunnelResponse(t, responses, "acquire-cancel")
	if response.OK || !strings.Contains(strings.ToLower(response.Error), "cancel") {
		t.Fatalf("cancel acquire response = %#v", response)
	}

	if err := os.WriteFile(
		settingsPath,
		[]byte(`{"SettingsSchemaVersion": 8, "PromptBeforeTunnelConnect": false}`),
		0o600,
	); err != nil {
		t.Fatal(err)
	}
	manager.handle(backendCommand{ID: "acquire-noask", Action: "tunnel.acquire", SessionID: "lease-noask", NodeID: "node-1"})
	response = readTunnelResponse(t, responses, "acquire-noask")
	if !response.OK || response.SocksEndpoint != "127.0.0.1:1080" {
		t.Fatalf("no-ask acquire response = %#v", response)
	}
	if starts != 1 {
		t.Fatalf("sidecar starts = %d, want 1 (shared sidecar reused)", starts)
	}
	if _, err := database.Exec(`UPDATE Nodes SET TunnelEnabled = 0 WHERE Id = 'node-1'`); err != nil {
		t.Fatal(err)
	}
	manager.handle(backendCommand{ID: "acquire-disabled", Action: "tunnel.acquire", SessionID: "lease-disabled", NodeID: "node-1"})
	response = readTunnelResponse(t, responses, "acquire-disabled")
	if !response.OK || response.TunnelActive || response.ConfiguredTunnelID == nil || *response.ConfiguredTunnelID != "" {
		t.Fatalf("disabled route snapshot = %#v", response)
	}
}

func TestTunnelBrokerReportsTunnelProgress(t *testing.T) {
	databasePath := filepath.Join(t.TempDir(), "wormhole.db")
	database, err := sql.Open("sqlite", databasePath)
	if err != nil {
		t.Fatal(err)
	}
	_, err = database.Exec(`
CREATE TABLE TunnelConfigs (Id TEXT PRIMARY KEY, Name TEXT, Kind INTEGER, CreatedAt TEXT, UpdatedAt TEXT);
INSERT INTO TunnelConfigs VALUES ('11111111-2222-3333-4444-555555555555', 'Shared', 0, 'one', 'one');`)
	_ = database.Close()
	if err != nil {
		t.Fatal(err)
	}

	process := newTestTunnelProcess()
	previousPool := processTunnelPool
	processTunnelPool = newTunnelRuntimePool(func(ctx context.Context, _ tunnelConfigSnapshot) (*tunnelProcess, error) {
		if err := reportTunnelProgress(ctx, "preparing", ""); err != nil {
			return nil, err
		}
		if err := reportTunnelProgress(ctx, "authenticating", "gateway.example"); err != nil {
			return nil, err
		}
		return process, nil
	})
	defer func() { processTunnelPool = previousPool }()

	outputReader, outputWriter := io.Pipe()
	defer outputReader.Close()
	defer outputWriter.Close()
	manager := newVncManager(nil, &backendLineWriter{writer: bufio.NewWriter(outputWriter)})
	manager.databasePath = databasePath
	defer manager.close()
	responses := json.NewDecoder(outputReader)

	manager.handle(backendCommand{ID: "acquire-progress", Action: "tunnel.acquire", SessionID: "lease", TunnelConfigID: "11111111-2222-3333-4444-555555555555"})
	var phases []string
	for {
		raw := readTunnelLine(t, responses)
		var event backendEvent
		if json.Unmarshal(raw, &event) == nil && event.Type == "tunnel.progress" {
			if event.Detail == "" {
				t.Fatalf("progress would be discarded by Electron: %s", raw)
			}
			phases = append(phases, event.Phase)
			continue
		}
		var response backendResponse
		if err := json.Unmarshal(raw, &response); err != nil || response.ID != "acquire-progress" {
			t.Fatalf("unexpected backend line: %s", raw)
		}
		if !response.OK || response.SocksEndpoint != "127.0.0.1:1080" {
			t.Fatalf("acquire response = %#v", response)
		}
		break
	}
	want := []string{"preparing", "authenticating", "ready"}
	if len(phases) != len(want) {
		t.Fatalf("progress phases = %v, want %v", phases, want)
	}
	for i := range want {
		if phases[i] != want[i] {
			t.Fatalf("progress phases = %v, want %v", phases, want)
		}
	}
}

func TestPromptBeforeTunnelConnectSettingsMerge(t *testing.T) {
	databasePath := filepath.Join(t.TempDir(), "wormhole.db")
	_, settingsPath := authPaths(databasePath)
	if err := os.MkdirAll(filepath.Dir(settingsPath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(settingsPath, []byte(`{"Fallback": 1, "IdleTimeoutMinutes": 30}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := writePromptBeforeTunnelConnect(databasePath, false); err != nil {
		t.Fatalf("writePromptBeforeTunnelConnect() error = %v", err)
	}
	enabled, err := readPromptBeforeTunnelConnect(databasePath)
	if err != nil {
		t.Fatalf("readPromptBeforeTunnelConnect() error = %v", err)
	}
	if enabled {
		t.Fatal("readPromptBeforeTunnelConnect() = true, want false")
	}
	contents, err := os.ReadFile(settingsPath)
	if err != nil {
		t.Fatal(err)
	}
	var document map[string]json.RawMessage
	if err := json.Unmarshal(contents, &document); err != nil {
		t.Fatalf("saved settings are invalid JSON: %v", err)
	}
	for _, key := range []string{"Fallback", "IdleTimeoutMinutes"} {
		if _, ok := document[key]; !ok {
			t.Fatalf("saved settings lost auth key %q: %s", key, contents)
		}
	}
	var saved bool
	if err := json.Unmarshal(document["PromptBeforeTunnelConnect"], &saved); err != nil || saved {
		t.Fatalf("saved PromptBeforeTunnelConnect = %s, want false", document["PromptBeforeTunnelConnect"])
	}

	if err := os.Remove(settingsPath); err != nil {
		t.Fatal(err)
	}
	enabled, err = readPromptBeforeTunnelConnect(databasePath)
	if err != nil || !enabled {
		t.Fatalf("absent setting = %v, %v; want true default", enabled, err)
	}
	if err := os.WriteFile(settingsPath, []byte(`{`), 0o600); err != nil {
		t.Fatal(err)
	}
	enabled, err = readPromptBeforeTunnelConnect(databasePath)
	if err != nil || !enabled {
		t.Fatalf("invalid setting document = %v, %v; want true default", enabled, err)
	}
}

func TestTunnelBrokerRelaysInteractivePromptResponse(t *testing.T) {
	outputReader, outputWriter := io.Pipe()
	defer outputReader.Close()
	defer outputWriter.Close()
	manager := newVncManager(nil, &backendLineWriter{writer: bufio.NewWriter(outputWriter)})
	defer manager.close()
	responses := json.NewDecoder(outputReader)
	result := make(chan string, 1)
	go func() {
		value, err := manager.promptTunnel("lease-one")(context.Background(), tunnelPrompt{
			Title: "OTP", Message: "Enter code", Secret: true,
		})
		if err != nil {
			result <- "error: " + err.Error()
			return
		}
		result <- value
	}()

	var event backendEvent
	if err := responses.Decode(&event); err != nil {
		t.Fatal(err)
	}
	if event.Type != "tunnel.prompt" || event.SessionID != "lease-one" || event.PromptID == "" || !event.Secret {
		t.Fatalf("prompt event = %#v", event)
	}
	go manager.handle(backendCommand{
		ID: "answer-one", Action: "tunnel.prompt-response", SessionID: "lease-one",
		PromptID: event.PromptID, Value: "123456",
	})
	var response backendResponse
	if err := responses.Decode(&response); err != nil || !response.OK {
		t.Fatalf("prompt response = %#v, %v", response, err)
	}
	var closed backendEvent
	if err := responses.Decode(&closed); err != nil {
		t.Fatal(err)
	}
	if closed.Type != "tunnel.prompt-closed" || closed.PromptID != event.PromptID || closed.SessionID != "lease-one" {
		t.Fatalf("prompt closed event = %#v", closed)
	}
	if value := <-result; value != "123456" {
		t.Fatalf("prompt result = %q", value)
	}
}

func TestTunnelBrokerRelaysBrowserFailuresAndCancellation(t *testing.T) {
	for _, tc := range []struct {
		failure   string
		cancelled bool
		want      string
	}{
		{"load", false, "VPN sign-in page could not be loaded. Check the gateway address, port and network connection."},
		{"certificate", false, "VPN sign-in page certificate validation failed. Check the gateway certificate and trust settings."},
		{"timeout", false, "VPN browser authentication timed out."},
		{"session", false, "VPN browser authentication could not access its sign-in session. Please retry."},
		{"response", false, "VPN browser authentication returned an invalid or oversized response."},
		{"fortinet-hostcheck-forbidden", false, "FortiGate denied SSL VPN sign-in at /remote/hostcheck_install (HTTP 403). Ask your VPN administrator to check your assigned portal and its endpoint requirements. If an endpoint check is required, use the FortiClient approved by your organization."},
		{"", true, "VPN authentication was cancelled"},
	} {
		t.Run(tc.want, func(t *testing.T) {
			outputReader, outputWriter := io.Pipe()
			defer outputReader.Close()
			defer outputWriter.Close()
			manager := newVncManager(nil, &backendLineWriter{writer: bufio.NewWriter(outputWriter)})
			defer manager.close()
			responses := json.NewDecoder(outputReader)
			result := make(chan error, 1)
			go func() {
				value, err := manager.promptTunnel("lease-one")(context.Background(), tunnelPrompt{
					Title: "WatchGuard SAML sign-in", Browser: true,
				})
				if value != "" {
					result <- errors.New("failed authentication returned a credential")
					return
				}
				result <- err
			}()
			var event backendEvent
			if err := responses.Decode(&event); err != nil || event.Type != "tunnel.browser" {
				t.Fatalf("browser event = %#v, %v", event, err)
			}
			go manager.handle(backendCommand{
				ID: "answer-one", Action: "tunnel.prompt-response", SessionID: "lease-one",
				PromptID: event.PromptID, Cancelled: tc.cancelled, BrowserFailure: tc.failure,
			})
			var response backendResponse
			if err := responses.Decode(&response); err != nil || !response.OK {
				t.Fatalf("prompt response = %#v, %v", response, err)
			}
			var closed backendEvent
			if err := responses.Decode(&closed); err != nil || closed.Type != "tunnel.prompt-closed" {
				t.Fatalf("closed event = %#v, %v", closed, err)
			}
			err := <-result
			if err == nil || err.Error() != tc.want {
				t.Fatalf("authentication error = %v, want %q", err, tc.want)
			}
			if tc.failure != "" && diagnosticCause(err) != "vpn-browser-"+tc.failure {
				t.Fatalf("diagnostic category = %q", diagnosticCause(err))
			}
		})
	}
}

func TestTunnelBrokerValidatesBrowserFailureCategories(t *testing.T) {
	for _, failure := range []string{"", "load", "certificate", "timeout", "session", "response", "unexpected", "https://gateway/?token=private", strings.Repeat("x", 1024)} {
		command := backendCommand{
			ID: "answer-one", Action: "tunnel.prompt-response", SessionID: "lease-one",
			PromptID: "prompt-one", BrowserFailure: failure,
		}
		valid := failure == "" || failure == "load" || failure == "certificate" || failure == "timeout" || failure == "session" || failure == "response"
		if err := validateBackendCommand(command); (err == nil) != valid {
			t.Fatalf("failure category %q: %v", failure, err)
		}
	}
}

func TestTunnelBrokerClosesDistinctSidecarsConcurrently(t *testing.T) {
	manager := newVncManager(nil, nil)
	entered := make(chan struct{}, 2)
	unblock := make(chan struct{})
	for _, id := range []string{"one", "two"} {
		exited := make(chan struct{})
		process := &tunnelProcess{
			exited: exited,
			stdin: closeWriterFunc(func() error {
				entered <- struct{}{}
				<-unblock
				close(exited)
				return nil
			}),
		}
		pool := newTunnelRuntimePool(func(context.Context, tunnelConfigSnapshot) (*tunnelProcess, error) {
			return nil, errors.New("unexpected start")
		})
		entry := &sharedTunnelEntry{key: id, refs: 1, process: process}
		pool.entries[id] = entry
		manager.tunnelLeases[id] = &tunnelRuntime{entry: entry, pool: pool}
	}
	done := make(chan struct{})
	go func() {
		manager.close()
		close(done)
	}()
	for range 2 {
		select {
		case <-entered:
		case <-time.After(time.Second):
			t.Fatal("sidecar cleanup ran sequentially")
		}
	}
	close(unblock)
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("broker cleanup did not complete")
	}
}

func TestTunnelBrokerShutdownWaitsForCancelledAcquisition(t *testing.T) {
	databasePath := filepath.Join(t.TempDir(), "wormhole.db")
	database, err := sql.Open("sqlite", databasePath)
	if err != nil {
		t.Fatal(err)
	}
	_, err = database.Exec(`
CREATE TABLE TunnelConfigs (Id TEXT PRIMARY KEY, Name TEXT, Kind INTEGER, CreatedAt TEXT, UpdatedAt TEXT);
INSERT INTO TunnelConfigs VALUES ('11111111-2222-3333-4444-555555555555', 'Pending', 0, 'one', 'one');`)
	_ = database.Close()
	if err != nil {
		t.Fatal(err)
	}
	started := make(chan struct{})
	finished := make(chan struct{})
	previousPool := processTunnelPool
	processTunnelPool = newTunnelRuntimePool(func(ctx context.Context, _ tunnelConfigSnapshot) (*tunnelProcess, error) {
		close(started)
		<-ctx.Done()
		close(finished)
		return nil, ctx.Err()
	})
	defer func() { processTunnelPool = previousPool }()
	manager := newVncManager(nil, &backendLineWriter{writer: bufio.NewWriter(&bytes.Buffer{})})
	manager.databasePath = databasePath
	manager.handle(backendCommand{
		ID: "pending", Action: "tunnel.acquire", SessionID: "lease",
		TunnelConfigID: "11111111-2222-3333-4444-555555555555",
	})
	<-started
	manager.close()
	select {
	case <-finished:
	default:
		t.Fatal("broker shutdown returned before the acquisition goroutine stopped")
	}
}
