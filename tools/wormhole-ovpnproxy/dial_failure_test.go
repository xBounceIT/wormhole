package main

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"github.com/xBounceIT/wormhole/tools/internal/sockstun"
)

type silentSOCKSLogger struct{}

func (silentSOCKSLogger) Logf(string, ...any) {}

func TestTunnelDialFailureTelemetryOverSOCKS(t *testing.T) {
	for _, tc := range []struct {
		name, host, stage string
		dnsAnswers        []string
	}{
		{"dns failure", "private-name.test", "dns", nil},
		{"connect failure", "private-name.test", "connect", []string{"192.0.2.1"}},
		{"address family", "2001:db8::1", "address-family", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			reader, writer := io.Pipe()
			defer reader.Close()
			defer writer.Close()
			events := make(chan string, 1)
			go func() { line, _ := bufio.NewReader(reader).ReadString('\n'); events <- line }()
			dial := tunnelDialer{
				resolver: tunnelDNSResolver{hasV4: true, primary: func(context.Context, string) ([]string, error) {
					if tc.dnsAnswers != nil {
						return tc.dnsAnswers, nil
					}
					return nil, errors.New("private DNS error should not enter telemetry")
				}},
				tunnel: tunnelDNSDialFunc(func(context.Context, string, string) (net.Conn, error) {
					if tc.stage != dialStageConnect {
						t.Error("dialed despite failed DNS or unsupported family")
					}
					return nil, errors.New("private address and dial detail should not enter telemetry")
				}),
			}
			go func() { _ = sockstun.Serve(ctx, ln, newReportingTunnelDialer(ctx, dial, writer), silentSOCKSLogger{}) }()
			client, err := (&net.Dialer{}).DialContext(ctx, "tcp", ln.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			defer client.Close()
			_ = client.SetDeadline(time.Now().Add(2 * time.Second))
			if _, err := client.Write([]byte{5, 1, 0}); err != nil {
				t.Fatal(err)
			}
			reply := make([]byte, 2)
			if _, err := io.ReadFull(client, reply); err != nil || reply[0] != 5 || reply[1] != 0 {
				t.Fatalf("SOCKS greeting = %v, %v", reply, err)
			}
			target := append([]byte{5, 1, 0, 3, byte(len(tc.host))}, tc.host...)
			target = append(target, 1, 187)
			if _, err := client.Write(target); err != nil {
				t.Fatal(err)
			}
			if _, err := io.ReadFull(client, reply); err != nil || reply[0] != 5 || reply[1] != 4 {
				t.Fatalf("SOCKS failure reply = %v, %v", reply, err)
			}
			select {
			case event := <-events:
				if event != "DIAL_FAILURE "+tc.stage+"\n" {
					t.Fatalf("unsafe or unexpected diagnostic: %q", event)
				}
			case <-ctx.Done():
				t.Fatal("no dial-stage diagnostic")
			}
		})
	}
}
