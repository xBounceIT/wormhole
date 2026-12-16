package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"

	"github.com/xBounceIT/wormhole/tools/internal/sockstun"
)

const (
	dialStageDNS           = "dns"
	dialStageConnect       = "connect"
	dialStageAddressFamily = "address-family"
)

type tunnelDialFailure struct {
	stage string
	err   error
}

func (e tunnelDialFailure) Error() string { return e.err.Error() }
func (e tunnelDialFailure) Unwrap() error { return e.err }

type reportingTunnelDialer struct {
	dial   sockstun.Dialer
	stages chan<- string
}

// Post-READY stdout is a private sidecar protocol. Only fixed labels reach it;
// application logging or closing the reader must not stall tunneled traffic.
func newReportingTunnelDialer(ctx context.Context, dial sockstun.Dialer, out io.Writer) reportingTunnelDialer {
	stages := make(chan string, 16)
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case stage := <-stages:
				if _, err := fmt.Fprintf(out, "DIAL_FAILURE %s\n", stage); err != nil {
					return
				}
			}
		}
	}()
	return reportingTunnelDialer{dial: dial, stages: stages}
}

func (d reportingTunnelDialer) DialContext(ctx context.Context, network, target string) (net.Conn, error) {
	conn, err := d.dial.DialContext(ctx, network, target)
	var failure tunnelDialFailure
	if !errors.Is(err, context.Canceled) && errors.As(err, &failure) {
		switch failure.stage {
		case dialStageDNS, dialStageConnect, dialStageAddressFamily:
			select {
			case d.stages <- failure.stage:
			default:
				// A burst may drop diagnostics, never the SOCKS reply.
			}
		}
	}
	return conn, err
}
