//go:build !ovpn3

package main

import (
	"context"
	"strings"
	"testing"
)

func TestStartOpenVPNStubExplainsMissingBinding(t *testing.T) {
	dialer, cleanup, err := startOpenVpn(context.Background(), func() {}, config{})
	if err == nil || dialer != (vpnDialers{}) || cleanup != nil || !strings.Contains(err.Error(), "binding not linked") {
		t.Fatalf("startOpenVpn = dialer %#v, cleanup nil %v, error %v", dialer, cleanup == nil, err)
	}
}
