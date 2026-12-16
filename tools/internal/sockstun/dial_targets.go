package sockstun

import (
	"context"
	"errors"
	"net"
	"time"
)

// DialTargets races numeric addresses on one authorized network.
func DialTargets(ctx context.Context, dial Dialer, network string, targets []string) (net.Conn, error) {
	if len(targets) == 0 {
		return nil, errors.New("no usable VPN DNS address")
	}
	if len(targets) == 1 {
		return dial.DialContext(ctx, network, targets[0])
	}
	type result struct {
		conn net.Conn
		err  error
	}
	dialCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	results := make(chan result)
	timer := time.NewTimer(250 * time.Millisecond)
	defer timer.Stop()
	next, active := 0, 0
	startNext := func() {
		target := targets[next]
		next++
		active++
		go func() {
			conn, err := dial.DialContext(dialCtx, network, target)
			select {
			case results <- result{conn, err}:
			case <-dialCtx.Done():
				if conn != nil {
					conn.Close()
				}
			}
		}()
		if next < len(targets) {
			timer.Reset(250 * time.Millisecond)
		} else {
			timer.Stop()
		}
	}
	startNext()
	for {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case outcome := <-results:
			active--
			if err := ctx.Err(); err != nil {
				if outcome.conn != nil {
					outcome.conn.Close()
				}
				return nil, err
			}
			if outcome.err == nil {
				return outcome.conn, nil
			}
			if outcome.conn != nil {
				outcome.conn.Close()
			}
			if active == 0 {
				if next == len(targets) {
					return nil, outcome.err
				}
				startNext()
			}
		case <-timer.C:
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			// Keep the caller's deadline on every attempt. A later reachable edge
			// must not inherit a geometrically shrinking slice of that deadline.
			if next < len(targets) {
				startNext()
			}
		}
	}
}
