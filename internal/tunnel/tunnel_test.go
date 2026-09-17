package tunnel

import (
	"context"
	"net"
	"testing"
	"time"
)

// closedPort returns a port that nothing is listening on, so ssh.Dial fails fast
// with connection refused instead of waiting for the dial timeout.
func closedPort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to grab a port: %v", err)
	}
	port := l.Addr().(*net.TCPAddr).Port
	if err := l.Close(); err != nil {
		t.Fatalf("failed to release the port: %v", err)
	}
	return port
}

// unreachableConfig builds a valid config pointing at a port where no SSH server runs.
func unreachableConfig(t *testing.T) SSHTunnelConfig {
	t.Helper()
	return SSHTunnelConfig{
		Host:             "127.0.0.1",
		Port:             closedPort(t),
		User:             "nobody",
		Password:         "unused",
		KeepAliveSeconds: 30,
	}
}

// When the SSH server is unreachable the tunnel must still expose a bound local
// port. Callers rewrite the connection to 127.0.0.1:LocalPort() once, at startup;
// if the port were only assigned on a successful dial, a tunnel that comes up
// later (via the reviver) would never be used, and the service would keep dialing
// the unreachable remote host forever.
func TestTunnel_LocalPortIsBoundEvenWhenSSHDialFails(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	tun := NewTunnel(unreachableConfig(t), "remote.invalid", 5432)
	defer tun.Close()

	if err := tun.Start(ctx); err == nil {
		t.Fatal("expected Start to report the failed SSH dial, got nil")
	}
	if tun.IsActive() {
		t.Fatal("tunnel must not be active when the SSH dial failed")
	}
	if got := tun.LocalPort(); got == 0 {
		t.Fatal("LocalPort() is 0: the local listener was not bound, so callers cannot rewrite the connection")
	}
}

// The bound port must actually accept connections while the tunnel is down, and
// close them promptly. Postgres' pool then fails fast and retries on the next
// scrape, instead of hanging or panicking on a nil ssh client.
func TestTunnel_ForwardClosesConnectionWhileInactive(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	tun := NewTunnel(unreachableConfig(t), "remote.invalid", 5432)
	defer tun.Close()

	_ = tun.Start(ctx) // expected to fail; the listener must be up regardless

	conn, err := net.DialTimeout("tcp", tun.LocalAddr(), 3*time.Second)
	if err != nil {
		t.Fatalf("could not connect to the local tunnel endpoint %s: %v", tun.LocalAddr(), err)
	}
	defer conn.Close()

	if err := conn.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatalf("failed to set read deadline: %v", err)
	}
	buf := make([]byte, 1)
	if _, err := conn.Read(buf); err == nil {
		t.Fatal("expected the connection to be closed while the tunnel is inactive, but it stayed open")
	}
}

// The manager must hand back a usable tunnel object even when the first connect
// fails, so the caller can rewrite host/port and let the reviver heal it later.
func TestManager_GetOrCreateReturnsBoundTunnelOnFailure(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	m := NewManager(ctx)
	defer m.CloseAll()

	tun, err := m.GetOrCreate("svc:5432", unreachableConfig(t), "remote.invalid", 5432)
	if err == nil {
		t.Fatal("expected GetOrCreate to report the failure")
	}
	if tun == nil {
		t.Fatal("expected a tunnel object despite the failure, got nil")
	}
	if got := tun.LocalPort(); got == 0 {
		t.Fatal("LocalPort() is 0: the caller has no port to rewrite the connection to")
	}
}
