package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/xtaci/smux"
)

func TestCheckDestination(t *testing.T) {
	allowed := []string{
		"1.1.1.1:443",
		"34.160.28.49:80",
		"100.63.255.255:443",
		"100.128.0.0:443",
		"[2606:4700:4700::1111]:443",
		"[2a00:1450:4001::200e]:80",
		"[::ffff:1.1.1.1]:443",
		"[2606:4700:4700::1111%eth0]:443",
		// What the dialer passes for [::ffff:1.1.1.1%1]:443.
		"1.1.1.1%1:443",
	}
	// Each of these is caught only by the named rule; Go's classifiers let
	// them through.
	onlyByRule := []string{
		"0.1.2.3:443",                // 0.0.0.0/8
		"100.64.0.207:443",           // 100.64.0.0/10, the tailnet
		"100.100.100.200:80",         // 100.64.0.0/10, Alibaba Cloud metadata
		"168.63.129.16:80",           // Azure host platform
		"192.0.0.170:443",            // 192.0.0.0/24
		"192.0.2.1:443",              // 192.0.2.0/24
		"192.88.99.2:443",            // 192.88.99.0/24
		"198.18.0.1:443",             // 198.18.0.0/15
		"198.51.100.1:443",           // 198.51.100.0/24
		"203.0.113.1:443",            // 203.0.113.0/24
		"240.0.0.1:443",              // 240.0.0.0/4
		"[2001::1]:443",              // 2001::/23, Teredo
		"[2001:2::1]:443",            // 2001::/23, benchmarking
		"[2001:100::1]:443",          // 2001::/23
		"[2001:db8::1]:443",          // 2001:db8::/32
		"[2002:a06:40f::1]:443",      // 2002::/16
		"[3fff::1]:443",              // 3fff::/20
		"[64:ff9b::a06:40f]:443",     // outside 2000::/3: NAT64
		"[64:ff9b:1::a06:40f]:443",   // outside 2000::/3: local NAT64
		"[fec0::1]:443",              // outside 2000::/3: site-local
		"[100::1]:443",               // outside 2000::/3: discard-only
		"[::ffff:100.64.0.1]:443",    // mapped form of 100.64.0.0/10
		"[2001:db8::1%eth0]:443",     // zone must not hide 2001:db8::/32
		"[64:ff9b::a9fe:a9fe%1]:443", // zone must not hide NAT64
	}
	for _, a := range onlyByRule {
		addrPort := netip.MustParseAddrPort(a)
		addr := addrPort.Addr().Unmap()
		require.True(t, addr.IsGlobalUnicast() && !addr.IsPrivate(), "%s is not caught only by an explicit rule", a)
		assert.ErrorIs(t, checkDestination("tcp", a, nil), errForbiddenDestination, a)
	}
	forbidden := []string{
		"1.1.1.1:22",
		"1.1.1.1:6060",
		"127.0.0.1:443",
		"127.0.0.53:80",
		"0.0.0.0:443",
		"10.6.4.15:443",
		"172.16.0.1:443",
		"192.168.0.10:80",
		"169.254.169.254:80",
		"169.254.0.2:443",
		"255.255.255.255:443",
		"224.0.0.1:443",
		"[::1]:443",
		"[::]:443",
		"[fe80::1%eth0]:443",
		"[fd7a:115c:a1e0::d0]:443",
		"[::ffff:10.6.4.15]:443",
		"[::ffff:169.254.169.254]:80",
		"127.0.0.1%1:443",
		"1.1.1.1:65536",
		"not-an-address",
	}
	for _, a := range allowed {
		assert.NoError(t, checkDestination("tcp4", a, nil), a)
	}
	for _, a := range forbidden {
		assert.ErrorIs(t, checkDestination("tcp4", a, nil), errForbiddenDestination, a)
	}
}

// TestUpstreamDialerChecksResolvedAddress verifies that the check runs on the
// address a hostname resolves to, not on the name the client sent.
func TestUpstreamDialerChecksResolvedAddress(t *testing.T) {
	for _, target := range []string{"localhost:443", "[::ffff:127.0.0.1%1]:443"} {
		_, err := upstreamDialer.Dial("tcp", target)
		require.ErrorIs(t, err, errForbiddenDestination, target)
	}
}

func TestHandleStreamRefusesInternalTarget(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer ln.Close()
	accepted := make(chan struct{}, 1)
	go func() {
		if c, err := ln.Accept(); err == nil {
			c.Close()
			accepted <- struct{}{}
		}
	}()
	target := ln.Addr().String()

	for _, tc := range []struct {
		name, request string
		status        int
	}{
		{"CONNECT", fmt.Sprintf("CONNECT %[1]s HTTP/1.1\r\nHost: %[1]s\r\n\r\n", target), http.StatusForbidden},
		{"GET", fmt.Sprintf("GET http://%[1]s/debug/pprof/ HTTP/1.1\r\nHost: %[1]s\r\n\r\n", target), http.StatusForbidden},
		{"CONNECT by name", "CONNECT localhost:443 HTTP/1.1\r\nHost: localhost:443\r\n\r\n", http.StatusForbidden},
		// An invalid port fails the dial before any connection attempt.
		{"CONNECT dial error", "CONNECT 1.1.1.1:99999 HTTP/1.1\r\nHost: 1.1.1.1:99999\r\n\r\n", http.StatusBadGateway},
		{"GET dial error", "GET http://1.1.1.1:99999/ HTTP/1.1\r\nHost: 1.1.1.1:99999\r\n\r\n", http.StatusBadGateway},
	} {
		t.Run(tc.name, func(t *testing.T) {
			clientConn, serverConn := net.Pipe()
			defer clientConn.Close()
			defer serverConn.Close()
			clientSess, err := smux.Client(clientConn, smux.DefaultConfig())
			require.NoError(t, err)
			defer clientSess.Close()
			serverSess, err := smux.Server(serverConn, smux.DefaultConfig())
			require.NoError(t, err)
			defer serverSess.Close()

			handled := make(chan error, 1)
			go func() {
				stream, err := serverSess.AcceptStream()
				if err != nil {
					handled <- err
					return
				}
				defer stream.Close()
				handled <- handleStream(context.Background(), stream, 1)
			}()

			stream, err := clientSess.OpenStream()
			require.NoError(t, err)
			defer stream.Close()
			require.NoError(t, stream.SetDeadline(time.Now().Add(5*time.Second)))
			_, err = stream.Write([]byte(tc.request))
			require.NoError(t, err)

			resp, err := http.ReadResponse(bufio.NewReader(stream), nil)
			require.NoError(t, err)
			resp.Body.Close()
			assert.Equal(t, tc.status, resp.StatusCode)
			err = <-handled
			require.Error(t, err)
			assert.Equal(t, tc.status == http.StatusForbidden, errors.Is(err, errForbiddenDestination), err)
		})
	}

	select {
	case <-accepted:
		t.Fatal("internal target received a connection")
	case <-time.After(100 * time.Millisecond):
	}
}
