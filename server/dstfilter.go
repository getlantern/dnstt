package main

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"syscall"
)

// errForbiddenDestination is returned for upstream dials to a port outside
// allowedPorts or to an address that is not a public unicast address.
var errForbiddenDestination = errors.New("forbidden destination")

// allowedPorts are the upstream TCP ports the tunnel proxies to.
var allowedPorts = map[uint16]bool{80: true, 443: true}

// globalUnicast6 is the IPv6 space allocated for global unicast. Everything
// outside it (site-local, discard-only, NAT64 and other special ranges) is
// refused.
var globalUnicast6 = netip.MustParsePrefix("2000::/3")

// blockedPrefixes are non-public ranges that netip.Addr's classification
// methods do not cover: shared address space (which also holds the Tailscale
// CGNAT range), IETF protocol assignments (including Teredo), the 6to4 relay
// anycast range, the Azure host platform address, documentation and
// benchmarking ranges, class E, and 6to4.
var blockedPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("168.63.129.16/32"),
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("192.88.99.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("2001::/23"),
	netip.MustParsePrefix("2001:db8::/32"),
	netip.MustParsePrefix("2002::/16"),
	netip.MustParsePrefix("3fff::/20"),
}

// upstreamDialer dials proxy targets. Its Control hook runs on every
// connection attempt with the resolved address, so a hostname that resolves
// (or re-resolves) to an internal address is refused too.
var upstreamDialer = net.Dialer{
	Timeout: upstreamDialTimeout,
	Control: checkDestination,
}

// checkDestination is a net.Dialer Control function that refuses every
// destination except public unicast addresses on allowedPorts.
func checkDestination(_, address string, _ syscall.RawConn) error {
	host, portStr, err := net.SplitHostPort(address)
	if err != nil {
		return fmt.Errorf("%w: %s: %v", errForbiddenDestination, address, err)
	}
	// The dialer passes an IPv4-mapped address with a zone as an IPv4
	// address that keeps the zone ("1.1.1.1%1"), which netip rejects.
	if i := strings.IndexByte(host, '%'); i >= 0 {
		host = host[:i]
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return fmt.Errorf("%w: %s: %v", errForbiddenDestination, address, err)
	}
	port, err := strconv.ParseUint(portStr, 10, 16)
	if err != nil {
		return fmt.Errorf("%w: %s: %v", errForbiddenDestination, address, err)
	}
	if !allowedPorts[uint16(port)] {
		return fmt.Errorf("%w: port %d", errForbiddenDestination, port)
	}
	if !isPublicAddr(addr) {
		return fmt.Errorf("%w: address %s", errForbiddenDestination, addr)
	}
	return nil
}

func isPublicAddr(addr netip.Addr) bool {
	addr = addr.Unmap()
	if !addr.IsGlobalUnicast() || addr.IsPrivate() {
		return false
	}
	if addr.Is6() && !globalUnicast6.Contains(addr) {
		return false
	}
	for _, p := range blockedPrefixes {
		if p.Contains(addr) {
			return false
		}
	}
	return true
}
