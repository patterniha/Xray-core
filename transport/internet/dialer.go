package internet

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/xtls/xray-core/app/dns/types"
	"github.com/xtls/xray-core/app/outbound"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/dice"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/net/cnc"
	"github.com/xtls/xray-core/common/pipe"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/transport/internet/stat"
)

// Dialer is a stateful transport dialer instance bound to an outbound's stream settings.
type Dialer interface {
	Dial(ctx context.Context, dest net.Destination) (stat.Connection, error)
}

// NewDialerFunc constructs a transport dialer instance for the given stream settings.
type NewDialerFunc func(ctx context.Context, streamSettings *MemoryStreamConfig) (Dialer, error)

// DialFunc dials a network connection to a specific destination.
type DialFunc func(ctx context.Context, dest net.Destination, streamSettings *MemoryStreamConfig) (stat.Connection, error)

type dialFuncDialer struct {
	fn       DialFunc
	settings *MemoryStreamConfig
}

func (d dialFuncDialer) Dial(ctx context.Context, dest net.Destination) (stat.Connection, error) {
	return d.fn(ctx, dest, d.settings)
}

// DialerFromFunc adapts a stateless DialFunc into a NewDialerFunc.
func DialerFromFunc(fn DialFunc) NewDialerFunc {
	return func(_ context.Context, settings *MemoryStreamConfig) (Dialer, error) {
		return dialFuncDialer{fn: fn, settings: settings}, nil
	}
}

// DestIpAddress returns the ip of proxy server. It is useful in case of Android client, which prepare an IP before proxy connection is established
func DestIpAddress() net.IP {
	return effectiveSystemDialer.DestIpAddress()
}

var (
	dnsClient dns.Client
	obm       outbound.Manager
)

func LookupForIP(ctx context.Context, domain string, strategy DomainStrategy, localAddr net.Address) ([]net.IP, error) {
	if dnsClient == nil {
		return nil, errors.New("DNS client not initialized")
	}

	ips, _, err := dnsClient.LookupIP(ctx, domain, dns.IPOption{
		IPv4Enable: (localAddr == nil && strategy.PreferIP4()) || (localAddr != nil && localAddr.Family().IsIPv4() && (strategy.PreferIP4() || strategy.FallbackIP4())),
		IPv6Enable: (localAddr == nil && strategy.PreferIP6()) || (localAddr != nil && localAddr.Family().IsIPv6() && (strategy.PreferIP6() || strategy.FallbackIP6())),
	})
	{ // Resolve fallback
		if (len(ips) == 0 || err != nil) && strategy.HasFallback() && localAddr == nil {
			ips, _, err = dnsClient.LookupIP(ctx, domain, dns.IPOption{
				IPv4Enable: strategy.FallbackIP4(),
				IPv6Enable: strategy.FallbackIP6(),
			})
		}
	}

	if err == nil && len(ips) == 0 {
		return nil, dns.ErrEmptyResponse
	}
	return ips, err
}

func redirect(ctx context.Context, dst net.Destination, obt string, h outbound.Handler) net.Conn {
	errors.LogInfo(ctx, "redirecting request "+dst.String()+" to "+obt)
	ctx = session.ContextWithOutbound(ctx, &session.Outbound{Target: dst, Tag: obt})
	// The next outbound must write back through the pipe, even if it can splice.
	if inbound := session.InboundFromContext(ctx); inbound != nil {
		child := *inbound
		child.Conn, child.Timer = nil, nil
		child.CanSpliceCopy = 3
		ctx = session.ContextWithInbound(ctx, &child)
	}

	ur, uw := pipe.New(pipe.OptionsFromContext(ctx)...)
	dr, dw := pipe.New(pipe.OptionsFromContext(ctx)...)

	// The returned connection owns the link after dialing, including transport reconnects.
	go h.Dispatch(context.WithoutCancel(ctx), &buf.Link{Reader: ur, Writer: dw})
	var readerOpt cnc.ConnectionOption
	if dst.Network == net.Network_TCP {
		readerOpt = cnc.ConnectionOutputMulti(dr)
	} else {
		readerOpt = cnc.ConnectionOutputMultiUDP(dr)
	}
	nc := cnc.NewConnection(
		cnc.ConnectionInputMulti(uw),
		readerOpt,
		cnc.ConnectionOnClose(common.ChainedClosable{uw, dw}),
	)
	return nc
}

func checkAddressPortStrategy(ctx context.Context, dest net.Destination, sockopt *SocketConfig) (*net.Destination, error) {
	if sockopt.AddressPortStrategy == AddressPortStrategy_None {
		return nil, nil
	}
	newDest := dest
	var OverridePort, OverrideAddress bool
	var OverrideBy string
	switch sockopt.AddressPortStrategy {
	case AddressPortStrategy_SrvPortOnly:
		OverridePort = true
		OverrideAddress = false
		OverrideBy = "srv"
	case AddressPortStrategy_SrvAddressOnly:
		OverridePort = false
		OverrideAddress = true
		OverrideBy = "srv"
	case AddressPortStrategy_SrvPortAndAddress:
		OverridePort = true
		OverrideAddress = true
		OverrideBy = "srv"
	case AddressPortStrategy_TxtPortOnly:
		OverridePort = true
		OverrideAddress = false
		OverrideBy = "txt"
	case AddressPortStrategy_TxtAddressOnly:
		OverridePort = false
		OverrideAddress = true
		OverrideBy = "txt"
	case AddressPortStrategy_TxtPortAndAddress:
		OverridePort = true
		OverrideAddress = true
		OverrideBy = "txt"
	default:
		return nil, errors.New("unknown AddressPortStrategy")
	}

	if !dest.Address.Family().IsDomain() {
		return nil, nil
	}

	if OverrideBy == "srv" {
		errors.LogDebug(ctx, "query SRV record for "+dest.Address.String())
		parts := strings.SplitN(dest.Address.String(), ".", 3)
		if len(parts) != 3 {
			return nil, errors.New("invalid address format", dest.Address.String())
		}
		_, srvRecords, err := net.DefaultResolver.LookupSRV(ctx, parts[0][1:], parts[1][1:], parts[2])
		if err != nil {
			return nil, errors.New("failed to lookup SRV record").Base(err)
		}
		errors.LogDebug(ctx, "SRV record: "+fmt.Sprintf("addr=%s, port=%d, priority=%d, weight=%d", srvRecords[0].Target, srvRecords[0].Port, srvRecords[0].Priority, srvRecords[0].Weight))
		if OverridePort {
			newDest.Port = net.Port(srvRecords[0].Port)
		}
		if OverrideAddress {
			newDest.Address = net.ParseAddress(srvRecords[0].Target)
		}
		return &newDest, nil
	}
	if OverrideBy == "txt" {
		errors.LogDebug(ctx, "query TXT record for "+dest.Address.String())
		txtRecords, err := net.DefaultResolver.LookupTXT(ctx, dest.Address.String())
		if err != nil {
			errors.LogError(ctx, "failed to lookup SRV record: "+err.Error())
			return nil, errors.New("failed to lookup SRV record").Base(err)
		}
		for _, txtRecord := range txtRecords {
			errors.LogDebug(ctx, "TXT record: "+txtRecord)
			addr_s, port_s, _ := net.SplitHostPort(string(txtRecord))
			addr := net.ParseAddress(addr_s)
			port, err := net.PortFromString(port_s)
			if err != nil {
				continue
			}

			if OverridePort {
				newDest.Port = port
			}
			if OverrideAddress {
				newDest.Address = addr
			}
			return &newDest, nil
		}
	}
	return nil, nil
}

// DialSystem calls system dialer to create a network connection.
func DialSystem(ctx context.Context, dest net.Destination, sockopt *SocketConfig) (net.Conn, error) {
	var src net.Address
	var outboundName string
	var origTargetAddr net.Address
	if ob := session.OutboundFromContext(ctx); ob != nil {
		if sockopt == nil || len(sockopt.DialerProxy) == 0 {
			src = ob.Gateway
		}
		outboundName = ob.Name
		origTargetAddr = ob.OriginalTarget.Address
		if origTargetAddr == nil {
			origTargetAddr = ob.Target.Address
		}
	}
	if sockopt == nil {
		return effectiveSystemDialer.Dial(ctx, src, dest, sockopt)
	}

	race := handshakeRaceFor(ctx, dest)
	if race != nil && race.failed != nil {
		return dialSystemFallback(ctx, race.target, sockopt, nil, race.failed)
	}

	if newDest, err := checkAddressPortStrategy(ctx, dest, sockopt); err == nil && newDest != nil {
		errors.LogInfo(ctx, "replace destination with "+newDest.String())
		dest = *newDest
	}

	// Preserve the target (domain kept) for sockopt.Fallback, before the IP
	// resolution below overwrites dest.Address; the fallback outbound resolves it.
	fallbackDest := dest
	if race != nil {
		fallbackDest = race.target
	}

	if sockopt.DomainStrategy.HasStrategy() && dest.Address.Family().IsDomain() {
		finalStrategy := sockopt.DomainStrategy
		if outboundName == "freedom" && dest.Network == net.Network_UDP && origTargetAddr != nil && src == nil {
			finalStrategy = finalStrategy.GetDynamicStrategy(origTargetAddr.Family())
		}
		ips, err := LookupForIP(ctx, dest.Address.Domain(), finalStrategy, src)
		if err != nil {
			if sockopt.DomainStrategy.ForceIP() {
				errors.LogErrorInner(ctx, err, "failed to resolve ip for: ", dest.Address.Domain())
				// ForceIP but no IP resolved: optionally reach the domain through
				// an outbound that can resolve/route it itself.
				if sockopt.Fallback != nil && sockopt.Fallback.NoIpFallbackDialerProxy != "" {
					return dialThroughFallbackTag(ctx, fallbackDest, sockopt.Fallback.NoIpFallbackDialerProxy, err)
				}
				return nil, err
			}
			errors.LogInfoInner(ctx, err, "failed to resolve ip for: ", dest.Address.Domain(), ", but continue due to USEIP* strategy")
		} else if sockopt.HappyEyeballs == nil || sockopt.HappyEyeballs.TryDelayMs == 0 || sockopt.HappyEyeballs.MaxConcurrentTry == 0 || len(ips) < 2 || len(sockopt.DialerProxy) > 0 || dest.Network != net.Network_TCP {
			dest.Address = net.IPAddress(ips[dice.Roll(len(ips))])
			errors.LogInfo(ctx, "replace destination with "+dest.String())
		} else {
			conn, err := TcpRaceDial(ctx, src, ips, dest.Port, sockopt, dest.Address.String())
			if err == nil {
				conn = applyResponseFallback(ctx, fallbackDest, sockopt, conn)
			}
			return dialSystemFallback(ctx, fallbackDest, sockopt, conn, err)
		}
	}

	if len(sockopt.DialerProxy) > 0 {
		if obm == nil {
			return nil, errors.New("there is no outbound manager for dialerProxy")
		}
		h := obm.GetHandler(sockopt.DialerProxy)
		if h == nil {
			return nil, errors.New("there is no outbound handler for dialerProxy")
		}
		return redirect(ctx, dest, sockopt.DialerProxy, h), nil
	}

	conn, err := effectiveSystemDialer.Dial(ctx, src, dest, sockopt)
	if err == nil {
		conn = applyResponseFallback(ctx, fallbackDest, sockopt, conn)
	}
	if race != nil {
		return conn, err // the race takes the failedDial fallback once, after every attempt
	}
	return dialSystemFallback(ctx, fallbackDest, sockopt, conn, err)
}

// dialThroughFallbackTag reaches dest through the outbound registered under tag,
// reusing the dialer_proxy redirect machinery. cause (what triggered the
// fallback) is chained into any error. Shared by the sockopt.Fallback paths.
func dialThroughFallbackTag(ctx context.Context, dest net.Destination, tag string, cause error) (net.Conn, error) {
	if obm == nil {
		return nil, errors.New("there is no outbound manager for sockopt.fallback").Base(cause)
	}
	h := obm.GetHandler(tag)
	if h == nil {
		return nil, errors.New("there is no outbound handler for sockopt.fallback tag: ", tag).Base(cause)
	}
	errors.LogInfo(ctx, "sockopt.fallback: reaching ", dest, " through ", tag, " after: ", cause)
	// The fallback outbound's own dials are not part of a handshake race.
	ctx = context.WithValue(ctx, handshakeRaceKey{}, nil)
	return redirect(ctx, dest, tag, h), nil
}

// dialSystemFallback applies sockopt.Fallback.FailedDialFallbackDialerProxy. When
// a direct system dial has failed (the TCP handshake failed, or every Happy
// Eyeballs attempt did), it reaches dest through that outbound instead of
// returning the error. With no fallback configured, on a successful dial, or
// when ctx is done (the dial was canceled, so the caller is gone), it returns
// (conn, err) unchanged.
func dialSystemFallback(ctx context.Context, dest net.Destination, sockopt *SocketConfig, conn net.Conn, err error) (net.Conn, error) {
	if err == nil || ctx.Err() != nil || sockopt == nil || sockopt.Fallback == nil || sockopt.Fallback.FailedDialFallbackDialerProxy == "" {
		return conn, err
	}
	return dialThroughFallbackTag(ctx, dest, sockopt.Fallback.FailedDialFallbackDialerProxy, err)
}

func InitSystemDialer(dc dns.Client, om outbound.Manager) {
	dnsClient = dc
	obm = om
}

var skippedDNSServers atomic.Pointer[[]netip.Addr]

// SkipDNSServers has the queries Xray sends to the system's DNS servers on its
// own, like those of localdns, skip servers until it is called again. The DNS
// servers of a TUN are only meant for what goes through it: queried by Xray
// itself they lead back into it, or nowhere.
func SkipDNSServers(servers []netip.Addr) {
	skipped := make([]netip.Addr, len(servers))
	for i, server := range servers {
		skipped[i] = server.Unmap()
	}
	skippedDNSServers.Store(&skipped)
}

// IsSkippedDNSServer reports whether address, a DNS server as host:port, is to
// be skipped, see SkipDNSServers.
func IsSkippedDNSServer(address string) bool {
	skipped := skippedDNSServers.Load()
	if skipped == nil {
		return false
	}
	server, err := netip.ParseAddrPort(address)
	return err == nil && slices.Contains(*skipped, server.Addr().Unmap())
}

type result struct {
	err   error
	conn  net.Conn
	index int
}

// raceAttempt makes one connection attempt of a racing dial to the given IP.
type raceAttempt func(ctx context.Context, ip net.IP) (net.Conn, error)

func TcpRaceDial(ctx context.Context, src net.Address, ips []net.IP, port net.Port, sockopt *SocketConfig, domain string) (net.Conn, error) {
	return raceDial(ctx, ips, sockopt, domain, func(ctx context.Context, ip net.IP) (net.Conn, error) {
		return effectiveSystemDialer.Dial(ctx, src, net.Destination{Address: net.IPAddress(ip), Network: net.Network_TCP, Port: port}, sockopt)
	})
}

func raceDial(ctx context.Context, ips []net.IP, sockopt *SocketConfig, domain string, attempt raceAttempt) (net.Conn, error) {
	if len(ips) < 2 {
		panic("at least 2 ips is required to race dial")
	}

	prioritizeIPv6 := sockopt.HappyEyeballs.PrioritizeIpv6
	interleave := sockopt.HappyEyeballs.Interleave
	tryDelayMs := time.Duration(sockopt.HappyEyeballs.TryDelayMs) * time.Millisecond
	maxConcurrentTry := sockopt.HappyEyeballs.MaxConcurrentTry
	assuranceFirstInterleave := sockopt.HappyEyeballs.AssuranceFirstInterleave

	ips = sortIPs(ips, prioritizeIPv6, interleave, assuranceFirstInterleave)
	newCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	resultCh := make(chan *result, len(ips))
	nextTryIndex := 0
	activeNum := uint32(0)
	timer := time.NewTimer(0)
	var winConn net.Conn
	errors.LogDebug(ctx, "happy eyeballs racing dial for ", domain, " with IPs ", ips)
	for {
		select {
		case r := <-resultCh:
			activeNum--
			select {
			case <-ctx.Done():
				cancel()
				timer.Stop()
				if winConn != nil {
					winConn.Close()
				}
				if r.conn != nil {
					r.conn.Close()
				}
				if activeNum == 0 {
					return nil, ctx.Err()
				}
				continue
			default:
				if r.conn != nil {
					cancel()
					timer.Stop()
					if winConn == nil {
						winConn = r.conn
						errors.LogDebug(ctx, "happy eyeballs established connection for ", domain, " with IP ", ips[r.index])
					} else {
						r.conn.Close()
					}
				}
				if winConn != nil && activeNum == 0 {
					return winConn, nil
				}
				if winConn != nil {
					continue
				}
				if nextTryIndex < len(ips) {
					timer.Reset(0)
					continue
				}
				if activeNum == 0 {
					errors.LogDebugInner(ctx, r.err, "happy eyeballs no connection established for ", domain)
					return nil, r.err
				}
				timer.Stop()
				continue
			}

		case <-timer.C:
			if nextTryIndex == len(ips) || activeNum == maxConcurrentTry {
				panic("impossible situation")
			}
			go tryDial(newCtx, attempt, ips[nextTryIndex], nextTryIndex, resultCh)
			activeNum++
			nextTryIndex++
			if nextTryIndex == len(ips) || activeNum == maxConcurrentTry {
				timer.Stop()
			} else {
				timer.Reset(tryDelayMs)
			}
			continue
		}
	}
}

// sortIPs sort IPs according to rfc 8305.
func sortIPs(ips []net.IP, prioritizeIPv6 bool, interleave uint32, assuranceFirstInterleave bool) []net.IP {
	if len(ips) == 0 {
		return ips
	}
	ip4 := make([]net.IP, 0, len(ips))
	ip6 := make([]net.IP, 0, len(ips))
	for _, ip := range ips {
		parsedIp := net.IPAddress(ip).IP()
		if len(parsedIp) == net.IPv4len {
			ip4 = append(ip4, parsedIp)
		} else {
			ip6 = append(ip6, parsedIp)
		}
	}

	if assuranceFirstInterleave {
		// Append each family's original IPs until there are at least interleave
		// of them, so that its first turn tries interleave IPs and every IP
		// appears the same number of times.
		initialIP4, initialIP6 := ip4, ip6
		for len(initialIP4) > 0 && uint32(len(ip4)) < interleave {
			ip4 = append(ip4, initialIP4...)
		}
		for len(initialIP6) > 0 && uint32(len(ip6)) < interleave {
			ip6 = append(ip6, initialIP6...)
		}
		if len(ip6) == 0 {
			return ip4
		}
		if len(ip4) == 0 {
			return ip6
		}
	}

	if len(ip4) == 0 || len(ip6) == 0 {
		return ips
	}

	newIPs := make([]net.IP, 0, len(ips))
	consumeIP4 := 0
	consumeIP6 := 0
	consumeTurn := uint32(0)
	ip4turn := true
	if prioritizeIPv6 {
		ip4turn = false
	}
	for {
		if ip4turn {
			newIPs = append(newIPs, ip4[consumeIP4])
			consumeIP4++
			if consumeIP4 == len(ip4) {
				newIPs = append(newIPs, ip6[consumeIP6:]...)
				break
			}
			consumeTurn++
			if consumeTurn == interleave {
				ip4turn = false
				consumeTurn = uint32(0)
			}
		} else {
			newIPs = append(newIPs, ip6[consumeIP6])
			consumeIP6++
			if consumeIP6 == len(ip6) {
				newIPs = append(newIPs, ip4[consumeIP4:]...)
				break
			}
			consumeTurn++
			if consumeTurn == interleave {
				ip4turn = true
				consumeTurn = uint32(0)
			}
		}
	}

	return newIPs
}

func tryDial(ctx context.Context, attempt raceAttempt, ip net.IP, index int, resultCh chan<- *result) {
	conn, err := attempt(ctx, ip)
	select {
	case <-ctx.Done():
		if conn != nil {
			conn.Close()
		}
		resultCh <- &result{err: ctx.Err(), index: index}
		return
	default:
		if err != nil {
			resultCh <- &result{err: err, index: index}
			return
		}
		resultCh <- &result{conn: conn, index: index}
		return
	}
}

// DialTCPWithHandshake dials a TCP connection to dest through FinalMask (if any)
// and the system dialer, and then passes it to handshake, which wraps it with
// TLS or REALITY and returns the connection ready for the transport. handshake
// is nil when the transport uses neither TLS nor REALITY.
//
// When happyEyeballs.successDefinition is tlsHandshakeComplete and dest is a
// domain resolving to several IPs, each IP is tried through the TCP dial,
// FinalMask and handshake, and the first connection that completes the
// handshake wins, as recommended in section 6.1 of
// https://datatracker.ietf.org/doc/draft-ietf-happy-happyeyeballs-v3/.
// handshake is called once per attempt and must build TLS or REALITY from dest
// rather than from the address of the connection it is given. sockopt.fallback
// is given the race's target (domain kept) rather than the IP being tried, and
// its failedDial fallback runs once, when no attempt could connect.
func DialTCPWithHandshake(ctx context.Context, dest net.Destination, streamSettings *MemoryStreamConfig, handshake func(context.Context, net.Conn) (net.Conn, error)) (net.Conn, error) {
	dialTCP := streamSettings.FinalMask.DialTCP

	if handshake == nil {
		// Without TLS or REALITY, DialSystem races TCP connections as usual.
		conn, err := dialTCP(ctx, dest)
		if err != nil {
			return nil, errors.New("failed to dial to dest").Base(err)
		}
		return conn, nil
	}

	if ips, target := handshakeRaceIPs(ctx, dest, streamSettings.SocketSettings); ips != nil {
		var connected atomic.Bool // some attempt's TCP dial succeeded
		conn, err := raceDial(ctx, ips, streamSettings.SocketSettings, dest.Address.String(), func(ctx context.Context, ip net.IP) (net.Conn, error) {
			ipDest := net.TCPDestination(net.IPAddress(ip), target.Port)
			ctx = context.WithValue(ctx, handshakeRaceKey{}, &handshakeRace{dest: ipDest, target: target})
			return handshakeTryDial(ctx, ipDest, func(ctx context.Context, dest net.Destination) (net.Conn, error) {
				conn, err := dialTCP(ctx, dest)
				if err == nil {
					connected.Store(true)
				}
				return conn, err
			}, handshake)
		})
		fallback := streamSettings.SocketSettings.Fallback
		if err == nil || connected.Load() || ctx.Err() != nil || fallback == nil || fallback.FailedDialFallbackDialerProxy == "" {
			return conn, err
		}
		// No attempt could connect: take the failedDial fallback once, to the
		// race's target, as DialSystem does after a TCP race.
		ctx = context.WithValue(ctx, handshakeRaceKey{}, &handshakeRace{dest: target, target: target, failed: err})
		if conn, err = dialTCP(ctx, target); err != nil {
			return nil, errors.New("failed to dial to dest").Base(err)
		}
		return handshake(ctx, conn)
	}

	conn, err := dialTCP(ctx, dest)
	if err != nil {
		return nil, errors.New("failed to dial to dest").Base(err)
	}
	return handshake(ctx, conn)
}

// handshakeRaceKey is the context key of a *handshakeRace.
type handshakeRaceKey struct{}

// handshakeRace marks the DialSystem call of a TLS handshake race (see
// DialTCPWithHandshake) that dials dest: sockopt.fallback is given target (the
// race's destination, domain kept) instead of the IP being tried, and the
// failedDial fallback is left to the race. failed is set when no attempt could
// connect, and DialSystem then goes straight to that fallback.
type handshakeRace struct {
	dest   net.Destination
	target net.Destination
	failed error
}

// handshakeRaceFor returns the handshake race mark for dialing dest, if any.
func handshakeRaceFor(ctx context.Context, dest net.Destination) *handshakeRace {
	if race, ok := ctx.Value(handshakeRaceKey{}).(*handshakeRace); ok && race.dest == dest {
		return race
	}
	return nil
}

// handshakeRaceIPs returns the IPs to race TLS handshakes over, with the
// destination they serve, or nil if dest should be dialed as usual. It mirrors
// the conditions under which DialSystem races TCP connections.
func handshakeRaceIPs(ctx context.Context, dest net.Destination, sockopt *SocketConfig) ([]net.IP, net.Destination) {
	if sockopt == nil || sockopt.HappyEyeballs == nil || sockopt.HappyEyeballs.SuccessDefinition != HappyEyeballsConfig_TlsHandshakeComplete ||
		sockopt.HappyEyeballs.TryDelayMs == 0 || sockopt.HappyEyeballs.MaxConcurrentTry == 0 ||
		len(sockopt.DialerProxy) > 0 || dest.Network != net.Network_TCP || !sockopt.DomainStrategy.HasStrategy() {
		return nil, dest
	}
	if newDest, err := checkAddressPortStrategy(ctx, dest, sockopt); err == nil && newDest != nil {
		dest = *newDest
	}
	if !dest.Address.Family().IsDomain() {
		return nil, dest
	}
	var src net.Address
	if ob := session.OutboundFromContext(ctx); ob != nil {
		src = ob.Gateway
	}
	ips, err := LookupForIP(ctx, dest.Address.Domain(), sockopt.DomainStrategy, src)
	if err != nil || len(ips) < 2 {
		// DialSystem resolves dest again and handles the error or the single IP.
		return nil, dest
	}
	return ips, dest
}

// handshakeTryDial makes one attempt of a TLS handshake race to dest, which
// holds the IP being tried.
func handshakeTryDial(ctx context.Context, dest net.Destination, dialTCP func(context.Context, net.Destination) (net.Conn, error), handshake func(context.Context, net.Conn) (net.Conn, error)) (net.Conn, error) {
	rawConn, err := dialTCP(ctx, dest)
	if err != nil {
		err = errors.New("failed to dial TCP to ", dest.Address).Base(err)
		errors.LogDebugInner(ctx, err, "happy eyeballs attempt failed")
		return nil, err
	}

	// An attempt that loses the race is stopped by closing its connection,
	// which ends whatever stage it is in, including FinalMask wrappers, which
	// take no context.
	stop := context.AfterFunc(ctx, func() { rawConn.Close() })
	conn, err := handshake(ctx, rawConn)
	if err == nil {
		// Some transports leave the handshake to the first write; the race has
		// to finish it here.
		if c, ok := conn.(interface{ HandshakeContext(context.Context) error }); ok {
			if err = c.HandshakeContext(ctx); err != nil {
				conn.Close()
			}
		}
	}
	if !stop() {
		// Another attempt has won or the dial was canceled, and the connection
		// has been closed.
		if err == nil {
			err = errors.New("completed handshake with ", dest.Address, " after the race ended").Base(ctx.Err())
		} else {
			err = errors.New("handshake with ", dest.Address, " did not complete before the race ended").Base(ctx.Err())
		}
		errors.LogDebugInner(ctx, err, "happy eyeballs attempt failed")
		return nil, err
	}
	if err != nil {
		// The connection is left to handshake as it would be without the race,
		// e.g. REALITY keeps using it after a failed verification.
		err = errors.New("failed to complete handshake with ", dest.Address).Base(err)
		errors.LogDebugInner(ctx, err, "happy eyeballs attempt failed")
		return nil, err
	}
	return conn, nil
}
