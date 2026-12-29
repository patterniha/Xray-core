package internet

import (
	"context"
	go_errors "errors"
	"runtime"
	"slices"
	"sync"
	"syscall"
	"time"

	"github.com/xtls/xray-core/app/dns/types"
	"github.com/xtls/xray-core/app/outbound"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/transport/internet/decoy"
)

var (
	Controllers           []func(network, address string, c syscall.RawConn) error
	ControllersLock       sync.Mutex
	effectiveSystemDialer SystemDialer = &DefaultSystemDialer{}
)

var decoyUDPWarning sync.Once

type SystemDialer interface {
	Dial(ctx context.Context, source net.Address, destination net.Destination, sockopt *SocketConfig) (net.Conn, error)
	DestIpAddress() net.IP
}

type DefaultSystemDialer struct {
	dns dns.Client
	obm outbound.Manager
}

func resolveSrcAddr(network net.Network, src net.Address) net.Addr {
	if src == nil || src == net.AnyIP {
		return nil
	}

	if network == net.Network_TCP {
		return &net.TCPAddr{
			IP:   src.IP(),
			Port: 0,
		}
	}

	return &net.UDPAddr{
		IP:   src.IP(),
		Port: 0,
	}
}

func (d *DefaultSystemDialer) Dial(ctx context.Context, src net.Address, dest net.Destination, sockopt *SocketConfig) (net.Conn, error) {
	// dialMode is a ";"-separated list of options, parsed (and validated) before the dial.
	// An option that needs pre-dial changes would change a copy of sockopt, not sockopt
	// itself, since every dial of the outbound shares it.
	var dialOpts *dialModeOptions
	if dialMode := sockopt.GetDialMode(); dialMode != "" {
		opts, err := parseDialMode(dialMode)
		if err != nil {
			return nil, err
		}
		dialOpts = opts
	}

	conn, err := d.DialInitial(ctx, src, dest, sockopt)
	if err != nil {
		return conn, err
	}

	if dialOpts != nil && dialOpts.fakeSni != nil {
		if dest.Network != net.Network_TCP {
			decoyUDPWarning.Do(func() {
				errors.LogWarning(ctx, `dialMode "Decoy222" acts on TCP only: UDP and QUIC connections (h3, Hysteria) are sent as they are`)
			})
			return conn, nil
		}
		var wrapped net.Conn
		if dialOpts.fakeSni.Embedded() {
			wrapped, err = newEmbedConn(ctx, conn, dialOpts.fakeSni, func(ctx context.Context) (net.Conn, error) {
				server := net.DestinationFromAddr(conn.RemoteAddr())
				return d.DialInitial(ctx, src, server, sockopt)
			})
		} else {
			ControllersLock.Lock()
			controllers := slices.Clone(Controllers)
			ControllersLock.Unlock()
			wrapped, err = decoy.NewConn(ctx, conn, dialOpts.fakeSni, controllers)
		}
		if err != nil {
			conn.Close()
			return nil, err
		}
		return wrapped, nil
	}

	// Apply the oob and ttl options for the connection's remote IP family to its first
	// writes, through one final writer. TCP only; UDP is left as is, and at most one oob
	// and one ttl option match a given family.
	if dialOpts != nil && dest.Network == net.Network_TCP {
		ipv6 := addrIsIPv6(conn.RemoteAddr())
		oob, ttl := forFamily(dialOpts.oob, ipv6), forFamily(dialOpts.ttl, ipv6)
		if len(oob) > 0 || len(ttl) > 0 {
			conn = newDialModeConn(conn, oob, ttl, ipv6)
		}
	}
	return conn, err
}

func (d *DefaultSystemDialer) DialInitial(ctx context.Context, src net.Address, dest net.Destination, sockopt *SocketConfig) (net.Conn, error) {
	errors.LogDebug(ctx, "dialing to "+dest.String())

	if dest.Network == net.Network_UDP {
		destAddr, err := net.ResolveUDPAddr("udp", dest.NetAddr())
		if err != nil {
			return nil, err
		}
		srcAddr := resolveSrcAddr(net.Network_UDP, src)
		if srcAddr == nil {
			// some OS don't support mapped IPv4 dual stack
			// and need to select 0.0.0.0 or [::] manually based on the destination
			wildcard := net.AnyIP.IP()
			if destAddr.IP.To4() == nil {
				wildcard = net.AnyIPv6.IP()
			}
			srcAddr = &net.UDPAddr{
				IP:   wildcard,
				Port: 0,
			}
		}
		var lc net.ListenConfig
		if sockopt != nil || len(Controllers) > 0 {
			lc.Control = func(network, _ string, c syscall.RawConn) error {
				// ListenPacket supplies a local address; dialer controllers need the destination.
				for _, ctl := range Controllers {
					if err := ctl(network, destAddr.String(), c); err != nil {
						return errors.New("failed to apply external controller").Base(err)
					}
				}
				if sockopt != nil {
					var sockErr, controlErr error
					controlErr = c.Control(func(fd uintptr) {
						if sockErr = applyOutboundSocketOptions(network, destAddr.String(), fd, sockopt); sockErr != nil {
							errors.LogInfoInner(ctx, sockErr, "failed to apply socket options")
						}
					})
					if _, ok := sockErr.(*BindError); ok {
						return sockErr
					}
					return controlErr
				}
				return nil
			}
		}
		packetConn, err := lc.ListenPacket(ctx, srcAddr.Network(), srcAddr.String())
		var bindErr *BindError
		if err != nil && runtime.GOOS == "windows" && go_errors.As(err, &bindErr) {
			// Keep dual-stack UDP when possible. If the interface cannot bind both
			// families, retry a socket that cannot send on the unbound family.
			network := "udp6"
			if destAddr.IP.To4() != nil {
				network = "udp4"
			}
			packetConn, err = lc.ListenPacket(ctx, network, srcAddr.String())
		}
		if err == nil && runtime.GOOS == "darwin" {
			packetConn, err = avoidDarwinTunUDPPort(ctx, packetConn, func() (net.PacketConn, error) {
				return lc.ListenPacket(ctx, srcAddr.Network(), srcAddr.String())
			})
		}
		if err != nil {
			return nil, err
		}
		return &net.PacketConnWrapper{
			PacketConn: packetConn,
			Dest:       destAddr,
		}, nil
	}
	// Chrome defaults
	keepAliveConfig := net.KeepAliveConfig{
		Enable:   true,
		Idle:     45 * time.Second,
		Interval: 45 * time.Second,
		Count:    -1,
	}
	keepAlive := time.Duration(0)
	handshakeTimeout := 16 * time.Second
	if sockopt != nil {
		if sockopt.TcpKeepAliveIdle*sockopt.TcpKeepAliveInterval < 0 {
			return nil, errors.New("invalid TcpKeepAliveIdle or TcpKeepAliveInterval value: ", sockopt.TcpKeepAliveIdle, " ", sockopt.TcpKeepAliveInterval)
		}
		if sockopt.TcpKeepAliveIdle < 0 || sockopt.TcpKeepAliveInterval < 0 {
			keepAlive = -1
			keepAliveConfig.Enable = false
		}
		if sockopt.TcpKeepAliveIdle > 0 {
			keepAliveConfig.Idle = time.Duration(sockopt.TcpKeepAliveIdle) * time.Second
		}
		if sockopt.TcpKeepAliveInterval > 0 {
			keepAliveConfig.Interval = time.Duration(sockopt.TcpKeepAliveInterval) * time.Second
		}
		// A positive count sets TCP_KEEPCNT; 0/unset leaves Count at -1 (OS default).
		// Go applies this on every platform that supports it and no-ops elsewhere.
		if sockopt.TcpKeepAliveCount > 0 {
			keepAliveConfig.Count = int(sockopt.TcpKeepAliveCount)
		}
		// tcpHandshakeTimeout (ms) overrides the default 16s connect deadline; 0/unset keeps it.
		if sockopt.TcpHandshakeTimeout > 0 {
			handshakeTimeout = time.Duration(sockopt.TcpHandshakeTimeout) * time.Millisecond
		}
	}
	dialer := &net.Dialer{
		Timeout:         handshakeTimeout,
		LocalAddr:       resolveSrcAddr(dest.Network, src),
		KeepAlive:       keepAlive,
		KeepAliveConfig: keepAliveConfig,
	}

	if sockopt != nil || len(Controllers) > 0 {
		if sockopt != nil && sockopt.TcpMptcp {
			dialer.SetMultipathTCP(true)
		}
		dialer.Control = func(network, address string, c syscall.RawConn) error {
			for _, ctl := range Controllers {
				if err := ctl(network, address, c); err != nil {
					return errors.New("failed to apply external controller").Base(err)
				}
			}
			if sockopt != nil {
				var sockErr, controlErr error
				controlErr = c.Control(func(fd uintptr) {
					if sockErr = applyOutboundSocketOptions(network, address, fd, sockopt); sockErr != nil {
						errors.LogInfoInner(ctx, sockErr, "failed to apply socket options")
					}
				})
				if _, ok := sockErr.(*BindError); ok {
					return sockErr
				}
				return controlErr
			}
			return nil
		}
	}

	return dialer.DialContext(ctx, dest.Network.SystemString(), dest.NetAddr())
}

func (d *DefaultSystemDialer) DestIpAddress() net.IP {
	return nil
}

// avoidDarwinTunUDPPort rebinds once if a wildcard outbound UDP socket on
// Darwin landed on the TUN flow's own source port. Keeping the first socket
// open during the retry forces the kernel to pick a different port so late
// utun replies cannot loop back into this socket after the local app closes.
func avoidDarwinTunUDPPort(ctx context.Context, packetConn net.PacketConn, rebind func() (net.PacketConn, error)) (net.PacketConn, error) {
	inbound := session.InboundFromContext(ctx)
	if inbound == nil || inbound.Name != "tun" || inbound.Source.Network != net.Network_UDP || inbound.Source.Port == 0 {
		return packetConn, nil
	}
	addr, ok := packetConn.LocalAddr().(*net.UDPAddr)
	if !ok || !addr.IP.IsUnspecified() || addr.Port != int(inbound.Source.Port) {
		return packetConn, nil
	}
	next, err := rebind()
	packetConn.Close()
	return next, err
}

type SystemDialerAdapter interface {
	Dial(network string, address string) (net.Conn, error)
}

type SimpleSystemDialer struct {
	adapter SystemDialerAdapter
}

func WithAdapter(dialer SystemDialerAdapter) SystemDialer {
	return &SimpleSystemDialer{
		adapter: dialer,
	}
}

func (v *SimpleSystemDialer) Dial(ctx context.Context, src net.Address, dest net.Destination, sockopt *SocketConfig) (net.Conn, error) {
	return v.adapter.Dial(dest.Network.SystemString(), dest.NetAddr())
}

func (d *SimpleSystemDialer) DestIpAddress() net.IP {
	return nil
}

// UseAlternativeSystemDialer replaces the current system dialer with a given one.
// Caller must ensure there is no race condition.
//
// xray:api:stable
func UseAlternativeSystemDialer(dialer SystemDialer) {
	if dialer == nil {
		dialer = &DefaultSystemDialer{}
	}
	effectiveSystemDialer = dialer
}

// RegisterDialerController adds a controller to the effective system dialer.
// The controller can be used to operate on file descriptors before they are put into use.
// It receives the network and resolved remote address, as in net.Dialer.Control.
// It only works when effective dialer is the default dialer.
//
// xray:api:beta
func RegisterDialerController(ctl func(network, address string, c syscall.RawConn) error) error {
	if ctl == nil {
		return errors.New("nil listener controller")
	}

	ControllersLock.Lock()
	Controllers = append(Controllers, ctl)
	ControllersLock.Unlock()

	_, ok := effectiveSystemDialer.(*DefaultSystemDialer)
	if !ok {
		return errors.New("RegisterListenerController not supported in custom dialer")
	}

	return nil
}

type FakePacketConn struct {
	net.Conn
}

func (c *FakePacketConn) ReadFrom(p []byte) (n int, addr net.Addr, err error) {
	n, err = c.Read(p)
	switch a := c.Conn.RemoteAddr().(type) {
	case *net.UDPAddr:
		if a != nil {
			return n, a, err
		}
	case *net.TCPAddr:
		if a != nil {
			return n, &net.UDPAddr{IP: a.IP, Port: a.Port}, err
		}
	}
	return n, &net.UDPAddr{IP: []byte{0, 0, 0, 0}}, err
}

func (c *FakePacketConn) WriteTo(p []byte, _ net.Addr) (n int, err error) {
	return c.Write(p)
}

func (c *FakePacketConn) LocalAddr() net.Addr {
	return &net.UDPAddr{IP: []byte{0, 0, 0, 0}}
}
