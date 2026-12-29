package internet

import (
	"strconv"
	"strings"

	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet/decoy"
)

// dialMode is a ";"-separated list of options applied to the first writes of a dialed TCP
// connection; unknown options are rejected before any dial. The options are the "oob" and
// "ttl" families below. An "oob" and a "ttl" option can be used together, and then each
// leading write gets both its oob step and its ttl step, e.g. "oob.9,8;ttl.1,10" sends the
// first write with TTL 1 and urgent byte 9, the second with TTL 10 and urgent byte 8, and
// the rest normally.
const dialModeSeparator = ";"

// The "oob" options append one byte to each of the first writes and flag that write as
// urgent (TCP out-of-band) data, using the i-th listed byte for the i-th write, then stop
// (later writes pass through untouched). Each byte is 0..255: "oob.0" appends 0x00 to the
// first write only; "oob.0,32,65" appends 0x00, 0x20, 0x41 to the first three writes.
// Each urgent write after the first waits until the peer has acknowledged everything sent
// so far (where the OS reports it: Windows 10 1703+, Linux, Android and macOS), so it
// reaches the peer about a round trip after the previous urgent byte, never before it: the
// peer keeps one urgent mark, and a newer one that arrives before its program has read up
// to the older byte leaves that byte in the stream. The fragment pieces of a ClientHello,
// for example, then go out about a round trip apart. The acknowledgment is checked every
// 30 ms; when it hasn't come after 5 s, the write fails.
//
// The "ttl" options send each of the first writes with its own IP TTL (the hop limit, for
// IPv6), using the i-th listed value (1..255) for the i-th write. The TTL goes back to the
// connection's default 1 ms after that write, when its data has normally left the socket
// (a warning is logged if it hasn't), so later writes and every retransmission use the
// default: "ttl.1,10" sends the first write with TTL 1 and the second with TTL 10.
//
// In either list, "_" in place of a value leaves that write untouched while still counting
// as one of the leading writes, so "oob.0,_,12" tags the first and third writes and sends
// the second as is.
//
// "oob"/"ttl" apply to any remote IP family; "oob4"/"ttl4" only when the dialed
// connection's remote IP is IPv4; "oob6"/"ttl6" only when it is IPv6. "oob" can't be
// combined with "oob4"/"oob6", nor "ttl" with "ttl4"/"ttl6", e.g. "oob4.0,0;oob6.5,_,8"
// sends oob.0,0 on IPv4 and oob.5,_,8 on IPv6.
//
// "Decoy222.[strict.][transmitfile.][hello|swap|hex|get|post|embed.][1..255|ipopt|md5.]<name or hex>"
// sends the first bytes of a TLS ClientHello as a decoy that reaches the middlebox but dies
// before the server, then the rest; the first bytes, now the real ones, go out once the
// server reports them missing. Linux, Android and Windows, no root (embed: any OS):
// "Decoy222.chatgpt.com", "Decoy222.swap.17.chatgpt.com". On Windows as administrator the
// decoy goes by the WinDivert driver xray carries (x86 only), which md5 needs; transmitfile,
// named after the function used before, turns the driver off.
// hello, swap and hex cut the real ClientHello into TLS records: where the decoy ends, because
// some firewalls want another TLS record after it, and in the middle of the real server name,
// because others read the later packets too. A ClientHello that is not longer than the decoy
// gets more cuts, each makes it 5 bytes longer. get and post don't cut, some servers refuse a
// ClientHello in more than one record. A hex decoy under 11 bytes leaves no room for a record
// where it ends, then only the name is cut. For a ClientHello that does not allow hello or swap
// the other one is used, unless strict. embed without a TTL begins with 1. When a connection gets
// no answer, it looks for a TTL that works, up to 8, and sends the ClientHello again.
// A firewall that did not see the decoy, or does not allow its name for this IP, may let the
// handshake through and stop the connection some packets later. Such a connection is closed after
// 6 to 12 s with a warning, unless tcpUserTimeout is set.
//
// Not with "oob" or "ttl", and not under a finalmask that splits the ClientHello (fragment).
const (
	oobDialModeName      = "oob"
	ttlDialModeName      = "ttl"
	decoy222DialModeName = "Decoy222"
)

// dialModePassthroughToken, in place of a value in a list, leaves the write at its
// position untouched.
const dialModePassthroughToken = "_"

// dialStep is one entry of an oob or ttl list: the value for that write (the byte to
// append for oob, the TTL for ttl) or, for dialModePassthroughToken, a passthrough that
// leaves the write as is.
type dialStep struct {
	passthrough bool
	v           byte
}

// dialModeOption is one parsed option: an IP-family filter plus the per-write steps.
type dialModeOption struct {
	onlyIPv4 bool
	onlyIPv6 bool
	steps    []dialStep
}

// appliesTo reports whether this option applies to a connection whose remote IP is IPv6
// (ipv6) or IPv4 (!ipv6). An unfiltered option applies to both.
func (o dialModeOption) appliesTo(ipv6 bool) bool {
	switch {
	case o.onlyIPv4:
		return !ipv6
	case o.onlyIPv6:
		return ipv6
	default:
		return true
	}
}

// dialModeOptions holds the parsed oob, ttl and Decoy222 options of a dialMode.
type dialModeOptions struct {
	oob     []dialModeOption
	ttl     []dialModeOption
	fakeSni *decoy.Option
}

// CheckDialMode returns the Decoy222 option of a dialMode, or nil without one.
func CheckDialMode(dialMode string) (*decoy.Option, error) {
	if !strings.Contains(strings.ToLower(dialMode), strings.ToLower(decoy222DialModeName)) {
		return nil, nil
	}
	opts, err := parseDialMode(dialMode)
	if err != nil {
		return nil, err
	}
	return opts.fakeSni, nil
}

// parseDialMode splits a dialMode into its ";"-separated options and parses each. Within
// the oob options, and within the ttl options, the unfiltered form can't be combined with
// the IPv4/IPv6 forms, and each IP family can carry at most one option.
func parseDialMode(dialMode string) (*dialModeOptions, error) {
	opts := &dialModeOptions{}
	seen := map[string]bool{} // option name plus family, e.g. "oob", "ttl4"
	for _, entry := range strings.Split(dialMode, dialModeSeparator) {
		if value, ok := strings.CutPrefix(entry, decoy222DialModeName+"."); ok {
			if opts.fakeSni, ok = decoy.Parse(value); !ok || seen[decoy222DialModeName] {
				return nil, errors.New(`invalid dialMode, want "Decoy222.[strict.][transmitfile.][hello|swap|hex|get|post|embed.][1..255|ipopt|md5.]<name or hex>" once: `, dialMode)
			}
			seen[decoy222DialModeName] = true
			continue
		}
		name, family, list, ok := splitDialModeOption(entry)
		if !ok {
			return nil, errors.New("unsupported dialMode: ", dialMode)
		}
		if seen[name+family] {
			return nil, errors.New("duplicate ", name+family, " option in dialMode: ", dialMode)
		}
		seen[name+family] = true
		minValue := 0
		if name == ttlDialModeName {
			minValue = 1
		}
		steps, err := parseDialModeList(list, minValue, dialMode)
		if err != nil {
			return nil, err
		}
		o := dialModeOption{onlyIPv4: family == "4", onlyIPv6: family == "6", steps: steps}
		if name == oobDialModeName {
			opts.oob = append(opts.oob, o)
		} else {
			opts.ttl = append(opts.ttl, o)
		}
	}
	for _, name := range []string{oobDialModeName, ttlDialModeName} {
		if seen[name] && (seen[name+"4"] || seen[name+"6"]) {
			return nil, errors.New(`dialMode: "`, name, `" can't be combined with "`, name, `4"/"`, name, `6": `, dialMode)
		}
	}
	if opts.fakeSni != nil && len(seen) > 1 {
		return nil, errors.New(`dialMode: "Decoy222" can't be combined with "oob" or "ttl": `, dialMode)
	}
	return opts, nil
}

// splitDialModeOption splits "<name>[4|6].<list>" into its name, its IP family ("", "4"
// or "6") and its list.
func splitDialModeOption(entry string) (name, family, list string, ok bool) {
	head, list, found := strings.Cut(entry, ".")
	if !found {
		return "", "", "", false
	}
	for _, name := range []string{oobDialModeName, ttlDialModeName} {
		switch head {
		case name:
			return name, "", list, true
		case name + "4":
			return name, "4", list, true
		case name + "6":
			return name, "6", list, true
		}
	}
	return "", "", "", false
}

// parseDialModeList parses a "<v1>,<v2>,..." list (one entry per leading write): a value
// minValue..255, or dialModePassthroughToken to leave that write untouched.
func parseDialModeList(list string, minValue int, dialMode string) ([]dialStep, error) {
	if list == "" {
		return nil, errors.New("invalid dialMode: ", dialMode)
	}
	parts := strings.Split(list, ",")
	steps := make([]dialStep, 0, len(parts))
	for _, part := range parts {
		if part == dialModePassthroughToken {
			steps = append(steps, dialStep{passthrough: true})
			continue
		}
		n, err := strconv.Atoi(part)
		if err != nil || n < minValue || n > 255 {
			return nil, errors.New("invalid dialMode: ", dialMode)
		}
		steps = append(steps, dialStep{v: byte(n)})
	}
	return steps, nil
}

// forFamily returns the steps of the option among opts that applies to a connection whose
// remote IP is IPv6 (ipv6) or IPv4 (!ipv6), or nil when none does.
func forFamily(opts []dialModeOption, ipv6 bool) []dialStep {
	for _, o := range opts {
		if o.appliesTo(ipv6) {
			return o.steps
		}
	}
	return nil
}

// addrIsIPv6 reports whether addr's IP is IPv6 (IPv4 and IPv4-mapped count as IPv4).
func addrIsIPv6(addr net.Addr) bool {
	var ip net.IP
	switch a := addr.(type) {
	case *net.TCPAddr:
		ip = a.IP
	case *net.UDPAddr:
		ip = a.IP
	case *net.IPAddr:
		ip = a.IP
	default:
		if addr == nil {
			return false
		}
		host, _, err := net.SplitHostPort(addr.String())
		if err != nil {
			host = addr.String()
		}
		ip = net.ParseIP(host)
	}
	return ip != nil && ip.To4() == nil
}
