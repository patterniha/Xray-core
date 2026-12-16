package internet

import (
	"context"
	gonet "net"
	"time"

	"github.com/xtls/xray-core/app/dns/types"
	"github.com/xtls/xray-core/common/dice"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
)

// decoyAddress picks one address of the decoy name, in the family of the configured
// address: some filters count an allowed name only on that name's own addresses.
func decoyAddress(ctx context.Context, name string, configured net.Address) (net.IP, error) {
	v6 := configured.Family().IsIPv6()
	var ips []net.IP
	var err error
	if dnsClient != nil {
		ips, _, err = dnsClient.LookupIP(name, dns.IPOption{IPv4Enable: !v6, IPv6Enable: v6})
	}
	if len(ips) == 0 {
		ctx, cancel := context.WithTimeout(ctx, 4*time.Second)
		defer cancel()
		network := "ip4"
		if v6 {
			network = "ip6"
		}
		var sys []gonet.IP
		if sys, err = gonet.DefaultResolver.LookupIP(ctx, network, name); err == nil {
			ips = sys
		}
	}
	if len(ips) == 0 {
		if err == nil {
			err = errors.New("empty answer")
		}
		return nil, err
	}
	return ips[dice.Roll(len(ips))], nil
}
