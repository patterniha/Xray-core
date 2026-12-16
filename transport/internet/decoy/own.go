package decoy

import (
	"context"
	gonet "net"
	"sync"
	"time"

	"github.com/xtls/xray-core/common/errors"
)

var lookupDecoy = func(ctx context.Context, name string) ([]gonet.IP, error) {
	return gonet.DefaultResolver.LookupIP(ctx, "ip", name)
}

var (
	foreignMu   sync.Mutex
	foreignSeen = map[string]bool{}
)

// Some filters honour an allowed name only on that name's own addresses.
func foreignAddress(ctx context.Context, name string, ip gonet.IP) bool {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	own, err := lookupDecoy(ctx, name)
	if err != nil || len(own) == 0 {
		return false
	}
	for _, o := range own {
		if o.Equal(ip) {
			return false
		}
	}
	return true
}

func warnForeignAddress(ctx context.Context, name string, ip gonet.IP) {
	if name == "" {
		return
	}
	key := name + "|" + ip.String()
	foreignMu.Lock()
	seen := foreignSeen[key]
	if len(foreignSeen) >= 1024 {
		clear(foreignSeen)
	}
	foreignSeen[key] = true
	foreignMu.Unlock()
	if seen {
		return
	}
	if foreignAddress(context.WithoutCancel(ctx), name, ip) {
		errors.LogWarning(ctx, "Decoy222: ", ip, " is not an address of ", name, ". some filters count the decoy only on the name's own addresses: write Decoy222.dns.", name, " or use ", name, " as the outbound address")
	}
}
