package peer

import (
	"fmt"
	"strings"

	"go.entitychurch.org/entity-core-go/core/session"
)

// A connection names its binding by its address, never by negotiation
// (channel DRAFT 3 §4.3): core §3.13's system/transport.channel, absent
// meaning ecs. go's tools and flags take the same choice as a textual form,
// "<channel>://host:port", which is go's convention and not the protocol's.
// A bare host:port is ecs.

// PlainAddressScheme is the textual prefix that names the plain binding.
const PlainAddressScheme = session.ChannelPlain + "://"

// SplitChannelAddress returns the binding an address names and the host:port
// to dial. A scheme that names no binding go dials is an error, never a
// fallback to ecs.
func SplitChannelAddress(addr string) (channel, hostport string, err error) {
	scheme, rest, ok := strings.Cut(addr, "://")
	if !ok {
		return session.ChannelECS, addr, nil
	}
	switch scheme {
	case session.ChannelECS, session.ChannelPlain, session.ChannelTLS13:
		return scheme, rest, nil
	default:
		return "", "", fmt.Errorf("address %q names channel %q, which is not a binding this peer dials", addr, scheme)
	}
}
