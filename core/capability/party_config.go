package capability

import (
	"sync"

	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
)

// PartyConfig is how an extension that keys its configuration by a party
// tells S-9 about it (core rev 9: the configuration tier is "a policy entry,
// a deny entry, a held group, or any entry an extension keys by a party, such
// as a role assignment"). Core cannot import an extension, so the extension
// registers at init.
type PartyConfig struct {
	// Names reports whether this extension's configuration in li names peer.
	Names func(li store.LocationIndex, peer hash.Hash) bool
	// KeysAt names the parties a bind at the peer-relative path rel names,
	// so a cached revocation of one of them is bound (S-9: "bound if the key
	// gains authority while cached"). Nil, or an empty result, when rel is
	// not this extension's.
	KeysAt func(rel string) []hash.Hash
}

var (
	partyConfigMu sync.RWMutex
	partyConfigs  = map[string]PartyConfig{}
)

// RegisterPartyConfig records an extension's party-keyed configuration under
// name; a second registration under the same name replaces the first.
func RegisterPartyConfig(name string, pc PartyConfig) {
	partyConfigMu.Lock()
	defer partyConfigMu.Unlock()
	partyConfigs[name] = pc
}

func extensionConfigNames(li store.LocationIndex, peer hash.Hash) bool {
	partyConfigMu.RLock()
	defer partyConfigMu.RUnlock()
	for _, pc := range partyConfigs {
		if pc.Names != nil && pc.Names(li, peer) {
			return true
		}
	}
	return false
}

func extensionKeysAt(rel string) []hash.Hash {
	partyConfigMu.RLock()
	defer partyConfigMu.RUnlock()
	var out []hash.Hash
	for _, pc := range partyConfigs {
		if pc.KeysAt != nil {
			out = append(out, pc.KeysAt(rel)...)
		}
	}
	return out
}
