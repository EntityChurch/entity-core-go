// scan-probe — dispatches system/discovery:scan(mdns) against a target peer
// and prints the snapshot's candidate decoded shape (peer_id + endpoint).
// Throwaway harness for the D8 cohort LAN convergence smoke test.
package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"time"

	"go.entitychurch.org/entity-core-go/cmd/internal/validate"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
	"go.entitychurch.org/entity-core-go/ext/discovery/mdns"
)

func main() {
	addr := flag.String("addr", "127.0.0.1:9212", "peer addr to dispatch :scan against")
	channel := flag.String("channel", "ecs", validate.ChannelUsage)
	flag.Parse()
	if err := validate.UseChannel(*channel); err != nil {
		log.Fatal(err)
	}

	client, err := validate.NewPeerClient(*addr)
	if err != nil {
		log.Fatalf("client: %v", err)
	}
	defer client.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := client.Connect(ctx); err != nil {
		log.Fatalf("connect: %v", err)
	}
	for _, c := range client.PerformHandshake(ctx) {
		if c.Severity == validate.Fail {
			log.Fatalf("handshake fail: %s: %s", c.Name, c.Message)
		}
	}

	req := types.ScanRequestData{Backend: types.DiscoveryBackendMDNS}
	reqEnt, _ := req.ToEntity()
	uri := fmt.Sprintf("entity://%s/system/discovery", client.RemotePeerID())
	env, _, err := client.SendExecute(ctx, uri, "scan", reqEnt, nil)
	if err != nil {
		log.Fatalf("dispatch: %v", err)
	}
	resp, err := types.ExecuteResponseDataFromEntity(env.Root)
	if err != nil {
		log.Fatalf("decode exec response: %v", err)
	}
	if resp.Status != 200 {
		log.Fatalf("scan returned status %d", resp.Status)
	}
	var resultEnt entity.Entity
	if err := ecf.Decode(resp.Result, &resultEnt); err != nil {
		log.Fatalf("decode result entity: %v", err)
	}
	sr, err := types.ScanResultDataFromEntity(resultEnt)
	if err != nil {
		log.Fatalf("decode scan-result: %v", err)
	}
	fmt.Printf("Target: %s (peer_id=%s)\n", *addr, client.RemotePeerID())
	fmt.Printf("Snapshot: %d candidates, truncated=%v\n", len(sr.Candidates), sr.Truncated)
	// A candidate's path names the observed SERVICE, not the entity's hash
	// (§3.0.1: a re-observation replaces in place), so a snapshot hash is
	// resolved by reading the watchable prefix, not by deriving a path.
	var bound map[hash.Hash]entity.Entity
	for i, ch := range sr.Candidates {
		candEnt, ok := env.Included[ch]
		if !ok {
			if bound == nil {
				bound = fetchWatchablePrefix(ctx, client)
			}
			candEnt, ok = bound[ch]
			if !ok {
				fmt.Printf("  [%d] %s — not bound on the watchable prefix\n", i, ch)
				continue
			}
		}
		cd, _ := types.CandidateDataFromEntity(candEnt)
		host, port, txt, _ := mdns.DecodeEndpointHint(cd.EndpointHint)
		fmt.Printf("  [%d] hash=%s\n", i, ch)
		fmt.Printf("       backend=%s peer_id=%q observed_at=%d\n", cd.Backend, cd.PeerID, cd.ObservedAt)
		fmt.Printf("       host=%s port=%d txt=%v\n", host, port, txt)
	}
}

// fetchWatchablePrefix reads every candidate bound under the mDNS watchable
// prefix (first listing page) and indexes it by content hash.
func fetchWatchablePrefix(ctx context.Context, client *validate.PeerClient) map[hash.Hash]entity.Entity {
	out := make(map[hash.Hash]entity.Entity)
	prefix := fmt.Sprintf("/%s/%s", client.RemotePeerID(), types.CandidatePrefix(types.DiscoveryBackendMDNS))
	entries, _, err := client.TreeListing(ctx, prefix)
	if err != nil {
		fmt.Printf("  (listing %s failed: %v)\n", prefix, err)
		return out
	}
	for name := range entries {
		ent, _, err := client.TreeGet(ctx, prefix+name)
		if err != nil {
			fmt.Printf("  (fetch %s%s failed: %v)\n", prefix, name, err)
			continue
		}
		out[ent.ContentHash] = ent
	}
	return out
}
