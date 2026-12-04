package protocol

import (
	"context"
	"testing"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
)

// Both legs of hello are authored under the floor (§4.7 / §8.5, 0.8.3.14) on a
// peer whose HOME format is SHA-384. entity-peer --hash-type sha384 sets the
// process default to SHA-384, and from 8a86a88 (which added the responder's
// floor check) go authored its outbound hello under that default, so every
// 0.8.3.14 responder — go's own included — refused it 400 invalid_request, and
// go's responder authored its hello under the negotiated active format. Found
// by HASH_TYPE=sha384 validate-complete.sh, which had not been run since.
func TestHelloBothLegsAtFloor_OnSHA384Home(t *testing.T) {
	prev := entity.DefaultHashAlgorithm()
	entity.SetDefaultHashAlgorithm(hash.AlgorithmSHA384)
	defer entity.SetDefaultHashAlgorithm(prev)

	d, _ := rev3Harness(t) // advertises SHA-384 first, so the active format is SHA-384
	kp, err := crypto.Generate()
	if err != nil {
		t.Fatal(err)
	}

	helloEnv, _, err := CreateHelloExecute(kp, nil)
	if err != nil {
		t.Fatal(err)
	}
	if alg := helloEnv.Root.ContentHash.Algorithm; alg != hash.AlgorithmSHA256 {
		t.Fatalf("initiator: the hello EXECUTE is authored at 0x%02x, want the floor 0x00", alg)
	}
	execData, err := types.ExecuteDataFromEntity(helloEnv.Root)
	if err != nil {
		t.Fatal(err)
	}
	var helloEnt entity.Entity
	if err := ecf.Decode(execData.Params, &helloEnt); err != nil {
		t.Fatal(err)
	}
	if alg := helloEnt.ContentHash.Algorithm; alg != hash.AlgorithmSHA256 {
		t.Fatalf("initiator: the hello entity is authored at 0x%02x, want the floor 0x00", alg)
	}

	cstate := NewConnectionState()
	respEnv, err := d.DispatchEnvelope(context.Background(), helloEnv, cstate)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := types.ExecuteResponseDataFromEntity(respEnv.Root)
	if err != nil {
		t.Fatal(err)
	}
	if resp.Status != 200 {
		t.Fatalf("go's responder refused go's own hello on a SHA-384 home: status %d", resp.Status)
	}
	if cstate.ActiveHashFormat != hash.AlgorithmSHA384 {
		t.Fatalf("control: the active format is 0x%02x, want SHA-384 — the responder leg is not exercised", cstate.ActiveHashFormat)
	}
	var respHello entity.Entity
	if err := ecf.Decode(resp.Result, &respHello); err != nil {
		t.Fatal(err)
	}
	if alg := respHello.ContentHash.Algorithm; alg != hash.AlgorithmSHA256 {
		t.Fatalf("responder: the hello response is authored at 0x%02x under an active SHA-384, want the floor 0x00", alg)
	}
}

// The constructor every hello in go goes through (including the validator's
// custom probes) authors at the floor under a SHA-384 process default.
func TestHelloDataToEntity_AtFloor_UnderSHA384Default(t *testing.T) {
	prev := entity.DefaultHashAlgorithm()
	entity.SetDefaultHashAlgorithm(hash.AlgorithmSHA384)
	defer entity.SetDefaultHashAlgorithm(prev)
	e, err := types.HelloData{PeerID: "x", Nonce: make([]byte, 32), Protocols: []string{"entity-core/1.0"}}.ToEntity()
	if err != nil {
		t.Fatal(err)
	}
	if e.ContentHash.Algorithm != hash.AlgorithmSHA256 {
		t.Fatalf("HelloData.ToEntity authored at 0x%02x under a SHA-384 default, want the floor 0x00", e.ContentHash.Algorithm)
	}
	// Control: the default really is SHA-384 for every other entity.
	other, err := entity.NewEntity("system/validate/x", []byte{0xa0})
	if err != nil {
		t.Fatal(err)
	}
	if other.ContentHash.Algorithm != hash.AlgorithmSHA384 {
		t.Fatal("control: the process default did not take")
	}
}
