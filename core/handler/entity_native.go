package handler

import (
	"strings"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
)

// QualifyExpressionPath is an entity-native handler's expression_path as
// dispatch reads it: absolute as written, else under the local peer. With no
// local peer id (a namespaced index that reads bare paths as local) it is
// the path as written.
func QualifyExpressionPath(local crypto.PeerID, exprPath string) string {
	if strings.HasPrefix(exprPath, "/") || local == "" {
		return exprPath
	}
	return store.QualifyPath(string(local), exprPath)
}

// BoundExpression is the hash bound at exprPath now, for register to record
// (core PROPOSAL-POST-0.8.4-J DRAFT 1, J1: system/handler.expression). Nil
// when exprPath is empty or nothing is bound there.
func BoundExpression(li store.LocationIndex, local crypto.PeerID, exprPath string) *hash.Hash {
	if exprPath == "" || li == nil {
		return nil
	}
	h, ok := li.Get(QualifyExpressionPath(local, exprPath))
	if !ok {
		return nil
	}
	return &h
}
