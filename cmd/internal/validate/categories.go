package validate

import "sort"

// AllCategories returns every validation category the suite can run, sorted by
// name. This is the single list the CLI's -list-categories output, the
// -category usage text, and the RunCategory "unknown category" error all derive
// from — so those never drift independently.
//
// Each entry references its cat* constant (defined alongside the category's
// runner), so a renamed constant is a compile error here, not silent rot. When
// you add a new category, add its case to Run + RunCategory in suite.go AND its
// constant here. TestAllCategoriesSortedUnique guards the shape of this list.
func AllCategories() []string {
	cats := []string{
		catActiveFormat,
		catAttestation,
		catAuthz,
		catAutoVersion,
		catBehavioralRole,
		catBehavioralV33,
		catCapability,
		catClock,
		catCompute,
		catConcurrency,
		catConformance,
		catConformancePassthrough,
		catConnectivity,
		catContent,
		catContinuationBounds,
		catContinuations,
		catConvergence,
		catConvergentMirror,
		catCrossPeerHTTPSub,
		catCrossPeerTCPSub,
		catCryptoAgility,
		catDiscovery,
		catEncoding,
		catEncryption,
		catEntityNative,
		catExcludeMatrix,
		catFormatAgility,
		catHandlers,
		catHistory,
		catHostProcess,
		catIdentity,
		catInboxCarried,
		catLiveness,
		catHostFilesystem,
		catMultiSig,
		catNegotiation,
		catSessionLayer,
		catSubDefaultGrants,
		catSubPresented,
		catNetwork,
		catOrigination,
		catPeerCanonicalization,
		catPeerIDForm,
		catPeerIssued,
		catPolicyDualForm,
		catPostUnprotected,
		catPreadmissionRefusal,
		catPublishedRoot,
		catPublishFetchHTTPPoll,
		catQuery,
		catQuorum,
		catReachability,
		catRegistry,
		catRegistryIssuer,
		catRelay,
		catRelayMultiPeer,
		catRelayMultiPrincipal,
		catRelayDestGrant,
		catRelayOfflineDelivery,
		catRelayOfflineDeliveryRegistry,
		catRelaySourceRoute,
		catRelayStoreBounds,
		catResolutionIntegrity,
		catResourceBounds,
		catResourceEffective,
		catRevision,
		catRole,
		catRoute,
		catSecurity,
		catServingCapScope,
		catServingMode,
		catSession,
		catSignaling,
		catSubscriptions,
		catSubstitute,
		catTransportFamily,
		catTreeOps,
		catType,
		catTypeSystem,
		catUniversalAddressSpace,
	}
	sort.Strings(cats)
	return cats
}
