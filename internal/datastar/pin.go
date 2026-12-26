package datastar

// Pins for the local Datastar client and its Go SDK.
const (
	ClientVersion = "v1.0.5"
	// ClientBundleSHA256 is assets/js/datastar.js after the upstream
	// sourceMappingURL line was removed. The upstream file, including that
	// line, hashes to 7380e0344b7f937d80ad70ededa1c28578173157ee4748be1850991491d911fd.
	ClientBundleSHA256 = "a1d855226f09c4176e68f2e2f3d75cfa7af365fd800e6f382e038ad3484fd69b"
	SDKModule          = "github.com/starfederation/datastar-go"
	SDKVersion         = "v1.2.2"
)
