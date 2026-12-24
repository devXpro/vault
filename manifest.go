// Package vault holds the module's manifest (hub-module.yaml), embedded, so that the binary says the version the hub
// installs from one place.
package vault

import _ "embed" // the manifest

// Manifest is hub-module.yaml as it is in the repository.
//
//go:embed hub-module.yaml
var Manifest []byte
