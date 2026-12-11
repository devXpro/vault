//go:build !(darwin && cgo)

package store

import "errors"

// NewKeychainItems fails: the Keychain store exists only on macOS built with cgo. Use memory mode.
func NewKeychainItems() (Items, error) {
	return nil, errors.New("store: the Keychain is available only on macOS built with cgo; use --mode memory")
}
