package store

import (
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"sync"

	"github.com/devXpro/vault/internal/wire"
)

// State is what a memory-mode vaultd keeps on disk: nothing that opens anything. The ticket can only ask the person
// to approve a re-pair (§8.7).
type State struct {
	V        int      `json:"v"`
	Hub      string   `json:"hub"`
	Issuer   string   `json:"issuer,omitempty"`
	Name     string   `json:"name"`
	Rcv      string   `json:"rcv"`
	Backends []string `json:"backends,omitempty"`
	// Account is the Keychain account of the pairing's item (keychain mode); empty in a config written before it was
	// kept: Account(hub, name) then.
	Account string `json:"account,omitempty"`
	// Devices are the pinned device keys (memory mode): public keys, kept so that a re-pair keeps the pin.
	Devices []string `json:"devices,omitempty"`
}

// Files in a memory store's directory.
const (
	stateFile  = "state.json"
	ticketFile = "ticket"
)

// Memory keeps the pairing in memory; Dir (0700) holds state.json and ticket (both 0600). An empty Dir keeps nothing
// on disk at all (tests).
type Memory struct {
	Dir string

	mu      sync.Mutex
	p       *Pairing
	lastHub string
}

// NewMemory is a memory store with its files in dir.
func NewMemory(dir string) *Memory { return &Memory{Dir: dir} }

// Mode is wire.ModeMemory.
func (m *Memory) Mode() string { return wire.ModeMemory }

// Load gives the pairing held in memory.
func (m *Memory) Load() (*Pairing, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.p == nil {
		return nil, ErrNotPaired
	}
	return m.p, nil
}

// Save holds p in memory and writes the state and the ticket.
func (m *Memory) Save(p *Pairing) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.p, m.lastHub = p, p.Hub
	if m.Dir == "" {
		return nil
	}
	if err := EnsureDir(m.Dir); err != nil {
		return err
	}
	st, err := json.Marshal(State{V: 1, Hub: p.Hub, Issuer: p.Issuer, Name: p.Name, Rcv: p.Rcv, Backends: p.Backends,
		Devices: p.Devices})
	if err != nil {
		return err
	}
	if p.Ticket != "" {
		if err := writeFile(filepath.Join(m.Dir, ticketFile), []byte(p.Ticket)); err != nil {
			return err
		}
	}
	return writeFile(filepath.Join(m.Dir, stateFile), st)
}

// Delete forgets the pairing and removes the files.
func (m *Memory) Delete() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.p = nil
	if m.Dir == "" {
		return nil
	}
	var st State
	if m.lastHub == "" && readJSON(filepath.Join(m.Dir, stateFile), &st) == nil {
		m.lastHub = st.Hub
	}
	var errs []error
	for _, f := range []string{ticketFile, stateFile} {
		if err := os.Remove(filepath.Join(m.Dir, f)); err != nil && !errors.Is(err, fs.ErrNotExist) {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// LastHub is the hub of the pairing held or forgotten in this process, or of the state a former run left.
func (m *Memory) LastHub() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.lastHub != "" || m.Dir == "" {
		return m.lastHub
	}
	var st State
	if readJSON(filepath.Join(m.Dir, stateFile), &st) != nil {
		return ""
	}
	return st.Hub
}

// KeepHub remembers hub for this process (memory mode keeps no file for it).
func (m *Memory) KeepHub(hub string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.lastHub = hub
	return nil
}

// Previous reads the state and the ticket a former run left, for a re-pair. ErrNotPaired when there are none.
func (m *Memory) Previous() (State, string, error) {
	if m.Dir == "" {
		return State{}, "", ErrNotPaired
	}
	var st State
	if err := readJSON(filepath.Join(m.Dir, stateFile), &st); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return State{}, "", ErrNotPaired
		}
		return State{}, "", err
	}
	t, err := os.ReadFile(filepath.Join(m.Dir, ticketFile))
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return State{}, "", ErrNotPaired
		}
		return State{}, "", err
	}
	return st, string(t), nil
}
