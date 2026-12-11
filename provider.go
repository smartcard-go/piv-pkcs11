// Package pivpkcs11 implements a pure-Go [pkcs11.Provider] backed by NIST
// SP 800-73-5 PIV smartcards via [github.com/smartcard-go/piv], supporting
// RSA-1024/2048/3072, ECDSA P-256/P-384, ECDH, X.509 certificates, PIN
// management, and on-card key generation.
package pivpkcs11

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"

	"github.com/smartcard-go/iso7816"
	"github.com/smartcard-go/pcsc"
	"github.com/smartcard-go/piv"
	"github.com/smartcard-go/pkcs11"
)

// Option configures a [Provider].
type Option func(*config)

type virtualEntry struct {
	reader pcsc.Reader
	tr     iso7816.Transmitter
}

type config struct {
	readerFilter  string
	managementKey []byte
	channelOpts   []piv.ChannelOption
	virtual       []virtualEntry
}

// WithReaderFilter restricts exposed PKCS#11 slots to PC/SC readers matching
// filter (case-insensitive substring or 0-based index).
func WithReaderFilter(filter string) Option {
	return func(c *config) { c.readerFilter = strings.TrimSpace(filter) }
}

// WithManagementKey configures an optional PIV administration key (used when
// C_GenerateKeyPair is called without prior UserSO login).
func WithManagementKey(key []byte) Option {
	k := slices.Clone(key)
	return func(c *config) { c.managementKey = k }
}

// WithChannelOptions appends standard PIV channel options (such as
// [piv.WithExtendedLength]) when selecting the PIV application.
func WithChannelOptions(opts ...piv.ChannelOption) Option {
	return func(c *config) { c.channelOpts = append(c.channelOpts, opts...) }
}

// WithVirtualCard registers an in-memory ISO/IEC 7816-4 transmitter (such as
// pivtest.NewCard()) directly with Provider without requiring a host PC/SC daemon.
func WithVirtualCard(readerName string, tr iso7816.Transmitter) Option {
	return func(c *config) {
		if tr != nil {
			c.virtual = append(c.virtual, virtualEntry{
				reader: pcsc.Reader(readerName),
				tr:     tr,
			})
		}
	}
}

// Provider implements [pkcs11.Provider] and [pkcs11.Finalizer] over PC/SC
// smartcard readers.
type Provider struct {
	cfg config

	mu    sync.Mutex
	slots map[pcsc.Reader]*Slot
	order []pcsc.Reader
}

// NewProvider returns a new PIV [Provider] using the configured options.
func NewProvider(opts ...Option) *Provider {
	var cfg config
	for _, fn := range opts {
		if fn != nil {
			fn(&cfg)
		}
	}
	return &Provider{
		cfg:   cfg,
		slots: make(map[pcsc.Reader]*Slot),
	}
}

// Info implements [pkcs11.Provider].
func (p *Provider) Info() pkcs11.LibraryInfo {
	return pkcs11.LibraryInfo{
		ManufacturerID:     "smartcard-go",
		LibraryDescription: "Pure-Go PIV PKCS#11 v3.2",
		LibraryVersion:     pkcs11.Version{Major: 1, Minor: 0},
	}
}

// Slots implements [pkcs11.Provider].
func (p *Provider) Slots(tokenPresent bool) ([]pkcs11.Slot, error) {
	if len(p.cfg.virtual) > 0 {
		p.mu.Lock()
		defer p.mu.Unlock()
		for i, v := range p.cfg.virtual {
			if !matchReader(v.reader, p.cfg.readerFilter, i) {
				continue
			}
			if _, ok := p.slots[v.reader]; !ok {
				id := uint64(len(p.order))
				p.order = append(p.order, v.reader)
				p.slots[v.reader] = &Slot{
					id:       id,
					reader:   v.reader,
					provider: p,
					virtual:  v.tr,
				}
			}
		}
		out := make([]pkcs11.Slot, 0, len(p.order))
		for _, r := range p.order {
			sl := p.slots[r]
			sl.refreshPresent()
			if tokenPresent && !sl.hasToken() {
				continue
			}
			out = append(out, sl)
		}
		return out, nil
	}

	readers, err := pcsc.ReadersContext(context.Background())
	if errors.Is(err, pcsc.ErrNoReadersAvailable) {
		readers = nil
		err = nil
	}
	if err != nil {
		return nil, fmt.Errorf("%w: %v", pkcs11.ErrDeviceError, err)
	}

	var matched []pcsc.Reader
	for i, r := range readers {
		if matchReader(r, p.cfg.readerFilter, i) {
			matched = append(matched, r)
		}
	}

	p.mu.Lock()
	defer p.mu.Unlock()

	presentSet := make(map[pcsc.Reader]bool, len(matched))
	for _, r := range matched {
		presentSet[r] = true
		if _, ok := p.slots[r]; !ok {
			id := uint64(len(p.order))
			p.order = append(p.order, r)
			p.slots[r] = &Slot{
				id:       id,
				reader:   r,
				provider: p,
			}
		}
	}

	out := make([]pkcs11.Slot, 0, len(p.order))
	for _, r := range p.order {
		sl := p.slots[r]
		if !presentSet[r] {
			sl.setDisconnected()
			if tokenPresent {
				continue
			}
		} else {
			sl.refreshPresent()
			if tokenPresent && !sl.hasToken() {
				continue
			}
		}
		out = append(out, sl)
	}
	return out, nil
}

// Finalize implements [pkcs11.Finalizer], closing any cached PC/SC connections
// and zeroing stored secrets.
func (p *Provider) Finalize() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, sl := range p.slots {
		sl.closeConn()
	}
	clear(p.cfg.managementKey)
	return nil
}

func matchReader(r pcsc.Reader, filter string, index int) bool {
	if filter == "" {
		return true
	}
	if idxStr := fmt.Sprintf("%d", index); filter == idxStr {
		return true
	}
	return strings.Contains(strings.ToLower(string(r)), strings.ToLower(filter))
}
