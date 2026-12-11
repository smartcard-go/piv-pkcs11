package pivpkcs11

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"sync"

	"github.com/smartcard-go/iso7816"
	"github.com/smartcard-go/pcsc"
	"github.com/smartcard-go/piv"
	"github.com/smartcard-go/pkcs11"
)

// Slot implements [pkcs11.Slot] backed by a single PC/SC smartcard reader.
type Slot struct {
	id       uint64
	reader   pcsc.Reader
	provider *Provider
	virtual  iso7816.Transmitter
	txMu     sync.Mutex

	mu       sync.Mutex
	present  bool
	conn     *pcsc.Conn
	tok      *Token
	app      piv.Application
	cardUUID string
}

// ID implements [pkcs11.Slot].
func (s *Slot) ID() uint64 { return s.id }

// Reader returns the PC/SC reader name attached to this slot.
func (s *Slot) Reader() pcsc.Reader { return s.reader }

// Info implements [pkcs11.Slot].
func (s *Slot) Info() pkcs11.SlotInfo {
	s.mu.Lock()
	present := s.present
	app := s.app
	s.mu.Unlock()

	flags := pkcs11.SlotRemovableDevice | pkcs11.SlotHardwareSlot
	if present {
		flags |= pkcs11.SlotTokenPresent
	}
	return pkcs11.SlotInfo{
		Description:     string(s.reader),
		ManufacturerID:  "PIV",
		Flags:           flags,
		HardwareVersion: pkcs11.Version{Major: app.Version.Major, Minor: app.Version.Minor},
		FirmwareVersion: pkcs11.Version{Major: app.Version.Major, Minor: app.Version.Minor},
	}
}

// Token implements [pkcs11.Token].
func (s *Slot) Token() (pkcs11.Token, error) {
	if !s.refreshPresent() {
		return nil, pkcs11.ErrTokenNotPresent
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.tok == nil {
		return nil, pkcs11.ErrTokenNotPresent
	}
	return s.tok, nil
}

func (s *Slot) hasToken() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.present && s.tok != nil
}

func (s *Slot) setDisconnected() {
	s.mu.Lock()
	conn := s.conn
	s.conn = nil
	s.present = false
	s.tok = nil
	s.mu.Unlock()
	if conn != nil {
		_ = conn.Close()
	}
}

func (s *Slot) closeConn() {
	s.setDisconnected()
}

func (s *Slot) refreshPresent() bool {
	ctx := context.Background()
	if s.virtual != nil {
		s.txMu.Lock()
		err := s.probeTransmitter(ctx, s.virtual)
		s.txMu.Unlock()
		if err != nil {
			s.setDisconnected()
			return false
		}
		s.mu.Lock()
		s.present = true
		if s.tok == nil {
			s.tok = &Token{slot: s}
		}
		s.mu.Unlock()
		return true
	}

	s.mu.Lock()
	conn := s.conn
	s.mu.Unlock()

	if conn != nil {
		if err := s.probeCard(ctx, conn); err == nil {
			return true
		}
		_ = conn.Close()
		s.mu.Lock()
		if s.conn == conn {
			s.conn = nil
			s.present = false
			s.tok = nil
		}
		s.mu.Unlock()
	}

	newConn, err := s.reader.Connect(ctx)
	if err != nil {
		s.mu.Lock()
		s.present = false
		s.tok = nil
		s.mu.Unlock()
		return false
	}
	if err := s.probeCard(ctx, newConn); err != nil {
		_ = newConn.Close()
		s.mu.Lock()
		s.present = false
		s.tok = nil
		s.mu.Unlock()
		return false
	}

	s.mu.Lock()
	s.conn = newConn
	s.present = true
	if s.tok == nil {
		s.tok = &Token{slot: s}
	}
	s.mu.Unlock()
	return true
}

func (s *Slot) ensureConn(ctx context.Context) (*pcsc.Conn, error) {
	s.mu.Lock()
	conn := s.conn
	s.mu.Unlock()
	if conn != nil {
		return conn, nil
	}
	if !s.refreshPresent() {
		return nil, pkcs11.ErrTokenNotPresent
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.conn == nil {
		return nil, pkcs11.ErrTokenNotPresent
	}
	return s.conn, nil
}

func (s *Slot) channelOpts() []piv.ChannelOption {
	if s.provider == nil {
		return nil
	}
	return s.provider.cfg.channelOpts
}

func (s *Slot) probeCard(ctx context.Context, conn *pcsc.Conn) error {
	return conn.Transact(ctx, func(tx *pcsc.Tx) error {
		return s.probeTransmitter(ctx, tx)
	})
}

func (s *Slot) probeTransmitter(ctx context.Context, tx iso7816.Transmitter) error {
	card, err := piv.Select(ctx, tx, s.channelOpts()...)
	if err != nil {
		return err
	}
	app := card.Application()
	var cardUUID string
	if chuid, err := card.CHUID(ctx); err == nil && chuid.CardUUID != [16]byte{} {
		cardUUID = hex.EncodeToString(chuid.CardUUID[:])
	}

	s.mu.Lock()
	s.app = app
	s.cardUUID = cardUUID
	s.mu.Unlock()
	return nil
}

func (s *Slot) withPIV(ctx context.Context, pin []byte, fn func(card *piv.Card) error) error {
	run := func(tx iso7816.Transmitter) error {
		card, err := piv.Select(ctx, tx, s.channelOpts()...)
		if err != nil {
			return mapPIVError(err)
		}
		if len(pin) > 0 {
			ref := primaryPIN(ctx, card)
			if err := card.VerifyPIN(ctx, ref, pin); err != nil {
				return mapPIVError(err)
			}
		}
		return fn(card)
	}

	var err error
	if s.virtual != nil {
		s.txMu.Lock()
		err = run(s.virtual)
		s.txMu.Unlock()
	} else {
		conn, cerr := s.ensureConn(ctx)
		if cerr != nil {
			return cerr
		}
		err = conn.Transact(ctx, func(tx *pcsc.Tx) error {
			return run(tx)
		})
	}
	if err != nil {
		return mapPIVError(err)
	}
	return nil
}

func primaryPIN(ctx context.Context, card *piv.Card) piv.Reference {
	ref, err := card.PrimaryPIN(ctx)
	if err != nil {
		return piv.ApplicationPIN
	}
	return ref
}

func mapPIVError(err error) error {
	if err == nil {
		return nil
	}
	if _, ok := errors.AsType[pkcs11.RV](err); ok {
		return err
	}
	if st, ok := piv.VerificationStatusOf(err); ok {
		if st.Blocked {
			return pkcs11.ErrPINLocked
		}
		return pkcs11.ErrPINIncorrect
	}
	switch {
	case errors.Is(err, piv.ErrNotFound),
		statusOf(err) == iso7816.ErrFileNotFound:
		return pkcs11.ErrObjectHandleInvalid
	case errors.Is(err, piv.ErrBlocked),
		statusOf(err) == iso7816.ErrAuthenticationBlocked:
		return pkcs11.ErrPINLocked
	case errors.Is(err, piv.ErrVerificationFailed):
		return pkcs11.ErrPINIncorrect
	case errors.Is(err, piv.ErrSecurityNotSatisfied),
		statusOf(err) == iso7816.ErrSecurityNotSatisfied:
		return pkcs11.ErrUserNotLoggedIn
	case errors.Is(err, piv.ErrIncorrectData),
		statusOf(err) == iso7816.ErrIncorrectData,
		statusOf(err) == iso7816.ErrWrongLength:
		return pkcs11.ErrArgumentsBad
	case isDisconnectErr(err):
		return pkcs11.ErrDeviceRemoved
	}
	return fmt.Errorf("%w: %v", pkcs11.ErrDeviceError, err)
}

func statusOf(err error) iso7816.Status {
	if s, ok := errors.AsType[iso7816.Status](err); ok {
		return s
	}
	if e, ok := errors.AsType[*iso7816.Error](err); ok {
		return e.Status
	}
	return 0
}

func isDisconnectErr(err error) bool {
	return errors.Is(err, pcsc.ErrNoSmartcard) ||
		errors.Is(err, pcsc.ErrRemovedCard) ||
		errors.Is(err, pcsc.ErrNoReadersAvailable)
}
