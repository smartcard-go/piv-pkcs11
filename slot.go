package pivpkcs11

import (
	"context"
	"fmt"
	"sync"

	"github.com/smartcard-go/iso7816"
	"github.com/smartcard-go/pcsc"
	stdpiv "github.com/smartcard-go/piv"
	"github.com/smartcard-go/pkcs11"
	ykpiv "github.com/smartcard-go/yubikey/piv"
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
	yubikey  bool
	ykVer    ykpiv.Version
	ykSerial uint32
}

// ID implements [pkcs11.Slot].
func (s *Slot) ID() uint64 { return s.id }

// Reader returns the PC/SC reader name attached to this slot.
func (s *Slot) Reader() pcsc.Reader { return s.reader }

// Info implements [pkcs11.Slot].
func (s *Slot) Info() pkcs11.SlotInfo {
	s.mu.Lock()
	present := s.present
	isYK := s.yubikey
	ver := s.ykVer
	s.mu.Unlock()

	flags := pkcs11.SlotRemovableDevice | pkcs11.SlotHardwareSlot
	if present {
		flags |= pkcs11.SlotTokenPresent
	}
	mfg := "smartcard-go"
	if isYK {
		mfg = "Yubico"
	}
	return pkcs11.SlotInfo{
		Description:     string(s.reader),
		ManufacturerID:  mfg,
		Flags:           flags,
		HardwareVersion: pkcs11.Version{Major: ver.Major, Minor: ver.Minor},
		FirmwareVersion: pkcs11.Version{Major: ver.Major, Minor: ver.Minor},
	}
}

// Token implements [pkcs11.Slot].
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

func (s *Slot) probeCard(ctx context.Context, conn *pcsc.Conn) error {
	return conn.Transact(ctx, func(tx *pcsc.Tx) error {
		return s.probeTransmitter(ctx, tx)
	})
}

func (s *Slot) probeTransmitter(ctx context.Context, tx iso7816.Transmitter) error {
	base, err := stdpiv.Select(ctx, tx)
	if err != nil {
		return err
	}
	var (
		isYK   bool
		ver    ykpiv.Version
		serial uint32
	)
	if yk, err := ykpiv.Wrap(base); err == nil {
		if v, err := yk.Version(ctx); err == nil {
			isYK = true
			ver = v
			if ser, serr := yk.Serial(ctx); serr == nil {
				serial = ser
			}
		}
	}

	s.mu.Lock()
	s.yubikey = isYK
	s.ykVer = ver
	s.ykSerial = serial
	s.mu.Unlock()
	return nil
}

func (s *Slot) withPIV(ctx context.Context, pin []byte, fn func(base *stdpiv.Card, yk *ykpiv.Card) error) error {
	run := func(tx iso7816.Transmitter) error {
		s.mu.Lock()
		isYK := s.yubikey
		ver := s.ykVer
		s.mu.Unlock()

		var chOpts []stdpiv.ChannelOption
		if isYK {
			chOpts = append(chOpts, stdpiv.WithExtendedLength())
		}
		base, err := stdpiv.Select(ctx, tx, chOpts...)
		if err != nil {
			return mapPIVError(err)
		}
		var yk *ykpiv.Card
		if isYK {
			if w, werr := ykpiv.Wrap(base, ykpiv.WithVersion(ver)); werr == nil {
				yk = w
			}
		}
		if len(pin) > 0 {
			if err := base.VerifyPIN(ctx, stdpiv.ApplicationPIN, pin); err != nil {
				return mapPIVError(err)
			}
		}
		return fn(base, yk)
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

func mapPIVError(err error) error {
	if err == nil {
		return nil
	}
	// Preserve existing PKCS#11 return codes.
	if _, ok := err.(pkcs11.RV); ok {
		return err
	}
	switch {
	case err == stdpiv.ErrNotFound:
		return pkcs11.ErrObjectHandleInvalid
	case iso7816.ErrVerificationFailed == statusOf(err) || statusOf(err)&0xFFF0 == iso7816.ErrVerificationFailed:
		return pkcs11.ErrPINIncorrect
	case statusOf(err) == iso7816.ErrAuthenticationBlocked:
		return pkcs11.ErrPINLocked
	case statusOf(err) == iso7816.ErrSecurityNotSatisfied:
		return pkcs11.ErrUserNotLoggedIn
	case statusOf(err) == iso7816.ErrIncorrectData, statusOf(err) == iso7816.ErrWrongLength:
		return pkcs11.ErrArgumentsBad
	case statusOf(err) == iso7816.ErrFileNotFound:
		return pkcs11.ErrObjectHandleInvalid
	case err.Error() != "" && isDisconnectErr(err):
		return pkcs11.ErrDeviceRemoved
	}
	return fmt.Errorf("%w: %v", pkcs11.ErrDeviceError, err)
}

func statusOf(err error) iso7816.Status {
	var st iso7816.Status
	type unwrapper interface{ Unwrap() error }
	for cur := err; cur != nil; {
		if s, ok := cur.(iso7816.Status); ok {
			return s
		}
		if e, ok := cur.(*iso7816.Error); ok {
			return e.Status
		}
		u, ok := cur.(unwrapper)
		if !ok {
			break
		}
		cur = u.Unwrap()
	}
	return st
}

func isDisconnectErr(err error) bool {
	return err == pcsc.ErrNoSmartcard || err == pcsc.ErrRemovedCard || err == pcsc.ErrNoReadersAvailable
}
