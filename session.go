package pivpkcs11

import (
	"bytes"
	"context"
	"encoding/hex"
	"fmt"
	"slices"
	"strings"
	"sync"

	stdpiv "github.com/smartcard-go/piv"
	"github.com/smartcard-go/pkcs11"
	ykpiv "github.com/smartcard-go/yubikey/piv"
)

// DefaultManagementKey is the NIST / YubiKey factory default 3DES PIV
// management key used only when generating keys without explicit management auth.
var default3DESMgmKey = []byte{
	0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
	0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
	0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
}

// Session implements [pkcs11.Session], [pkcs11.Authenticator],
// [pkcs11.PINManager], and [pkcs11.KeyGenerator].
type Session struct {
	token *Token
	rw    bool

	mu       sync.Mutex
	closed   bool
	loggedIn bool
	userType pkcs11.UserType
	userPIN  []byte
	soKey    []byte
	objects  []pkcs11.Object
}

// Close implements [pkcs11.Session], zeroing any cached PIN or management key.
func (s *Session) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closed = true
	s.loggedIn = false
	clear(s.userPIN)
	s.userPIN = nil
	clear(s.soKey)
	s.soKey = nil
	s.objects = nil
	return nil
}

func (s *Session) currentPIN() []byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.userPIN) == 0 {
		return nil
	}
	return bytes.Clone(s.userPIN)
}

func (s *Session) managementKey() []byte {
	s.mu.Lock()
	so := bytes.Clone(s.soKey)
	s.mu.Unlock()
	if len(so) > 0 {
		return so
	}
	if s.token.slot.provider != nil && len(s.token.slot.provider.cfg.managementKey) > 0 {
		return bytes.Clone(s.token.slot.provider.cfg.managementKey)
	}
	return nil
}

// Login implements [pkcs11.Authenticator].
// For [pkcs11.UserNormal] and [pkcs11.UserContextSpecific], pin is verified
// against the card's Application PIN (0x80).
// For [pkcs11.UserSO], pin may supply the 16/24/32-byte raw PIV management key
// or its hex string (32/48/64 hex characters).
func (s *Session) Login(user pkcs11.UserType, pin []byte) error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return pkcs11.ErrSessionClosed
	}
	s.mu.Unlock()

	ctx := context.Background()
	switch user {
	case pkcs11.UserNormal, pkcs11.UserContextSpecific:
		if len(pin) == 0 {
			return pkcs11.ErrPINLenRange
		}
		if err := s.token.slot.withPIV(ctx, nil, func(base *stdpiv.Card, _ *ykpiv.Card) error {
			return base.VerifyPIN(ctx, stdpiv.ApplicationPIN, pin)
		}); err != nil {
			return err
		}
		s.mu.Lock()
		clear(s.userPIN)
		s.userPIN = bytes.Clone(pin)
		s.loggedIn = true
		s.userType = user
		s.objects = nil // force refresh to reveal private objects if desired
		s.mu.Unlock()
		return nil

	case pkcs11.UserSO:
		rawKey, err := decodeManagementKey(pin)
		if err != nil {
			return pkcs11.ErrPINInvalid
		}
		alg, err := mgmAlgForLen(len(rawKey))
		if err != nil {
			clear(rawKey)
			return pkcs11.ErrPINLenRange
		}
		if err := s.token.slot.withPIV(ctx, nil, func(base *stdpiv.Card, _ *ykpiv.Card) error {
			return base.AuthenticateAdministrator(ctx, alg, rawKey)
		}); err != nil {
			clear(rawKey)
			return err
		}
		s.mu.Lock()
		clear(s.soKey)
		s.soKey = rawKey
		s.loggedIn = true
		s.userType = pkcs11.UserSO
		s.mu.Unlock()
		return nil

	default:
		return pkcs11.ErrUserTypeInvalid
	}
}

// Logout implements [pkcs11.Authenticator], clearing stored PIN/admin keys.
func (s *Session) Logout() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return pkcs11.ErrSessionClosed
	}
	if !s.loggedIn {
		return pkcs11.ErrUserNotLoggedIn
	}
	s.loggedIn = false
	clear(s.userPIN)
	s.userPIN = nil
	clear(s.soKey)
	s.soKey = nil
	return nil
}

// InitPIN implements [pkcs11.PINManager]. PIV tokens initialize their User PIN
// at manufacturing time; changing PIN uses [Session.SetPIN].
func (s *Session) InitPIN([]byte) error {
	return pkcs11.ErrFunctionNotSupported
}

// SetPIN implements [pkcs11.PINManager] by changing the PIV Application PIN.
func (s *Session) SetPIN(oldPIN, newPIN []byte) error {
	if !s.rw {
		return pkcs11.ErrSessionReadOnly
	}
	if len(newPIN) < 6 || len(newPIN) > 8 {
		return pkcs11.ErrPINLenRange
	}
	ctx := context.Background()
	if err := s.token.slot.withPIV(ctx, nil, func(base *stdpiv.Card, _ *ykpiv.Card) error {
		return base.ChangePIN(ctx, stdpiv.ApplicationPIN, oldPIN, newPIN)
	}); err != nil {
		return err
	}
	s.mu.Lock()
	if len(s.userPIN) > 0 {
		clear(s.userPIN)
		s.userPIN = bytes.Clone(newPIN)
	}
	s.mu.Unlock()
	return nil
}

// Objects implements [pkcs11.Session], discovering certificates and public/private
// keys across PIV slots 9A, 9C, 9D, 9E and retired slots 82–95.
func (s *Session) Objects() ([]pkcs11.Object, error) {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil, pkcs11.ErrSessionClosed
	}
	cached := slices.Clone(s.objects)
	s.mu.Unlock()
	if len(cached) > 0 {
		return cached, nil
	}

	objs, err := s.discoverObjects(context.Background())
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	s.objects = objs
	s.mu.Unlock()
	return slices.Clone(objs), nil
}

// GenerateKeyPair implements [pkcs11.KeyGenerator], generating an on-card
// asymmetric key pair (RSA, ECDSA, Ed25519, X25519, ML-DSA, or ML-KEM).
func (s *Session) GenerateKeyPair(mech pkcs11.Mechanism, pubTemplate, privTemplate []pkcs11.Attribute) (pkcs11.Object, pkcs11.Object, error) {
	if !s.rw {
		return pkcs11.Object{}, pkcs11.Object{}, pkcs11.ErrSessionReadOnly
	}
	alg, err := pivAlgFromMechanism(mech, pubTemplate, privTemplate)
	if err != nil {
		return pkcs11.Object{}, pkcs11.Object{}, err
	}
	slot, ok := pivSlotFromTemplates(pubTemplate, privTemplate)
	if !ok {
		if alg == stdpiv.ECCP256 || alg == stdpiv.ECCP384 || alg == ykpiv.AlgX25519 ||
			alg == ykpiv.AlgMLKEM512 || alg == ykpiv.AlgMLKEM768 || alg == ykpiv.AlgMLKEM1024 {
			slot = stdpiv.SlotKeyManagement
		} else {
			slot = stdpiv.SlotAuthentication
		}
	}

	label := string(findAttrBytes(privTemplate, pubTemplate, pkcs11.AttrLabel))
	if label == "" {
		label = defaultSlotLabel(slot)
	}

	ctx := context.Background()
	mgmKey := s.managementKey()
	defer clear(mgmKey)

	var genPub any
	err = s.token.slot.withPIV(ctx, nil, func(base *stdpiv.Card, yk *ykpiv.Card) error {
		if err := authenticateAdmin(ctx, base, yk, mgmKey); err != nil {
			return err
		}
		if yk != nil {
			k, err := yk.GenerateKey(ctx, slot, alg, ykpiv.KeyOptions{})
			if err != nil {
				return err
			}
			genPub = k.Public()
			return nil
		}
		k, err := base.GenerateKey(ctx, slot, alg)
		if err != nil {
			return err
		}
		genPub = k.Public()
		return nil
	})
	if err != nil {
		return pkcs11.Object{}, pkcs11.Object{}, err
	}

	pubObj, privObj := s.makeKeyObjects(slot, label, genPub, nil, false)
	s.mu.Lock()
	s.objects = append(s.objects, pubObj, privObj)
	s.mu.Unlock()
	return pubObj, privObj, nil
}

func decodeManagementKey(pin []byte) ([]byte, error) {
	if len(pin) == 16 || len(pin) == 24 || len(pin) == 32 {
		return bytes.Clone(pin), nil
	}
	s := strings.TrimPrefix(strings.TrimSpace(string(pin)), "0x")
	b, err := hex.DecodeString(s)
	if err != nil {
		return nil, err
	}
	return b, nil
}

func mgmAlgForLen(n int) (stdpiv.Algorithm, error) {
	switch n {
	case 16:
		return stdpiv.AES128, nil
	case 24:
		// Try AES192 vs 3DES? PIV defaults to 3DES or AES depending on key.
		// Default factory 3DES has 24 bytes; authenticateAdmin handles trial cleanly.
		return stdpiv.TripleDES, nil
	case 32:
		return stdpiv.AES256, nil
	default:
		return 0, fmt.Errorf("invalid management key length %d", n)
	}
}

func authenticateAdmin(ctx context.Context, base *stdpiv.Card, yk *ykpiv.Card, supplied []byte) error {
	if len(supplied) > 0 {
		if len(supplied) == 24 {
			if err := base.AuthenticateAdministrator(ctx, stdpiv.TripleDES, supplied); err == nil {
				return nil
			}
			return base.AuthenticateAdministrator(ctx, stdpiv.AES192, supplied)
		}
		alg, err := mgmAlgForLen(len(supplied))
		if err != nil {
			return err
		}
		return base.AuthenticateAdministrator(ctx, alg, supplied)
	}
	// If YubiKey exposes ManagementKeyMetadata, try the matching factory default key.
	if yk != nil {
		if meta, err := yk.ManagementKeyMetadata(ctx); err == nil && meta.Default {
			switch meta.Algorithm {
			case stdpiv.AES128:
				return base.AuthenticateAdministrator(ctx, stdpiv.AES128, default3DESMgmKey[:16])
			case stdpiv.AES192:
				return base.AuthenticateAdministrator(ctx, stdpiv.AES192, default3DESMgmKey[:24])
			case stdpiv.AES256:
				var aes256Default [32]byte
				copy(aes256Default[:], default3DESMgmKey)
				copy(aes256Default[24:], default3DESMgmKey[:8])
				return base.AuthenticateAdministrator(ctx, stdpiv.AES256, aes256Default[:])
			case stdpiv.TripleDES:
				return base.AuthenticateAdministrator(ctx, stdpiv.TripleDES, default3DESMgmKey)
			}
		}
	}
	if err := base.AuthenticateAdministrator(ctx, stdpiv.AES128, default3DESMgmKey[:16]); err == nil {
		return nil
	}
	return base.AuthenticateAdministrator(ctx, stdpiv.TripleDES, default3DESMgmKey)
}
