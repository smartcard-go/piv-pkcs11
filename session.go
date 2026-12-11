package pivpkcs11

import (
	"bytes"
	"context"
	"encoding/hex"
	"fmt"
	"slices"
	"strings"
	"sync"

	"github.com/smartcard-go/piv"
	"github.com/smartcard-go/pkcs11"
)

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

// Close implements [pkcs11.Session], zeroing any cached PIN or administration key.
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
// against the card's primary PIV PIN (Global PIN or Application PIN).
// For [pkcs11.UserSO], pin may supply the 16/24/32-byte raw PIV administration
// key or its hex string (32/48/64 hex characters).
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
		if err := s.token.slot.withPIV(ctx, nil, func(card *piv.Card) error {
			return card.VerifyPIN(ctx, primaryPIN(ctx, card), pin)
		}); err != nil {
			return err
		}
		s.mu.Lock()
		clear(s.userPIN)
		s.userPIN = bytes.Clone(pin)
		s.loggedIn = true
		s.userType = user
		s.objects = nil
		s.mu.Unlock()
		return nil

	case pkcs11.UserSO:
		rawKey, err := decodeManagementKey(pin)
		if err != nil {
			return pkcs11.ErrPINInvalid
		}
		if _, err := mgmAlgForLen(len(rawKey)); err != nil {
			clear(rawKey)
			return pkcs11.ErrPINLenRange
		}
		if err := s.token.slot.withPIV(ctx, nil, func(card *piv.Card) error {
			return authenticateAdmin(ctx, card, rawKey)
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

// SetPIN implements [pkcs11.PINManager] by changing the primary PIV PIN.
func (s *Session) SetPIN(oldPIN, newPIN []byte) error {
	if !s.rw {
		return pkcs11.ErrSessionReadOnly
	}
	if len(newPIN) < 6 || len(newPIN) > 8 {
		return pkcs11.ErrPINLenRange
	}
	ctx := context.Background()
	if err := s.token.slot.withPIV(ctx, nil, func(card *piv.Card) error {
		return card.ChangePIN(ctx, primaryPIN(ctx, card), oldPIN, newPIN)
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
// asymmetric key pair (RSA-1024/2048/3072 or ECDSA P-256/P-384) into a
// generatable PIV slot (9A, 9C, 9D, or 9E). Requires prior UserSO login or
// [WithManagementKey].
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
		if alg == piv.ECCP256 || alg == piv.ECCP384 {
			slot = piv.SlotKeyManagement
		} else {
			slot = piv.SlotAuthentication
		}
	}
	if !slot.Generation() {
		return pkcs11.Object{}, pkcs11.Object{}, pkcs11.ErrAttributeValueInvalid
	}

	mgmKey := s.managementKey()
	if len(mgmKey) == 0 {
		return pkcs11.Object{}, pkcs11.Object{}, pkcs11.ErrUserNotLoggedIn
	}
	defer clear(mgmKey)

	label := string(findAttrBytes(privTemplate, pubTemplate, pkcs11.AttrLabel))
	if label == "" {
		label = defaultSlotLabel(slot)
	}

	ctx := context.Background()
	var genPub any
	err = s.token.slot.withPIV(ctx, nil, func(card *piv.Card) error {
		if err := authenticateAdmin(ctx, card, mgmKey); err != nil {
			return err
		}
		k, err := card.GenerateKey(ctx, slot, alg)
		if err != nil {
			return err
		}
		genPub = k.Public()
		return nil
	})
	if err != nil {
		return pkcs11.Object{}, pkcs11.Object{}, err
	}

	pubObj, privObj := s.makeKeyObjects(slot, label, genPub, nil, slot == piv.SlotSignature)
	existing, _ := s.Objects()
	existing = slices.DeleteFunc(existing, func(o pkcs11.Object) bool {
		return o.UniqueKey == pubObj.UniqueKey || o.UniqueKey == privObj.UniqueKey
	})
	existing = append(existing, pubObj, privObj)
	s.mu.Lock()
	s.objects = existing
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

func mgmAlgForLen(n int) (piv.Algorithm, error) {
	switch n {
	case 16:
		return piv.AES128, nil
	case 24:
		return piv.TripleDES, nil
	case 32:
		return piv.AES256, nil
	default:
		return 0, fmt.Errorf("invalid management key length %d", n)
	}
}

func authenticateAdmin(ctx context.Context, card *piv.Card, supplied []byte) error {
	if len(supplied) == 24 {
		if err := card.AuthenticateAdministrator(ctx, piv.TripleDES, supplied); err == nil {
			return nil
		}
		return card.AuthenticateAdministrator(ctx, piv.AES192, supplied)
	}
	alg, err := mgmAlgForLen(len(supplied))
	if err != nil {
		return err
	}
	return card.AuthenticateAdministrator(ctx, alg, supplied)
}
