package pivpkcs11

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"slices"
	"strings"
	"sync"

	"github.com/smartcard-go/piv"
	"github.com/smartcard-go/pkcs11"
)

// Session implements [pkcs11.Session], [pkcs11.Authenticator],
// [pkcs11.PINManager], [pkcs11.KeyGenerator], and [pkcs11.ObjectManager].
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

// Close implements [pkcs11.Session], zeroing any cached PIN, administration
// key, or PIN-protected data object values.
func (s *Session) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closed = true
	s.loggedIn = false
	clear(s.userPIN)
	s.userPIN = nil
	clear(s.soKey)
	s.soKey = nil
	clearPrivateDataObjects(s.objects)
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
		clearPrivateDataObjects(s.objects)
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

// Logout implements [pkcs11.Authenticator], zeroing stored PIN, admin keys,
// and cached PIN-protected data objects.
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
	clearPrivateDataObjects(s.objects)
	s.objects = nil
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

// Objects implements [pkcs11.Session], discovering certificates, public/private
// keys across PIV slots 9A, 9C, 9D, 9E and retired slots 82–95, and populated
// standard SP 800-73-5 PIV data objects.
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

// CreateObject implements [pkcs11.ObjectManager], importing an X.509
// certificate or writing a standard SP 800-73-5 PIV data object onto the card.
func (s *Session) CreateObject(template []pkcs11.Attribute) (pkcs11.Object, error) {
	if !s.rw {
		return pkcs11.Object{}, pkcs11.ErrSessionReadOnly
	}
	cls, ok := findAttrUlong(template, nil, pkcs11.AttrClass)
	if !ok {
		return pkcs11.Object{}, pkcs11.ErrTemplateIncomplete
	}

	mgmKey := s.managementKey()
	if len(mgmKey) == 0 {
		return pkcs11.Object{}, pkcs11.ErrUserNotLoggedIn
	}
	defer clear(mgmKey)

	ctx := context.Background()
	switch pkcs11.ObjectClass(cls) {
	case pkcs11.ClassCertificate:
		slot, hasSlot := pivSlotFromTemplates(template, nil)
		if !hasSlot {
			slot = piv.SlotAuthentication
		}
		der := findAttrBytes(template, nil, pkcs11.AttrValue)
		if len(der) == 0 {
			return pkcs11.Object{}, pkcs11.ErrTemplateIncomplete
		}
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			return pkcs11.Object{}, pkcs11.ErrAttributeValueInvalid
		}
		if err := s.token.slot.withPIV(ctx, nil, func(card *piv.Card) error {
			if err := authenticateAdmin(ctx, card, mgmKey); err != nil {
				return err
			}
			return card.PutCertificate(ctx, slot, cert)
		}); err != nil {
			return pkcs11.Object{}, err
		}
		label := string(findAttrBytes(template, nil, pkcs11.AttrLabel))
		if label == "" {
			label = defaultSlotLabel(slot)
		}
		slotID := []byte{byte(slot)}
		certObj := pkcs11.NewCertificateObject(slotID, label, cert)
		existing, _ := s.Objects()
		existing = slices.DeleteFunc(existing, func(o pkcs11.Object) bool {
			oid, ok := o.Attr(pkcs11.AttrID)
			ocls, cok := attrUlongFromObj(o, pkcs11.AttrClass)
			return ok && cok && bytes.Equal(oid, slotID) && ocls == uint64(pkcs11.ClassCertificate)
		})
		existing = append(existing, certObj)
		s.mu.Lock()
		s.objects = existing
		s.mu.Unlock()
		return certObj, nil

	case pkcs11.ClassData:
		spec, ok := resolveDataObjectSpec(template)
		if !ok {
			return pkcs11.Object{}, pkcs11.ErrAttributeValueInvalid
		}
		val := findAttrBytes(template, nil, pkcs11.AttrValue)
		if len(val) == 0 {
			return pkcs11.Object{}, pkcs11.ErrTemplateIncomplete
		}
		if err := s.token.slot.withPIV(ctx, nil, func(card *piv.Card) error {
			if err := authenticateAdmin(ctx, card, mgmKey); err != nil {
				return err
			}
			return card.PutObject(ctx, spec.tag, val)
		}); err != nil {
			return pkcs11.Object{}, err
		}
		dataObj := newPIVDataObject(spec, val)
		existing, _ := s.Objects()
		uk := dataObjectUniqueKey(spec.tag)
		existing = slices.DeleteFunc(existing, func(o pkcs11.Object) bool {
			return o.UniqueKey == uk
		})
		existing = append(existing, dataObj)
		s.mu.Lock()
		s.objects = existing
		s.mu.Unlock()
		return dataObj, nil

	default:
		return pkcs11.Object{}, pkcs11.ErrFunctionNotSupported
	}
}

// DestroyObject implements [pkcs11.ObjectManager], deleting a certificate or
// clearing a standard SP 800-73-5 PIV data object on the card.
func (s *Session) DestroyObject(obj pkcs11.Object) error {
	if !s.rw {
		return pkcs11.ErrSessionReadOnly
	}
	cls, cok := attrUlongFromObj(obj, pkcs11.AttrClass)
	if !cok {
		return pkcs11.ErrObjectHandleInvalid
	}
	mgmKey := s.managementKey()
	if len(mgmKey) == 0 {
		return pkcs11.ErrUserNotLoggedIn
	}
	defer clear(mgmKey)

	ctx := context.Background()
	switch pkcs11.ObjectClass(cls) {
	case pkcs11.ClassCertificate:
		id, iok := obj.Attr(pkcs11.AttrID)
		if !iok || len(id) != 1 {
			return pkcs11.ErrObjectHandleInvalid
		}
		slot := piv.Slot(id[0])
		if err := s.token.slot.withPIV(ctx, nil, func(card *piv.Card) error {
			if err := authenticateAdmin(ctx, card, mgmKey); err != nil {
				return err
			}
			return card.DeleteCertificate(ctx, slot)
		}); err != nil {
			return err
		}
		s.mu.Lock()
		s.objects = slices.DeleteFunc(s.objects, func(o pkcs11.Object) bool {
			oid, ok := o.Attr(pkcs11.AttrID)
			ocls, cok := attrUlongFromObj(o, pkcs11.AttrClass)
			return ok && cok && bytes.Equal(oid, id) && ocls == uint64(pkcs11.ClassCertificate)
		})
		s.mu.Unlock()
		return nil

	case pkcs11.ClassData:
		spec, ok := resolveDataObjectSpec(obj.Attributes)
		if !ok {
			return pkcs11.ErrObjectHandleInvalid
		}
		if err := s.token.slot.withPIV(ctx, nil, func(card *piv.Card) error {
			if err := authenticateAdmin(ctx, card, mgmKey); err != nil {
				return err
			}
			return card.PutObject(ctx, spec.tag, nil)
		}); err != nil {
			return err
		}
		uk := dataObjectUniqueKey(spec.tag)
		s.mu.Lock()
		s.objects = slices.DeleteFunc(s.objects, func(o pkcs11.Object) bool {
			return o.UniqueKey == uk
		})
		s.mu.Unlock()
		return nil

	default:
		return pkcs11.ErrFunctionNotSupported
	}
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
