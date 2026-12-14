package pivpkcs11

import (
	"context"
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"io"

	"github.com/smartcard-go/piv"
	"github.com/smartcard-go/pkcs11"
)

func pivSlots() []piv.Slot {
	slots := []piv.Slot{
		piv.SlotAuthentication,
		piv.SlotSignature,
		piv.SlotKeyManagement,
		piv.SlotCardAuthentication,
	}
	for i := 1; i <= 20; i++ {
		if s, ok := piv.RetiredSlot(i); ok {
			slots = append(slots, s)
		}
	}
	return slots
}

func defaultSlotLabel(slot piv.Slot) string {
	return fmt.Sprintf("PIV %02X", byte(slot))
}

func (s *Session) discoverObjects(ctx context.Context) ([]pkcs11.Object, error) {
	var objs []pkcs11.Object
	pin := s.currentPIN()
	defer clear(pin)

	err := s.token.slot.withPIV(ctx, pin, func(card *piv.Card) error {
		for _, slot := range pivSlots() {
			cert, err := card.Certificate(ctx, slot)
			if err != nil || cert == nil {
				continue
			}

			id := []byte{byte(slot)}
			label := defaultSlotLabel(slot)
			objs = append(objs, pkcs11.NewCertificateObject(id, label, cert))

			alwaysAuth := slot == piv.SlotSignature
			pubObj, privObj := s.makeKeyObjects(slot, label, cert.PublicKey, cert, alwaysAuth)
			objs = append(objs, pubObj, privObj)
		}

		for _, spec := range standardPIVDataObjects {
			if spec.pin && len(pin) == 0 {
				continue
			}
			raw, err := card.Object(ctx, spec.tag)
			if err != nil {
				if isDisconnectErr(err) {
					return err
				}
				if errors.Is(err, piv.ErrNotFound) ||
					errors.Is(err, piv.ErrEmpty) ||
					errors.Is(err, piv.ErrSecurityNotSatisfied) ||
					statusOf(err) != 0 {
					continue
				}
				return err
			}
			objs = append(objs, newPIVDataObject(spec, raw))
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return objs, nil
}

func (s *Session) makeKeyObjects(slot piv.Slot, label string, pub crypto.PublicKey, cert *x509.Certificate, alwaysAuth bool) (pkcs11.Object, pkcs11.Object) {
	id := []byte{byte(slot)}
	var opts []pkcs11.KeyOption
	if alwaysAuth {
		opts = append(opts, pkcs11.WithAlwaysAuthenticate())
	}
	if cert != nil && len(cert.RawSubject) > 0 {
		opts = append(opts, pkcs11.WithSubject(cert.RawSubject))
	}

	var signer crypto.Signer
	if slot.Signing() {
		signer = &pivSigner{sess: s, slot: slot, pub: pub}
	}
	if slot.KeyEstablishment() {
		if ecPub, ok := pub.(*ecdsa.PublicKey); ok {
			if ecdhPub, err := ecPub.ECDH(); err == nil {
				opts = append(opts, pkcs11.WithECDH(&pivECDHKey{sess: s, slot: slot, keyPub: ecPub, ecdhPub: ecdhPub}))
			}
		} else if _, isRSA := pub.(*rsa.PublicKey); isRSA {
			opts = append(opts, pkcs11.WithDecrypter(&pivDecrypter{sess: s, slot: slot, pub: pub}))
		}
	}
	return pkcs11.NewKeyPairObjects(id, label, signer, opts...)
}

type pivSigner struct {
	sess *Session
	slot piv.Slot
	pub  crypto.PublicKey
}

func (ps *pivSigner) Public() crypto.PublicKey { return ps.pub }

func (ps *pivSigner) Sign(_ io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	ctx := context.Background()
	pin := ps.sess.currentPIN()
	defer clear(pin)

	var sig []byte
	err := ps.sess.token.slot.withPIV(ctx, pin, func(card *piv.Card) error {
		key, err := card.KeyFor(ps.slot, ps.pub)
		if err != nil {
			return err
		}
		if opts == nil {
			opts = crypto.Hash(0)
		}
		sig, err = key.Sign(ctx, digest, opts)
		return err
	})
	return sig, err
}

type pivDecrypter struct {
	sess *Session
	slot piv.Slot
	pub  crypto.PublicKey
}

func (pd *pivDecrypter) Public() crypto.PublicKey { return pd.pub }

func (pd *pivDecrypter) Decrypt(_ io.Reader, ciphertext []byte, opts crypto.DecrypterOpts) ([]byte, error) {
	ctx := context.Background()
	pin := pd.sess.currentPIN()
	defer clear(pin)

	var pt []byte
	err := pd.sess.token.slot.withPIV(ctx, pin, func(card *piv.Card) error {
		key, err := card.KeyFor(pd.slot, pd.pub)
		if err != nil {
			return err
		}
		pt, err = key.Decrypt(ctx, ciphertext, opts)
		return err
	})
	return pt, err
}

type pivECDHKey struct {
	sess    *Session
	slot    piv.Slot
	keyPub  crypto.PublicKey
	ecdhPub *ecdh.PublicKey
}

func (e *pivECDHKey) Public() crypto.PublicKey { return e.ecdhPub }

func (e *pivECDHKey) ECDH(remote *ecdh.PublicKey) ([]byte, error) {
	ctx := context.Background()
	pin := e.sess.currentPIN()
	defer clear(pin)

	var shared []byte
	err := e.sess.token.slot.withPIV(ctx, pin, func(card *piv.Card) error {
		key, err := card.KeyFor(e.slot, e.keyPub)
		if err != nil {
			return err
		}
		shared, err = key.ECDH(ctx, remote)
		return err
	})
	return shared, err
}

func findAttrBytes(primary, secondary []pkcs11.Attribute, typ pkcs11.AttributeType) []byte {
	for _, list := range [][]pkcs11.Attribute{primary, secondary} {
		for _, a := range list {
			if a.Type == typ {
				return a.Value
			}
		}
	}
	return nil
}

func findAttrUlong(primary, secondary []pkcs11.Attribute, typ pkcs11.AttributeType) (uint64, bool) {
	b := findAttrBytes(primary, secondary, typ)
	if len(b) == 8 {
		return binary.NativeEndian.Uint64(b), true
	}
	if len(b) == 4 {
		return uint64(binary.NativeEndian.Uint32(b)), true
	}
	return 0, false
}

func pivSlotFromTemplates(pubT, privT []pkcs11.Attribute) (piv.Slot, bool) {
	id := findAttrBytes(privT, pubT, pkcs11.AttrID)
	if len(id) != 1 {
		return 0, false
	}
	s := piv.Slot(id[0])
	if _, ok := s.CertificateObject(); !ok {
		return 0, false
	}
	return s, true
}

func pivAlgFromMechanism(mech pkcs11.Mechanism, pubT, privT []pkcs11.Attribute) (piv.Algorithm, error) {
	switch mech.Type {
	case pkcs11.MechRSAKeyPairGen:
		bits, _ := findAttrUlong(pubT, privT, pkcs11.AttrModulusBits)
		switch bits {
		case 1024:
			return piv.RSA1024, nil
		case 0, 2048:
			return piv.RSA2048, nil
		case 3072:
			return piv.RSA3072, nil
		default:
			return 0, pkcs11.ErrKeySizeRange
		}
	case pkcs11.MechECKeyPairGen:
		ecParams := findAttrBytes(pubT, privT, pkcs11.AttrECParams)
		switch string(ecParams) {
		case "\x06\x08\x2a\x86\x48\xce\x3d\x03\x01\x07", "": // P-256
			return piv.ECCP256, nil
		case "\x06\x05\x2b\x81\x04\x00\x22": // P-384
			return piv.ECCP384, nil
		default:
			return 0, pkcs11.ErrAttributeValueInvalid
		}
	default:
		return 0, pkcs11.ErrMechanismInvalid
	}
}
