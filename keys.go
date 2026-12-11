package pivpkcs11

import (
	"context"
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/mlkem"
	"crypto/rsa"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"io"

	stdpiv "github.com/smartcard-go/piv"
	"github.com/smartcard-go/pkcs11"
	ykpiv "github.com/smartcard-go/yubikey/piv"
)

func pivSlots() []stdpiv.Slot {
	slots := []stdpiv.Slot{
		stdpiv.SlotAuthentication,
		stdpiv.SlotSignature,
		stdpiv.SlotKeyManagement,
		stdpiv.SlotCardAuthentication,
	}
	for i := 1; i <= 20; i++ {
		if s, ok := stdpiv.RetiredSlot(i); ok {
			slots = append(slots, s)
		}
	}
	return slots
}

func defaultSlotLabel(slot stdpiv.Slot) string {
	return fmt.Sprintf("PIV %02X", byte(slot))
}

func (s *Session) discoverObjects(ctx context.Context) ([]pkcs11.Object, error) {
	var objs []pkcs11.Object
	pin := s.currentPIN()
	defer clear(pin)

	err := s.token.slot.withPIV(ctx, pin, func(base *stdpiv.Card, yk *ykpiv.Card) error {
		for _, slot := range pivSlots() {
			var cert *x509.Certificate
			if c, err := base.Certificate(ctx, slot); err == nil && c != nil {
				cert = c
			}

			var pub crypto.PublicKey
			var alwaysAuth bool
			if yk != nil {
				if meta, err := yk.SlotMetadata(ctx, slot); err == nil {
					if meta.PublicKey != nil {
						pub = meta.PublicKey
					}
					alwaysAuth = meta.PINPolicy == ykpiv.PINPolicyAlways
				}
			}
			if pub == nil && cert != nil {
				pub = cert.PublicKey
			}
			if cert == nil && pub == nil {
				continue
			}
			if !alwaysAuth && slot == stdpiv.SlotSignature {
				alwaysAuth = true
			}

			id := []byte{byte(slot)}
			label := defaultSlotLabel(slot)
			if cert != nil {
				objs = append(objs, pkcs11.NewCertificateObject(id, label, cert))
			}
			if pub != nil {
				pubObj, privObj := s.makeKeyObjects(slot, label, pub, cert, alwaysAuth)
				objs = append(objs, pubObj, privObj)
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return objs, nil
}

func (s *Session) makeKeyObjects(slot stdpiv.Slot, label string, pub crypto.PublicKey, cert *x509.Certificate, alwaysAuth bool) (pkcs11.Object, pkcs11.Object) {
	id := []byte{byte(slot)}
	var opts []pkcs11.KeyOption
	if alwaysAuth {
		opts = append(opts, pkcs11.WithAlwaysAuthenticate())
	}
	if cert != nil && len(cert.RawSubject) > 0 {
		opts = append(opts, pkcs11.WithSubject(cert.RawSubject))
	}

	switch k := pub.(type) {
	case *mldsa.PublicKey:
		var param pkcs11.ParameterSet
		switch k.Parameters() {
		case mldsa.MLDSA44():
			param = pkcs11.ParamMLDSA44
		case mldsa.MLDSA65():
			param = pkcs11.ParamMLDSA65
		case mldsa.MLDSA87():
			param = pkcs11.ParamMLDSA87
		}
		return pkcs11.NewMLDSAKeyPairObjects(id, label, param, k.Bytes(), &pivSigner{sess: s, slot: slot, pub: k}, opts...)

	case *ykpiv.MLKEM512PublicKey:
		return pkcs11.NewMLKEMKeyPairObjects(id, label, pkcs11.ParamMLKEM512, k.Bytes(), &pivDecapsulator{sess: s, slot: slot, pub: k}, opts...)

	case *mlkem.EncapsulationKey768:
		return pkcs11.NewMLKEMKeyPairObjects(id, label, pkcs11.ParamMLKEM768, k.Bytes(), &pivDecapsulator{sess: s, slot: slot, pub: k}, opts...)

	case *mlkem.EncapsulationKey1024:
		return pkcs11.NewMLKEMKeyPairObjects(id, label, pkcs11.ParamMLKEM1024, k.Bytes(), &pivDecapsulator{sess: s, slot: slot, pub: k}, opts...)

	case *ecdh.PublicKey:
		// X25519 key agreement slot (no signing capability).
		opts = append(opts, pkcs11.WithECDH(&pivECDHKey{sess: s, slot: slot, keyPub: k, ecdhPub: k}))
		return pkcs11.NewKeyPairObjects(id, label, nil, opts...)

	default:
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
}

type pivSigner struct {
	sess *Session
	slot stdpiv.Slot
	pub  crypto.PublicKey
}

func (ps *pivSigner) Public() crypto.PublicKey { return ps.pub }

func (ps *pivSigner) Sign(_ io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	ctx := context.Background()
	pin := ps.sess.currentPIN()
	defer clear(pin)

	var sig []byte
	err := ps.sess.token.slot.withPIV(ctx, pin, func(base *stdpiv.Card, _ *ykpiv.Card) error {
		key, err := base.KeyFor(ps.slot, ps.pub)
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

func (ps *pivSigner) SignWithContext(msg, ctxBytes []byte) ([]byte, error) {
	ctx := context.Background()
	pin := ps.sess.currentPIN()
	defer clear(pin)

	var opts crypto.SignerOpts = crypto.Hash(0)
	if len(ctxBytes) > 0 {
		opts = &mldsa.Options{Context: string(ctxBytes)}
	}
	var sig []byte
	err := ps.sess.token.slot.withPIV(ctx, pin, func(base *stdpiv.Card, _ *ykpiv.Card) error {
		key, err := base.KeyFor(ps.slot, ps.pub)
		if err != nil {
			return err
		}
		sig, err = key.SignMessage(ctx, msg, opts)
		return err
	})
	return sig, err
}

type pivDecrypter struct {
	sess *Session
	slot stdpiv.Slot
	pub  crypto.PublicKey
}

func (pd *pivDecrypter) Public() crypto.PublicKey { return pd.pub }

func (pd *pivDecrypter) Decrypt(_ io.Reader, ciphertext []byte, opts crypto.DecrypterOpts) ([]byte, error) {
	ctx := context.Background()
	pin := pd.sess.currentPIN()
	defer clear(pin)

	var pt []byte
	err := pd.sess.token.slot.withPIV(ctx, pin, func(base *stdpiv.Card, _ *ykpiv.Card) error {
		key, err := base.KeyFor(pd.slot, pd.pub)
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
	slot    stdpiv.Slot
	keyPub  crypto.PublicKey
	ecdhPub *ecdh.PublicKey
}

func (e *pivECDHKey) Public() crypto.PublicKey { return e.ecdhPub }

func (e *pivECDHKey) ECDH(remote *ecdh.PublicKey) ([]byte, error) {
	ctx := context.Background()
	pin := e.sess.currentPIN()
	defer clear(pin)

	var shared []byte
	err := e.sess.token.slot.withPIV(ctx, pin, func(base *stdpiv.Card, _ *ykpiv.Card) error {
		key, err := base.KeyFor(e.slot, e.keyPub)
		if err != nil {
			return err
		}
		shared, err = key.ECDH(ctx, remote)
		return err
	})
	return shared, err
}

type pivDecapsulator struct {
	sess *Session
	slot stdpiv.Slot
	pub  crypto.PublicKey
}

func (d *pivDecapsulator) Decapsulate(ciphertext []byte) ([]byte, error) {
	ctx := context.Background()
	pin := d.sess.currentPIN()
	defer clear(pin)

	var shared []byte
	err := d.sess.token.slot.withPIV(ctx, pin, func(base *stdpiv.Card, yk *ykpiv.Card) error {
		if yk == nil {
			return errors.New("ML-KEM decapsulation requires YubiKey 6+")
		}
		key, err := base.KeyFor(d.slot, d.pub)
		if err != nil {
			return err
		}
		shared, err = yk.Decapsulate(ctx, key, ciphertext)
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

func pivSlotFromTemplates(pubT, privT []pkcs11.Attribute) (stdpiv.Slot, bool) {
	id := findAttrBytes(privT, pubT, pkcs11.AttrID)
	if len(id) != 1 {
		return 0, false
	}
	s := stdpiv.Slot(id[0])
	if _, ok := s.CertificateObject(); !ok {
		return 0, false
	}
	return s, true
}


func pivAlgFromMechanism(mech pkcs11.Mechanism, pubT, privT []pkcs11.Attribute) (stdpiv.Algorithm, error) {
	switch mech.Type {
	case pkcs11.MechRSAKeyPairGen:
		bits, _ := findAttrUlong(pubT, privT, pkcs11.AttrModulusBits)
		switch bits {
		case 0, 2048:
			return stdpiv.RSA2048, nil
		case 1024:
			return stdpiv.RSA1024, nil
		case 3072:
			return stdpiv.RSA3072, nil
		case 4096:
			return ykpiv.AlgRSA4096, nil
		default:
			return 0, pkcs11.ErrKeySizeRange
		}
	case pkcs11.MechECKeyPairGen:
		ecParams := findAttrBytes(pubT, privT, pkcs11.AttrECParams)
		switch string(ecParams) {
		case "\x06\x08\x2a\x86\x48\xce\x3d\x03\x01\x07", "": // P-256
			return stdpiv.ECCP256, nil
		case "\x06\x05\x2b\x81\x04\x00\x22": // P-384
			return stdpiv.ECCP384, nil
		default:
			_ = elliptic.P256()
			return 0, pkcs11.ErrAttributeValueInvalid
		}
	case pkcs11.MechECEdwardsKeyPairGen:
		return ykpiv.AlgEd25519, nil
	case pkcs11.MechECMontgomeryKeyPairGn:
		return ykpiv.AlgX25519, nil
	case pkcs11.MechMLDSAKeyPairGen:
		p, _ := findAttrUlong(pubT, privT, pkcs11.AttrParameterSet)
		switch pkcs11.ParameterSet(p) {
		case pkcs11.ParamMLDSA44:
			return ykpiv.AlgMLDSA44, nil
		case 0, pkcs11.ParamMLDSA65:
			return ykpiv.AlgMLDSA65, nil
		case pkcs11.ParamMLDSA87:
			return ykpiv.AlgMLDSA87, nil
		default:
			return 0, pkcs11.ErrAttributeValueInvalid
		}
	case pkcs11.MechMLKEMKeyPairGen:
		p, _ := findAttrUlong(pubT, privT, pkcs11.AttrParameterSet)
		switch pkcs11.ParameterSet(p) {
		case pkcs11.ParamMLKEM512:
			return ykpiv.AlgMLKEM512, nil
		case 0, pkcs11.ParamMLKEM768:
			return ykpiv.AlgMLKEM768, nil
		case pkcs11.ParamMLKEM1024:
			return ykpiv.AlgMLKEM1024, nil
		default:
			return 0, pkcs11.ErrAttributeValueInvalid
		}
	default:
		return 0, pkcs11.ErrMechanismInvalid
	}
}
