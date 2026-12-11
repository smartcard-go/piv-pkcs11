package pivpkcs11_test

import (
	"bytes"
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"testing"
	"time"

	"github.com/smartcard-go/pcsc/pcsctest"
	stdpiv "github.com/smartcard-go/piv"
	"github.com/smartcard-go/piv/pivtest"
	pivpkcs11 "github.com/smartcard-go/piv-pkcs11"
	"github.com/smartcard-go/pkcs11"
	ykpiv "github.com/smartcard-go/yubikey/piv"
	"github.com/smartcard-go/yubikey/yktest"
)

func issueSelfSignedCert(t *testing.T, cn string, pub crypto.PublicKey, signPriv crypto.Signer) *x509.Certificate {
	t.Helper()
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, signPriv)
	if err != nil {
		t.Fatalf("CreateCertificate(%s): %v", cn, err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("ParseCertificate: %v", err)
	}
	return cert
}

func findObjectBySlot(t *testing.T, mod *pkcs11.Module, sess uint64, cls pkcs11.ObjectClass, slot stdpiv.Slot) uint64 {
	t.Helper()
	if err := mod.FindObjectsInit(sess, []pkcs11.Attribute{
		pkcs11.AttrUlong(pkcs11.AttrClass, uint64(cls)),
		pkcs11.AttrBytes(pkcs11.AttrID, []byte{byte(slot)}),
	}); err != nil {
		t.Fatalf("FindObjectsInit: %v", err)
	}
	objs, err := mod.FindObjects(sess, 8)
	if err != nil {
		t.Fatalf("FindObjects: %v", err)
	}
	if err := mod.FindObjectsFinal(sess); err != nil {
		t.Fatalf("FindObjectsFinal: %v", err)
	}
	if len(objs) != 1 {
		t.Fatalf("expected 1 object class=%d slot=%s, got %d", cls, slot, len(objs))
	}
	return objs[0]
}

func TestGenericPIVCardPKCS11(t *testing.T) {
	ctx := t.Context()
	svc := pcsctest.Use(t)

	// Configure two generic non-YubiKey PIV cards:
	// Reader 0: P-256 (9A signing) and RSA-2048 (9D decrypt).
	// Reader 1: P-256 (9D ECDH key agreement).
	card := pivtest.NewCard()
	card2 := pivtest.NewCard()
	var (
		ecPub    *ecdsa.PublicKey
		rsaPub   *rsa.PublicKey
		ecdh9DPb *ecdsa.PublicKey
		signer9A crypto.Signer
	)
	if _, err := stdpiv.Do(ctx, card, func(c *stdpiv.Card) (struct{}, error) {
		if err := c.AuthenticateAdministrator(ctx, stdpiv.AES128, pivtest.DefaultAdministrationKey); err != nil {
			return struct{}{}, err
		}
		if err := c.VerifyPIN(ctx, stdpiv.ApplicationPIN, []byte("123456")); err != nil {
			return struct{}{}, err
		}
		kEC, err := c.GenerateKey(ctx, stdpiv.SlotAuthentication, stdpiv.ECCP256)
		if err != nil {
			return struct{}{}, err
		}
		ecPub = kEC.Public().(*ecdsa.PublicKey)
		signer9A = kEC.Signer(ctx)
		if err := c.PutCertificate(ctx, stdpiv.SlotAuthentication, issueSelfSignedCert(t, "Generic EC 9A", ecPub, signer9A)); err != nil {
			return struct{}{}, err
		}

		kRSA, err := c.GenerateKey(ctx, stdpiv.SlotKeyManagement, stdpiv.RSA2048)
		if err != nil {
			return struct{}{}, err
		}
		rsaPub = kRSA.Public().(*rsa.PublicKey)
		return struct{}{}, c.PutCertificate(ctx, stdpiv.SlotKeyManagement, issueSelfSignedCert(t, "Generic RSA 9D", rsaPub, signer9A))
	}); err != nil {
		t.Fatalf("seed generic PIV card 1: %v", err)
	}
	if _, err := stdpiv.Do(ctx, card2, func(c *stdpiv.Card) (struct{}, error) {
		if err := c.AuthenticateAdministrator(ctx, stdpiv.AES128, pivtest.DefaultAdministrationKey); err != nil {
			return struct{}{}, err
		}
		kECDH, err := c.GenerateKey(ctx, stdpiv.SlotKeyManagement, stdpiv.ECCP256)
		if err != nil {
			return struct{}{}, err
		}
		ecdh9DPb = kECDH.Public().(*ecdsa.PublicKey)
		// Sign card2's 9D certificate using an independent key (or card1's signer? use ephemeral CA key below).
		caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return struct{}{}, err
		}
		return struct{}{}, c.PutCertificate(ctx, stdpiv.SlotKeyManagement, issueSelfSignedCert(t, "Generic ECDH 9D", ecdh9DPb, caKey))
	}); err != nil {
		t.Fatalf("seed generic PIV card 2: %v", err)
	}
	svc.AddReader("Generic PIV Reader 00 00", &pcsctest.Card{Respond: card.Respond})
	svc.AddReader("Generic PIV Reader 01 00", &pcsctest.Card{Respond: card2.Respond})

	mod := pkcs11.NewModule(pivpkcs11.NewProvider())
	if err := mod.Initialize(); err != nil {
		t.Fatalf("Initialize: %v", err)
	}
	defer func() { _ = mod.Finalize() }()

	slots, err := mod.GetSlotList(true)
	if err != nil || len(slots) != 2 {
		t.Fatalf("GetSlotList = (%v, %v)", slots, err)
	}
	tokInfo, err := mod.GetTokenInfo(slots[0])
	if err != nil || tokInfo.ManufacturerID != "PIV" {
		t.Fatalf("GetTokenInfo = (%+v, %v), want PIV card", tokInfo, err)
	}

	sess, err := mod.OpenSession(slots[0], pkcs11.SessionSerialSession|pkcs11.SessionRWSession)
	if err != nil {
		t.Fatalf("OpenSession: %v", err)
	}
	defer func() { _ = mod.CloseSession(sess) }()

	// Wrong PIN must map cleanly to ErrPINIncorrect.
	if err := mod.Login(sess, pkcs11.UserNormal, []byte("000000")); err != pkcs11.ErrPINIncorrect {
		t.Fatalf("wrong PIN Login = %v, want ErrPINIncorrect", err)
	}
	if err := mod.Login(sess, pkcs11.UserNormal, []byte("123456")); err != nil {
		t.Fatalf("Login: %v", err)
	}

	// Sign with 9A ECDSA P-256 and verify via PKCS#11 C_Verify.
	ecPubH := findObjectBySlot(t, mod, sess, pkcs11.ClassPublicKey, stdpiv.SlotAuthentication)
	ecPrivH := findObjectBySlot(t, mod, sess, pkcs11.ClassPrivateKey, stdpiv.SlotAuthentication)
	msg := []byte("generic piv pkcs11 message")
	if err := mod.SignInit(sess, pkcs11.Mechanism{Type: pkcs11.MechECDSASHA256}, ecPubH); err == nil {
		t.Fatal("expected SignInit with public key to fail")
	}
	if err := mod.SignInit(sess, pkcs11.Mechanism{Type: pkcs11.MechECDSASHA256}, ecPrivH); err != nil {
		t.Fatalf("SignInit(ECDSA): %v", err)
	}
	sig, err := mod.Sign(sess, msg)
	if err != nil {
		t.Fatalf("Sign(ECDSA): %v", err)
	}
	if err := mod.VerifyInit(sess, pkcs11.Mechanism{Type: pkcs11.MechECDSASHA256}, ecPubH); err != nil {
		t.Fatalf("VerifyInit(ECDSA): %v", err)
	}
	if err := mod.Verify(sess, msg, sig); err != nil {
		t.Fatalf("Verify(ECDSA): %v", err)
	}

	// Encrypt with 9D RSA-2048 public key and hardware-decrypt on the card.
	rsaPubH := findObjectBySlot(t, mod, sess, pkcs11.ClassPublicKey, stdpiv.SlotKeyManagement)
	rsaPrivH := findObjectBySlot(t, mod, sess, pkcs11.ClassPrivateKey, stdpiv.SlotKeyManagement)
	if err := mod.EncryptInit(sess, pkcs11.Mechanism{Type: pkcs11.MechRSAPKCS}, rsaPubH); err != nil {
		t.Fatalf("EncryptInit(RSA): %v", err)
	}
	ct, err := mod.Encrypt(sess, msg)
	if err != nil {
		t.Fatalf("Encrypt(RSA): %v", err)
	}
	if err := mod.DecryptInit(sess, pkcs11.Mechanism{Type: pkcs11.MechRSAPKCS}, rsaPrivH); err != nil {
		t.Fatalf("DecryptInit(RSA): %v", err)
	}
	pt, err := mod.Decrypt(sess, ct)
	if err != nil || !bytes.Equal(pt, msg) {
		t.Fatalf("Decrypt(RSA) = (%q, %v), want %q", pt, err, msg)
	}

	// Derive ECDH secret with slot 1's 9D P-256 against an ephemeral peer key.
	sess2, err := mod.OpenSession(slots[1], pkcs11.SessionSerialSession|pkcs11.SessionRWSession)
	if err != nil {
		t.Fatalf("OpenSession(slot 1): %v", err)
	}
	defer func() { _ = mod.CloseSession(sess2) }()
	if err := mod.Login(sess2, pkcs11.UserNormal, []byte("123456")); err != nil {
		t.Fatalf("Login(slot 1): %v", err)
	}
	ecdh9DPrivH := findObjectBySlot(t, mod, sess2, pkcs11.ClassPrivateKey, stdpiv.SlotKeyManagement)
	peerPriv, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	hSec, err := mod.DeriveKey(sess2, pkcs11.Mechanism{
		Type:      pkcs11.MechECDH1Derive,
		Parameter: &pkcs11.ECDHParams{PublicData: peerPriv.PublicKey().Bytes()},
	}, ecdh9DPrivH, nil)
	if err != nil {
		t.Fatalf("DeriveKey(P-256): %v", err)
	}
	attrs, err := mod.GetAttributeValue(sess2, hSec, []pkcs11.AttributeType{pkcs11.AttrValue})
	if err != nil {
		t.Fatalf("GetAttributeValue(ECDH secret): %v", err)
	}
	ecdhCardPub, _ := ecdh9DPb.ECDH()
	wantECDH, _ := peerPriv.ECDH(ecdhCardPub)
	if !bytes.Equal(attrs[0].Value, wantECDH) {
		t.Fatalf("ECDH shared secret mismatch")
	}

	// Change PIN and re-login with new PIN on slot 0.
	if err := mod.SetPIN(sess, []byte("123456"), []byte("654321")); err != nil {
		t.Fatalf("SetPIN: %v", err)
	}
	if err := mod.Logout(sess); err != nil {
		t.Fatalf("Logout: %v", err)
	}
	if err := mod.Login(sess, pkcs11.UserNormal, []byte("654321")); err != nil {
		t.Fatalf("Login with new PIN: %v", err)
	}
}

func TestYubiKey6PQCPKCS11(t *testing.T) {
	ctx := t.Context()
	svc := pcsctest.Use(t)

	card := yktest.NewCard()
	var (
		edPub    ed25519.PublicKey
		x25519Pk *ecdh.PublicKey
		mlPub    *mldsa.PublicKey
	)
	if _, err := ykpiv.Do(ctx, card, func(c *ykpiv.Card) (struct{}, error) {
		if err := c.AuthenticateAdministrator(ctx, stdpiv.AES128, pivtest.DefaultAdministrationKey[:16]); err != nil {
			return struct{}{}, err
		}
		kEd, err := c.GenerateKey(ctx, stdpiv.SlotSignature, ykpiv.AlgEd25519, ykpiv.KeyOptions{})
		if err != nil {
			return struct{}{}, err
		}
		edPub = kEd.Public().(ed25519.PublicKey)

		s82, _ := stdpiv.RetiredSlot(1)
		kX, err := c.GenerateKey(ctx, s82, ykpiv.AlgX25519, ykpiv.KeyOptions{})
		if err != nil {
			return struct{}{}, err
		}
		x25519Pk = kX.Public().(*ecdh.PublicKey)

		kML, err := c.GenerateKey(ctx, stdpiv.SlotAuthentication, ykpiv.AlgMLDSA65, ykpiv.KeyOptions{})
		if err != nil {
			return struct{}{}, err
		}
		mlPub = kML.Public().(*mldsa.PublicKey)

		if _, err := c.GenerateKey(ctx, stdpiv.SlotKeyManagement, ykpiv.AlgMLKEM768, ykpiv.KeyOptions{}); err != nil {
			return struct{}{}, err
		}
		return struct{}{}, nil
	}, ykpiv.WithChannelOptions(stdpiv.WithExtendedLength())); err != nil {
		t.Fatalf("seed YubiKey 6: %v", err)
	}
	svc.AddReader("Yubico YubiKey 6 FIDO+CCID", &pcsctest.Card{Respond: card.Respond})

	mod := pkcs11.NewModule(pivpkcs11.NewProvider(pivpkcs11.WithReaderFilter("yubikey 6")))
	if err := mod.Initialize(); err != nil {
		t.Fatalf("Initialize: %v", err)
	}
	defer func() { _ = mod.Finalize() }()

	slots, err := mod.GetSlotList(true)
	if err != nil || len(slots) != 1 {
		t.Fatalf("GetSlotList = (%v, %v)", slots, err)
	}
	tokInfo, err := mod.GetTokenInfo(slots[0])
	if err != nil || tokInfo.ManufacturerID != "Yubico" {
		t.Fatalf("GetTokenInfo = (%+v, %v), want Yubico", tokInfo, err)
	}

	sess, err := mod.OpenSession(slots[0], pkcs11.SessionSerialSession|pkcs11.SessionRWSession)
	if err != nil {
		t.Fatalf("OpenSession: %v", err)
	}
	defer func() { _ = mod.CloseSession(sess) }()
	if err := mod.Login(sess, pkcs11.UserNormal, []byte("123456")); err != nil {
		t.Fatalf("Login: %v", err)
	}

	msg := []byte("yubikey 6 pqc pkcs11 payload")

	// 1. Ed25519 (9C).
	edPrivH := findObjectBySlot(t, mod, sess, pkcs11.ClassPrivateKey, stdpiv.SlotSignature)
	if err := mod.SignInit(sess, pkcs11.Mechanism{Type: pkcs11.MechEdDSA}, edPrivH); err != nil {
		t.Fatalf("SignInit(EdDSA): %v", err)
	}
	edSig, err := mod.Sign(sess, msg)
	if err != nil || !ed25519.Verify(edPub, msg, edSig) {
		t.Fatalf("Ed25519 sign/verify failed: err=%v len=%d", err, len(edSig))
	}

	// 2. X25519 ECDH (retired slot 82).
	s82, _ := stdpiv.RetiredSlot(1)
	xPrivH := findObjectBySlot(t, mod, sess, pkcs11.ClassPrivateKey, s82)
	peerX, _ := ecdh.X25519().GenerateKey(rand.Reader)
	hXSec, err := mod.DeriveKey(sess, pkcs11.Mechanism{
		Type:      pkcs11.MechECDH1Derive,
		Parameter: &pkcs11.ECDHParams{PublicData: peerX.PublicKey().Bytes()},
	}, xPrivH, nil)
	if err != nil {
		t.Fatalf("DeriveKey(X25519): %v", err)
	}
	xAttrs, _ := mod.GetAttributeValue(sess, hXSec, []pkcs11.AttributeType{pkcs11.AttrValue})
	wantX, _ := peerX.ECDH(x25519Pk)
	if !bytes.Equal(xAttrs[0].Value, wantX) {
		t.Fatalf("X25519 derived secret mismatch")
	}

	// 3. ML-DSA-65 (9A) with FIPS 204 context string.
	mlPrivH := findObjectBySlot(t, mod, sess, pkcs11.ClassPrivateKey, stdpiv.SlotAuthentication)
	if err := mod.SignInit(sess, pkcs11.Mechanism{
		Type:      pkcs11.MechMLDSA,
		Parameter: &pkcs11.SignAdditionalContext{Context: []byte("pkcs11-ctx")},
	}, mlPrivH); err != nil {
		t.Fatalf("SignInit(ML-DSA): %v", err)
	}
	mlSig, err := mod.Sign(sess, msg)
	if err != nil {
		t.Fatalf("Sign(ML-DSA): %v", err)
	}
	if err := mldsa.Verify(mlPub, msg, mlSig, &mldsa.Options{Context: "pkcs11-ctx"}); err != nil {
		t.Fatalf("mldsa.Verify: %v", err)
	}

	// 4. ML-KEM-768 (9D) CKM_ML_KEM EncapsulateKey + hardware DecapsulateKey.
	kemPubH := findObjectBySlot(t, mod, sess, pkcs11.ClassPublicKey, stdpiv.SlotKeyManagement)
	kemPrivH := findObjectBySlot(t, mod, sess, pkcs11.ClassPrivateKey, stdpiv.SlotKeyManagement)
	kemCT, hSS1, err := mod.EncapsulateKey(sess, pkcs11.Mechanism{Type: pkcs11.MechMLKEM}, kemPubH, nil)
	if err != nil {
		t.Fatalf("EncapsulateKey(ML-KEM-768): %v", err)
	}
	hSS2, err := mod.DecapsulateKey(sess, pkcs11.Mechanism{Type: pkcs11.MechMLKEM}, kemPrivH, nil, kemCT)
	if err != nil {
		t.Fatalf("DecapsulateKey(ML-KEM-768): %v", err)
	}
	v1, _ := mod.GetAttributeValue(sess, hSS1, []pkcs11.AttributeType{pkcs11.AttrValue})
	v2, _ := mod.GetAttributeValue(sess, hSS2, []pkcs11.AttributeType{pkcs11.AttrValue})
	if len(v1[0].Value) != 32 || !bytes.Equal(v1[0].Value, v2[0].Value) {
		t.Fatalf("ML-KEM shared secret mismatch: len=%d", len(v1[0].Value))
	}

	// 5. Authenticate as SO (management key) and GenerateKeyPair via PKCS#11 into retired slot 84 (ECDSA P-256).
	if err := mod.Logout(sess); err != nil {
		t.Fatalf("Logout(UserNormal): %v", err)
	}
	if err := mod.Login(sess, pkcs11.UserSO, pivtest.DefaultAdministrationKey[:16]); err != nil {
		t.Fatalf("Login(UserSO): %v", err)
	}
	s84, _ := stdpiv.RetiredSlot(3)
	genPubH, genPrivH, err := mod.GenerateKeyPair(
		sess,
		pkcs11.Mechanism{Type: pkcs11.MechECKeyPairGen},
		[]pkcs11.Attribute{pkcs11.AttrBytes(pkcs11.AttrID, []byte{byte(s84)})},
		[]pkcs11.Attribute{pkcs11.AttrBytes(pkcs11.AttrID, []byte{byte(s84)})},
	)
	if err != nil || genPubH == 0 || genPrivH == 0 {
		t.Fatalf("GenerateKeyPair = (%d, %d, %v)", genPubH, genPrivH, err)
	}
	// Ensure crypto/mlkem is referenced cleanly.
	_ = mlkem.SharedKeySize
}
