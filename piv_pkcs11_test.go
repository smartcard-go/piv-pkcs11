package pivpkcs11_test

import (
	"bytes"
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"slices"
	"testing"
	"time"

	"github.com/smartcard-go/pcsc/pcsctest"
	"github.com/smartcard-go/piv"
	"github.com/smartcard-go/piv/pivtest"
	pivpkcs11 "github.com/smartcard-go/piv-pkcs11"
	"github.com/smartcard-go/pkcs11"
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

func findObjectBySlot(t *testing.T, mod *pkcs11.Module, sess uint64, cls pkcs11.ObjectClass, slot piv.Slot) uint64 {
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

	// Reader 0: P-256 (9A signing), P-384 (9C signing), and RSA-2048 (9D decrypt).
	// Reader 1: P-256 (9D ECDH key agreement).
	card1 := pivtest.NewCard()
	card2 := pivtest.NewCard()
	var (
		cert9A   *x509.Certificate
		ecPub    *ecdsa.PublicKey
		ec384Pub *ecdsa.PublicKey
		rsaPub   *rsa.PublicKey
		ecdh9DPb *ecdsa.PublicKey
	)
	if _, err := piv.Do(ctx, card1, func(c *piv.Card) (struct{}, error) {
		if err := c.AuthenticateAdministrator(ctx, piv.AES128, pivtest.DefaultAdministrationKey); err != nil {
			return struct{}{}, err
		}
		if err := c.VerifyPIN(ctx, piv.ApplicationPIN, []byte("123456")); err != nil {
			return struct{}{}, err
		}

		kEC, err := c.GenerateKey(ctx, piv.SlotAuthentication, piv.ECCP256)
		if err != nil {
			return struct{}{}, err
		}
		ecPub = kEC.Public().(*ecdsa.PublicKey)
		signer9A := kEC.Signer(ctx)
		cert9A = issueSelfSignedCert(t, "Generic EC 9A", ecPub, signer9A)
		if err := c.PutCertificate(ctx, piv.SlotAuthentication, cert9A); err != nil {
			return struct{}{}, err
		}

		k384, err := c.GenerateKey(ctx, piv.SlotSignature, piv.ECCP384)
		if err != nil {
			return struct{}{}, err
		}
		ec384Pub = k384.Public().(*ecdsa.PublicKey)
		if err := c.PutCertificate(ctx, piv.SlotSignature, issueSelfSignedCert(t, "Generic EC 9C", ec384Pub, signer9A)); err != nil {
			return struct{}{}, err
		}

		kRSA, err := c.GenerateKey(ctx, piv.SlotKeyManagement, piv.RSA2048)
		if err != nil {
			return struct{}{}, err
		}
		rsaPub = kRSA.Public().(*rsa.PublicKey)
		return struct{}{}, c.PutCertificate(ctx, piv.SlotKeyManagement, issueSelfSignedCert(t, "Generic RSA 9D", rsaPub, signer9A))
	}); err != nil {
		t.Fatalf("seed generic PIV card 1: %v", err)
	}

	if _, err := piv.Do(ctx, card2, func(c *piv.Card) (struct{}, error) {
		if err := c.AuthenticateAdministrator(ctx, piv.AES128, pivtest.DefaultAdministrationKey); err != nil {
			return struct{}{}, err
		}
		kECDH, err := c.GenerateKey(ctx, piv.SlotKeyManagement, piv.ECCP256)
		if err != nil {
			return struct{}{}, err
		}
		ecdh9DPb = kECDH.Public().(*ecdsa.PublicKey)
		caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return struct{}{}, err
		}
		return struct{}{}, c.PutCertificate(ctx, piv.SlotKeyManagement, issueSelfSignedCert(t, "Generic ECDH 9D", ecdh9DPb, caKey))
	}); err != nil {
		t.Fatalf("seed generic PIV card 2: %v", err)
	}

	svc.AddReader("Generic PIV Reader 00 00", &pcsctest.Card{Respond: card1.Respond})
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

	// Verify only standard SP 800-78-5 mechanisms are advertised (no vendor PQC/EdDSA).
	mechs, err := mod.GetMechanismList(slots[0])
	if err != nil {
		t.Fatalf("GetMechanismList: %v", err)
	}
	if !slices.Contains(mechs, pkcs11.MechECDSASHA256) || !slices.Contains(mechs, pkcs11.MechRSAPKCS) || !slices.Contains(mechs, pkcs11.MechECDH1Derive) {
		t.Fatalf("missing expected SP 800-78-5 mechanisms: %v", mechs)
	}
	for _, forbidden := range []pkcs11.MechanismType{pkcs11.MechMLDSA, pkcs11.MechMLKEM, pkcs11.MechEdDSA} {
		if slices.Contains(mechs, forbidden) {
			t.Fatalf("unexpected non-PIV-standard mechanism %v in mechanism list", forbidden)
		}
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

	// Certificate object on 9A matches stored X.509 DER.
	certH := findObjectBySlot(t, mod, sess, pkcs11.ClassCertificate, piv.SlotAuthentication)
	certAttrs, err := mod.GetAttributeValue(sess, certH, []pkcs11.AttributeType{pkcs11.AttrValue})
	if err != nil || !bytes.Equal(certAttrs[0].Value, cert9A.Raw) {
		t.Fatalf("certificate AttrValue mismatch: err=%v len=%d", err, len(certAttrs[0].Value))
	}

	// Sign with 9A ECDSA P-256 and verify via PKCS#11 C_Verify.
	ecPubH := findObjectBySlot(t, mod, sess, pkcs11.ClassPublicKey, piv.SlotAuthentication)
	ecPrivH := findObjectBySlot(t, mod, sess, pkcs11.ClassPrivateKey, piv.SlotAuthentication)
	msg := []byte("generic piv pkcs11 message")
	if err := mod.SignInit(sess, pkcs11.Mechanism{Type: pkcs11.MechECDSASHA256}, ecPubH); err == nil {
		t.Fatal("expected SignInit with public key to fail")
	}
	if err := mod.SignInit(sess, pkcs11.Mechanism{Type: pkcs11.MechECDSASHA256}, ecPrivH); err != nil {
		t.Fatalf("SignInit(ECDSA P-256): %v", err)
	}
	sig, err := mod.Sign(sess, msg)
	if err != nil {
		t.Fatalf("Sign(ECDSA P-256): %v", err)
	}
	if err := mod.VerifyInit(sess, pkcs11.Mechanism{Type: pkcs11.MechECDSASHA256}, ecPubH); err != nil {
		t.Fatalf("VerifyInit(ECDSA P-256): %v", err)
	}
	if err := mod.Verify(sess, msg, sig); err != nil {
		t.Fatalf("Verify(ECDSA P-256): %v", err)
	}

	// Sign with 9C ECDSA P-384 and verify.
	ec384PubH := findObjectBySlot(t, mod, sess, pkcs11.ClassPublicKey, piv.SlotSignature)
	ec384PrivH := findObjectBySlot(t, mod, sess, pkcs11.ClassPrivateKey, piv.SlotSignature)
	if err := mod.SignInit(sess, pkcs11.Mechanism{Type: pkcs11.MechECDSASHA384}, ec384PrivH); err != nil {
		t.Fatalf("SignInit(ECDSA P-384): %v", err)
	}
	sig384, err := mod.Sign(sess, msg)
	if err != nil || len(sig384) != 96 {
		t.Fatalf("Sign(ECDSA P-384): err=%v len=%d", err, len(sig384))
	}
	if err := mod.VerifyInit(sess, pkcs11.Mechanism{Type: pkcs11.MechECDSASHA384}, ec384PubH); err != nil {
		t.Fatalf("VerifyInit(ECDSA P-384): %v", err)
	}
	if err := mod.Verify(sess, msg, sig384); err != nil {
		t.Fatalf("Verify(ECDSA P-384): %v", err)
	}

	// Encrypt with 9D RSA-2048 public key and hardware-decrypt on the card.
	rsaPubH := findObjectBySlot(t, mod, sess, pkcs11.ClassPublicKey, piv.SlotKeyManagement)
	rsaPrivH := findObjectBySlot(t, mod, sess, pkcs11.ClassPrivateKey, piv.SlotKeyManagement)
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
	ecdh9DPrivH := findObjectBySlot(t, mod, sess2, pkcs11.ClassPrivateKey, piv.SlotKeyManagement)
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

func TestPIVGenerateKeyPairAndFilter(t *testing.T) {
	svc := pcsctest.Use(t)
	cardA := pivtest.NewCard()
	cardB := pivtest.NewCard()
	svc.AddReader("PIV Reader A", &pcsctest.Card{Respond: cardA.Respond})
	svc.AddReader("PIV Reader B", &pcsctest.Card{Respond: cardB.Respond})

	mod := pkcs11.NewModule(pivpkcs11.NewProvider(pivpkcs11.WithReaderFilter("reader b")))
	if err := mod.Initialize(); err != nil {
		t.Fatalf("Initialize: %v", err)
	}
	defer func() { _ = mod.Finalize() }()

	slots, err := mod.GetSlotList(true)
	if err != nil || len(slots) != 1 {
		t.Fatalf("GetSlotList(filtered) = (%v, %v)", slots, err)
	}
	si, err := mod.GetSlotInfo(slots[0])
	if err != nil || si.Description != "PIV Reader B" {
		t.Fatalf("GetSlotInfo = (%+v, %v), want PIV Reader B", si, err)
	}

	sess, err := mod.OpenSession(slots[0], pkcs11.SessionSerialSession|pkcs11.SessionRWSession)
	if err != nil {
		t.Fatalf("OpenSession: %v", err)
	}
	defer func() { _ = mod.CloseSession(sess) }()

	// Key generation without SO login or WithManagementKey must fail.
	_, _, err = mod.GenerateKeyPair(
		sess,
		pkcs11.Mechanism{Type: pkcs11.MechECKeyPairGen},
		[]pkcs11.Attribute{pkcs11.AttrBytes(pkcs11.AttrID, []byte{byte(piv.SlotCardAuthentication)})},
		[]pkcs11.Attribute{pkcs11.AttrBytes(pkcs11.AttrID, []byte{byte(piv.SlotCardAuthentication)})},
	)
	if err != pkcs11.ErrUserNotLoggedIn {
		t.Fatalf("GenerateKeyPair without UserSO = %v, want ErrUserNotLoggedIn", err)
	}

	// Authenticate as UserSO with the PIV administration key.
	if err := mod.Login(sess, pkcs11.UserSO, pivtest.DefaultAdministrationKey); err != nil {
		t.Fatalf("Login(UserSO): %v", err)
	}

	// Retired slot 82 cannot be generated per SP 800-73-5.
	s82, _ := piv.RetiredSlot(1)
	if _, _, err := mod.GenerateKeyPair(
		sess,
		pkcs11.Mechanism{Type: pkcs11.MechECKeyPairGen},
		[]pkcs11.Attribute{pkcs11.AttrBytes(pkcs11.AttrID, []byte{byte(s82)})},
		[]pkcs11.Attribute{pkcs11.AttrBytes(pkcs11.AttrID, []byte{byte(s82)})},
	); err != pkcs11.ErrAttributeValueInvalid {
		t.Fatalf("GenerateKeyPair(82) = %v, want ErrAttributeValueInvalid", err)
	}

	// Generate P-256 into 9E (Card Authentication), switch to UserNormal, and sign.
	genPubH, genPrivH, err := mod.GenerateKeyPair(
		sess,
		pkcs11.Mechanism{Type: pkcs11.MechECKeyPairGen},
		[]pkcs11.Attribute{pkcs11.AttrBytes(pkcs11.AttrID, []byte{byte(piv.SlotCardAuthentication)})},
		[]pkcs11.Attribute{pkcs11.AttrBytes(pkcs11.AttrID, []byte{byte(piv.SlotCardAuthentication)})},
	)
	if err != nil || genPubH == 0 || genPrivH == 0 {
		t.Fatalf("GenerateKeyPair(9E) = (%d, %d, %v)", genPubH, genPrivH, err)
	}
	if err := mod.SignInit(sess, pkcs11.Mechanism{Type: pkcs11.MechECDSASHA256}, genPrivH); err != nil {
		t.Fatalf("SignInit(9E): %v", err)
	}
	msg := []byte("card auth 9E test")
	sig, err := mod.Sign(sess, msg)
	if err != nil || len(sig) != 64 {
		t.Fatalf("Sign(9E): err=%v len=%d", err, len(sig))
	}
	if err := mod.VerifyInit(sess, pkcs11.Mechanism{Type: pkcs11.MechECDSASHA256}, genPubH); err != nil {
		t.Fatalf("VerifyInit(9E): %v", err)
	}
	if err := mod.Verify(sess, msg, sig); err != nil {
		t.Fatalf("Verify(9E): %v", err)
	}
	_ = sha256.Sum256(msg)
}
