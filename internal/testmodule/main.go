// Command testmodule builds a self-contained PKCS#11 v3.2 C shared library
// backed by an in-memory standard SP 800-73-5 virtual PIV card (seeded with
// ECDSA P-256 in 9A, ECDSA P-384 in 9C, and RSA-2048 in 9D) for C dlopen
// end-to-end testing.
package main

import (
	"context"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"time"

	"github.com/smartcard-go/piv"
	"github.com/smartcard-go/piv/pivtest"
	pivpkcs11 "github.com/smartcard-go/piv-pkcs11"
	"github.com/smartcard-go/pkcs11"
	_ "github.com/smartcard-go/pkcs11/cabi"
)

func init() {
	ctx := context.Background()
	card := pivtest.NewCard()
	_, err := piv.Do(ctx, card, func(c *piv.Card) (struct{}, error) {
		if err := c.AuthenticateAdministrator(ctx, piv.AES128, pivtest.DefaultAdministrationKey); err != nil {
			return struct{}{}, err
		}
		if err := c.VerifyPIN(ctx, piv.ApplicationPIN, []byte("123456")); err != nil {
			return struct{}{}, err
		}

		k9A, err := c.GenerateKey(ctx, piv.SlotAuthentication, piv.ECCP256)
		if err != nil {
			return struct{}{}, err
		}
		signer9A := k9A.Signer(ctx)
		now := time.Now().UTC()

		signCert := func(cn string, pub any) (*x509.Certificate, error) {
			tmpl := &x509.Certificate{
				SerialNumber:          big.NewInt(1),
				Subject:               pkix.Name{CommonName: cn},
				NotBefore:             now.Add(-time.Hour),
				NotAfter:              now.Add(24 * time.Hour),
				KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
				BasicConstraintsValid: true,
			}
			der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, signer9A)
			if err != nil {
				return nil, err
			}
			return x509.ParseCertificate(der)
		}

		c9A, err := signCert("Virtual PIV 9A", k9A.Public())
		if err != nil {
			return struct{}{}, err
		}
		if err := c.PutCertificate(ctx, piv.SlotAuthentication, c9A); err != nil {
			return struct{}{}, err
		}

		k9C, err := c.GenerateKey(ctx, piv.SlotSignature, piv.ECCP384)
		if err != nil {
			return struct{}{}, err
		}
		c9C, err := signCert("Virtual PIV 9C", k9C.Public())
		if err != nil {
			return struct{}{}, err
		}
		if err := c.PutCertificate(ctx, piv.SlotSignature, c9C); err != nil {
			return struct{}{}, err
		}

		k9D, err := c.GenerateKey(ctx, piv.SlotKeyManagement, piv.RSA2048)
		if err != nil {
			return struct{}{}, err
		}
		c9D, err := signCert("Virtual PIV 9D", k9D.Public())
		if err != nil {
			return struct{}{}, err
		}
		return struct{}{}, c.PutCertificate(ctx, piv.SlotKeyManagement, c9D)
	})
	if err != nil {
		panic(err)
	}
	pkcs11.Register(pivpkcs11.NewProvider(
		pivpkcs11.WithVirtualCard("Virtual PIV Card", card),
	))
}

func main() {}
