// Command testmodule builds a self-contained PKCS#11 v3.2 C shared library
// backed by an in-memory virtual YubiKey 6 (seeded with ECDSA P-256 in 9A,
// ML-DSA-65 in 9C, and ML-KEM-768 in 9D) for C dlopen end-to-end testing.
package main

import (
	"context"

	stdpiv "github.com/smartcard-go/piv"
	"github.com/smartcard-go/piv/pivtest"
	pivpkcs11 "github.com/smartcard-go/piv-pkcs11"
	"github.com/smartcard-go/pkcs11"
	_ "github.com/smartcard-go/pkcs11/cabi"
	ykpiv "github.com/smartcard-go/yubikey/piv"
	"github.com/smartcard-go/yubikey/yktest"
)

func init() {
	ctx := context.Background()
	card := yktest.NewCard()
	_, err := ykpiv.Do(ctx, card, func(c *ykpiv.Card) (struct{}, error) {
		if err := c.AuthenticateAdministrator(ctx, stdpiv.AES128, pivtest.DefaultAdministrationKey[:16]); err != nil {
			return struct{}{}, err
		}
		if _, err := c.GenerateKey(ctx, stdpiv.SlotAuthentication, stdpiv.ECCP256, ykpiv.KeyOptions{}); err != nil {
			return struct{}{}, err
		}
		if _, err := c.GenerateKey(ctx, stdpiv.SlotSignature, ykpiv.AlgMLDSA65, ykpiv.KeyOptions{}); err != nil {
			return struct{}{}, err
		}
		if _, err := c.GenerateKey(ctx, stdpiv.SlotKeyManagement, ykpiv.AlgMLKEM768, ykpiv.KeyOptions{}); err != nil {
			return struct{}{}, err
		}
		return struct{}{}, nil
	}, ykpiv.WithChannelOptions(stdpiv.WithExtendedLength()))
	if err != nil {
		panic(err)
	}
	pkcs11.Register(pivpkcs11.NewProvider(
		pivpkcs11.WithVirtualCard("Virtual YubiKey 6", card),
	))
}

func main() {}
