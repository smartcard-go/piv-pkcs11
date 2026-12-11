package pivpkcs11

import (
	"slices"

	"github.com/smartcard-go/pkcs11"
)

// Token implements [pkcs11.Token] and [pkcs11.MechanismLister] for a PIV card
// inserted in a [Slot].
type Token struct {
	slot *Slot
}

// Info implements [pkcs11.Token].
func (t *Token) Info() pkcs11.TokenInfo {
	t.slot.mu.Lock()
	app := t.slot.app
	cardUUID := t.slot.cardUUID
	t.slot.mu.Unlock()

	label := app.Label
	if label == "" {
		label = "PIV Card"
	}
	serial := "00000000"
	if len(cardUUID) >= 16 {
		serial = cardUUID[:16]
	} else if cardUUID != "" {
		serial = cardUUID
	}

	return pkcs11.TokenInfo{
		Label:          label,
		ManufacturerID: "PIV",
		Model:          "SP 800-73-5",
		SerialNumber:   serial,
		Flags: pkcs11.TokenRNG |
			pkcs11.TokenLoginRequired |
			pkcs11.TokenUserPINInitialized |
			pkcs11.TokenInitialized,
		MinPINLen:       6,
		MaxPINLen:       8,
		HardwareVersion: pkcs11.Version{Major: app.Version.Major, Minor: app.Version.Minor},
		FirmwareVersion: pkcs11.Version{Major: app.Version.Major, Minor: app.Version.Minor},
	}
}

// Mechanisms implements [pkcs11.MechanismLister], advertising SP 800-78-5
// hardware mechanisms (RSA, ECDSA, ECDH) alongside digest mechanisms.
func (t *Token) Mechanisms() []pkcs11.MechanismInfo {
	mechs := slices.Clone(pkcs11.DefaultMechanisms())
	mechs = slices.DeleteFunc(mechs, func(m pkcs11.MechanismInfo) bool {
		switch m.Type {
		case pkcs11.MechMLDSA,
			pkcs11.MechMLDSAKeyPairGen,
			pkcs11.MechMLKEM,
			pkcs11.MechMLKEMKeyPairGen,
			pkcs11.MechEdDSA,
			pkcs11.MechECEdwardsKeyPairGen,
			pkcs11.MechECMontgomeryKeyPairGn:
			return true
		}
		return false
	})
	for i := range mechs {
		switch mechs[i].Type {
		case pkcs11.MechSHA1, pkcs11.MechSHA256, pkcs11.MechSHA384, pkcs11.MechSHA512:
		default:
			mechs[i].Flags |= pkcs11.MechFlagHardware
		}
	}
	return mechs
}

// OpenSession implements [pkcs11.Token].
func (t *Token) OpenSession(rw bool) (pkcs11.Session, error) {
	if !t.slot.refreshPresent() {
		return nil, pkcs11.ErrTokenNotPresent
	}
	return &Session{
		token: t,
		rw:    rw,
	}, nil
}
