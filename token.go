package pivpkcs11

import (
	"fmt"
	"slices"

	"github.com/smartcard-go/pkcs11"
	ykpiv "github.com/smartcard-go/yubikey/piv"
)

// Token implements [pkcs11.Token] and [pkcs11.MechanismLister] for a PIV card
// or YubiKey inserted in a [Slot].
type Token struct {
	slot *Slot
}

// Info implements [pkcs11.Token].
func (t *Token) Info() pkcs11.TokenInfo {
	t.slot.mu.Lock()
	isYK := t.slot.yubikey
	ver := t.slot.ykVer
	serialNum := t.slot.ykSerial
	t.slot.mu.Unlock()

	label := "PIV Card"
	mfg := "PIV"
	model := "SP 800-73-5"
	serial := "00000000"
	if isYK {
		mfg = "Yubico"
		model = fmt.Sprintf("YubiKey %s", ver)
		if serialNum != 0 {
			label = fmt.Sprintf("YubiKey PIV #%d", serialNum)
			serial = fmt.Sprintf("%d", serialNum)
		} else {
			label = "YubiKey PIV"
		}
	}

	return pkcs11.TokenInfo{
		Label:          label,
		ManufacturerID: mfg,
		Model:          model,
		SerialNumber:   serial,
		Flags: pkcs11.TokenRNG |
			pkcs11.TokenLoginRequired |
			pkcs11.TokenUserPINInitialized |
			pkcs11.TokenInitialized,
		MinPINLen:       6,
		MaxPINLen:       8,
		HardwareVersion: pkcs11.Version{Major: ver.Major, Minor: ver.Minor},
		FirmwareVersion: pkcs11.Version{Major: ver.Major, Minor: ver.Minor},
	}
}

// Mechanisms implements [pkcs11.MechanismLister], advertising hardware-backed
// mechanisms available on generic PIV cards and YubiKey 5.7+/6.
func (t *Token) Mechanisms() []pkcs11.MechanismInfo {
	mechs := slices.Clone(pkcs11.DefaultMechanisms())

	t.slot.mu.Lock()
	isYK := t.slot.yubikey
	ver := t.slot.ykVer
	t.slot.mu.Unlock()

	// Ensure YubiKey 6 ML-DSA / ML-KEM hardware flags are accurate for firmware < 6.
	if !isYK || !ykpiv.FeatureMLDSA.SupportedBy(ver) {
		mechs = slices.DeleteFunc(mechs, func(m pkcs11.MechanismInfo) bool {
			return m.Type == pkcs11.MechMLDSA ||
				m.Type == pkcs11.MechMLDSAKeyPairGen ||
				m.Type == pkcs11.MechMLKEM ||
				m.Type == pkcs11.MechMLKEMKeyPairGen
		})
	}
	if !isYK || !ykpiv.FeatureEd25519.SupportedBy(ver) {
		mechs = slices.DeleteFunc(mechs, func(m pkcs11.MechanismInfo) bool {
			return m.Type == pkcs11.MechEdDSA ||
				m.Type == pkcs11.MechECEdwardsKeyPairGen ||
				m.Type == pkcs11.MechECMontgomeryKeyPairGn
		})
	}
	// Mark hardware key operations.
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
