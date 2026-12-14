package pivpkcs11

import (
	"encoding/asn1"
	"encoding/binary"
	"fmt"
	"strconv"
	"strings"

	"github.com/smartcard-go/piv"
	"github.com/smartcard-go/pkcs11"
)

type pivDataObjectSpec struct {
	tag   piv.Tag
	label string
	oid   asn1.ObjectIdentifier
	pin   bool
}

// standardPIVDataObjects lists all standard NIST SP 800-73-5 PIV data containers.
var standardPIVDataObjects = []pivDataObjectSpec{
	{
		tag:   piv.ObjectCapability,
		label: "Card Capability Container",
		oid:   asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 7, 1, 219, 0},
	},
	{
		tag:   piv.ObjectCHUID,
		label: "Card Holder Unique Identifier",
		oid:   asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 7, 2, 48, 0},
	},
	{
		tag:   piv.ObjectFingerprints,
		label: "Cardholder Fingerprints",
		oid:   asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 7, 2, 96, 16},
		pin:   true,
	},
	{
		tag:   piv.ObjectSecurityObject,
		label: "Security Object",
		oid:   asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 7, 2, 144, 0},
	},
	{
		tag:   piv.ObjectFacialImage,
		label: "Cardholder Facial Image",
		oid:   asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 7, 2, 96, 48},
		pin:   true,
	},
	{
		tag:   piv.ObjectPrintedInformation,
		label: "Printed Information",
		oid:   asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 7, 2, 48, 1},
		pin:   true,
	},
	{
		tag:   piv.ObjectDiscovery,
		label: "Discovery Object",
		oid:   asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 7, 2, 96, 80},
	},
	{
		tag:   piv.ObjectKeyHistory,
		label: "Key History Object",
		oid:   asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 7, 2, 96, 96},
	},
	{
		tag:   piv.ObjectIrisImages,
		label: "Cardholder Iris Images",
		oid:   asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 7, 2, 16, 21},
		pin:   true,
	},
	{
		tag:   piv.ObjectBiometricGroup,
		label: "Biometric Information Templates Group Template",
		oid:   asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 7, 2, 16, 22},
	},
	{
		tag:   piv.ObjectSecureMessagingSigner,
		label: "Secure Messaging Certificate Signer",
		oid:   asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 7, 2, 16, 23},
	},
	{
		tag:   piv.ObjectPairingCode,
		label: "Pairing Code Reference Data Container",
		oid:   asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 7, 2, 16, 24},
		pin:   true,
	},
}

func dataObjectUniqueKey(tag piv.Tag) string {
	return fmt.Sprintf("data:%06x", uint32(tag))
}

func newPIVDataObject(spec pivDataObjectSpec, value []byte) pkcs11.Object {
	attrs := []pkcs11.Attribute{
		pkcs11.AttrUlong(pkcs11.AttrClass, uint64(pkcs11.ClassData)),
		pkcs11.AttrBool(pkcs11.AttrToken, true),
		pkcs11.AttrBool(pkcs11.AttrPrivate, spec.pin),
		pkcs11.AttrString(pkcs11.AttrLabel, spec.label),
		pkcs11.AttrString(pkcs11.AttrApplication, "PIV"),
		pkcs11.AttrBytes(pkcs11.AttrValue, value),
		pkcs11.AttrBool(pkcs11.AttrModifiable, true),
		pkcs11.AttrBool(pkcs11.AttrCopyable, false),
		pkcs11.AttrBool(pkcs11.AttrDestroyable, true),
	}
	if len(spec.oid) > 0 {
		if derOID, err := asn1.Marshal(spec.oid); err == nil {
			attrs = append(attrs, pkcs11.AttrBytes(pkcs11.AttrObjectID, derOID))
		}
	}
	return pkcs11.Object{
		UniqueKey:  dataObjectUniqueKey(spec.tag),
		Attributes: attrs,
	}
}

func resolveDataObjectSpec(attrs []pkcs11.Attribute) (pivDataObjectSpec, bool) {
	if rawOID := findAttrBytes(attrs, nil, pkcs11.AttrObjectID); len(rawOID) > 0 {
		var oid asn1.ObjectIdentifier
		if rest, err := asn1.Unmarshal(rawOID, &oid); err == nil && len(rest) == 0 {
			for _, spec := range standardPIVDataObjects {
				if len(spec.oid) > 0 && oid.Equal(spec.oid) {
					return spec, true
				}
			}
		}
	}
	label := strings.TrimSpace(string(findAttrBytes(attrs, nil, pkcs11.AttrLabel)))
	if label == "" {
		return pivDataObjectSpec{}, false
	}
	for _, spec := range standardPIVDataObjects {
		if strings.EqualFold(label, spec.label) {
			return spec, true
		}
	}
	hexStr := strings.TrimPrefix(strings.TrimPrefix(label, "0x"), "0X")
	if tagVal, err := strconv.ParseUint(hexStr, 16, 32); err == nil {
		for _, spec := range standardPIVDataObjects {
			if spec.tag == piv.Tag(tagVal) {
				return spec, true
			}
		}
	}
	return pivDataObjectSpec{}, false
}

func attrUlongFromObj(o pkcs11.Object, typ pkcs11.AttributeType) (uint64, bool) {
	b, ok := o.Attr(typ)
	if !ok {
		return 0, false
	}
	if len(b) == 8 {
		return binary.NativeEndian.Uint64(b), true
	}
	if len(b) == 4 {
		return uint64(binary.NativeEndian.Uint32(b)), true
	}
	return 0, false
}

func findAttrBool(attrs []pkcs11.Attribute, typ pkcs11.AttributeType) bool {
	for _, a := range attrs {
		if a.Type == typ && len(a.Value) == 1 && a.Value[0] != 0 {
			return true
		}
	}
	return false
}

func clearPrivateDataObjects(objs []pkcs11.Object) {
	for i := range objs {
		cls, ok := attrUlongFromObj(objs[i], pkcs11.AttrClass)
		if !ok || cls != uint64(pkcs11.ClassData) {
			continue
		}
		if !findAttrBool(objs[i].Attributes, pkcs11.AttrPrivate) {
			continue
		}
		if val, ok := objs[i].Attr(pkcs11.AttrValue); ok {
			clear(val)
		}
	}
}
