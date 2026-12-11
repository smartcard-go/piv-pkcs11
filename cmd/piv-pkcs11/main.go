// Command piv-pkcs11 builds a loadable PKCS#11 v3.2 C shared library
// exposing NIST SP 800-73-5 PIV smartcards over PC/SC.
//
// Build as a C shared library:
//
//	go build -buildmode=c-shared -o piv_pkcs11.so ./cmd/piv-pkcs11
package main

import (
	"os"

	pivpkcs11 "github.com/smartcard-go/piv-pkcs11"
	"github.com/smartcard-go/pkcs11"
	_ "github.com/smartcard-go/pkcs11/cabi"
)

func init() {
	pkcs11.Register(pivpkcs11.NewProvider(
		pivpkcs11.WithReaderFilter(os.Getenv("PIV_PKCS11_READER")),
	))
}

func main() {}
