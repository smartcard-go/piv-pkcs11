# smartcard-go/piv-pkcs11

Pure-Go PKCS#11 v3.2 provider and loadable C shared library (`piv_pkcs11.so` / `.dylib` / `.dll`) for any NIST SP 800-73-5 PIV smartcard ([`github.com/smartcard-go/piv`](https://github.com/smartcard-go/piv)), built on [`github.com/smartcard-go/pkcs11`](https://github.com/smartcard-go/pkcs11).

## Supported Algorithms & Features

- **Standard PIV (SP 800-73-5 & SP 800-78-5)**: RSA-1024/2048/3072 (PKCS#1 v1.5, PSS, OAEP), ECDSA P-256/P-384, ECDH (`CKM_ECDH1_DERIVE`), X.509 certificates, PIN login/change (`C_Login`, `C_SetPIN`), on-card key generation (`C_GenerateKeyPair` with `CKU_SO` / management key), and certificate/data object creation & deletion (`C_CreateObject`, `C_DestroyObject`).
- **PIV Data Objects (`CKO_DATA`)**: Exposes all populated standard SP 800-73-5 PIV containers (CCC, CHUID, Discovery, Key History, Security Object, BIT Group, SM Signer, plus PIN-protected Fingerprints, Facial Image, Printed Information, Iris Images, and Pairing Code after `C_Login`).
- **Slot Naming**: Each PIV slot maps to `CKA_ID = []byte{byte(slot)}` (for example `0x9A`, `0x9C`, `0x9D`, `0x9E`, `0x82`..`0x95`) and `CKA_LABEL = "PIV <HEX>"` (`"PIV 9A"`, `"PIV 9C"`, ...).
- **Reader Targeting**: Set `PIV_PKCS11_READER` to select a specific PC/SC reader (substring or 0-based index) without prompting.

## Building & Using the Shared Module

```bash
make build
# Produces piv_pkcs11.so implementing PKCS#11 v2.40 (C_GetFunctionList) and v3.2 (C_GetInterface)

pkcs11-tool --module ./piv_pkcs11.so --list-slots --list-objects --login
ssh-keygen -D ./piv_pkcs11.so
```

For `p11-kit` auto-discovery, copy [`piv-pkcs11.module`](piv-pkcs11.module) into `~/.config/pkcs11/modules/` or `/usr/share/p11-kit/modules/`.

## Testing

```bash
CGO_ENABLED=0 go test -v -count=1 .            # pure-Go tests via pcsctest
CGO_ENABLED=1 go test -v -race -count=1 ./...  # C dlopen, pkcs11-tool, ssh-keygen -D, and pkcs11/client + URI E2E
```
