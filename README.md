# smartcard-go/piv-pkcs11

Pure-Go PKCS#11 v3.2 provider and loadable C shared library (`piv_pkcs11.so` / `.dylib` / `.dll`) for any PIV smartcard ([`github.com/smartcard-go/piv`](https://github.com/smartcard-go/piv)) and YubiKey 5.7+/6 extensions ([`github.com/smartcard-go/yubikey`](https://github.com/smartcard-go/yubikey)), built on [`github.com/smartcard-go/pkcs11`](https://github.com/smartcard-go/pkcs11).

## Supported Algorithms & Features

- **Standard PIV (SP 800-73-5)**: RSA-1024/2048/3072 (PKCS#1 v1.5, PSS, OAEP), ECDSA P-256/P-384, ECDH (`CKM_ECDH1_DERIVE`), X.509 certificates, PIN login/change (`C_Login`, `C_SetPIN`), on-card keygen (`C_GenerateKeyPair`).
- **YubiKey 5.7+/6 Extensions**: RSA-4096, Ed25519 (`CKM_EDDSA`), X25519 (`CKM_ECDH1_DERIVE`), cert-less slot discovery via `GET METADATA` (`0xF7`), FIPS 204 **ML-DSA-44/65/87** (`CKM_ML_DSA` with optional context), and FIPS 203 **ML-KEM-512/768/1024** (`C_EncapsulateKey` / hardware `C_DecapsulateKey`).
- **Slot Naming**: Each PIV slot maps to `CKA_ID = []byte{byte(slot)}` (for example `0x9A`, `0x9C`, `0x9D`, `0x9E`, `0x82`..`0x95`) and `CKA_LABEL = "PIV <HEX>"` (`"PIV 9A"`, `"PIV 9C"`, ...).
- **Reader Targeting**: Set `PIV_PKCS11_READER` to select a specific PC/SC reader (substring or 0-based index) without prompting.

## Building & Using the Shared Module

```bash
make build
# Produces piv_pkcs11.so implementing PKCS#11 v2.40 (C_GetFunctionList) and v3.2 (C_GetInterface)

pkcs11-tool --module ./piv_pkcs11.so --list-slots --list-objects --login
```

## Testing

```bash
CGO_ENABLED=0 go test -v -race -count=1 .     # pure-Go tests via pcsctest (generic PIV + YubiKey 6)
CGO_ENABLED=1 go test -v -race -count=1 ./...   # includes real C dlopen harness against OASIS v3.2 headers
```
