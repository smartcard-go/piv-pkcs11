//go:build cgo && unix

package pivpkcs11_test

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

const cHarness = `
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <dlfcn.h>

#define CK_PTR *
#define CK_DECLARE_FUNCTION(returnType, name) returnType name
#define CK_DECLARE_FUNCTION_POINTER(returnType, name) returnType (* name)
#define CK_CALLBACK_FUNCTION(returnType, name) returnType (* name)
#ifndef NULL_PTR
#define NULL_PTR 0
#endif

#include "pkcs11.h"

#define CHECK(expr) do { \
    CK_RV _rv = (expr); \
    if (_rv != CKR_OK) { \
        fprintf(stderr, "FAIL %s:%d: %s returned 0x%08lx\n", __FILE__, __LINE__, #expr, (unsigned long)_rv); \
        return 1; \
    } \
} while (0)

#define CHECK_EQ(a, b) do { \
    if ((a) != (b)) { \
        fprintf(stderr, "FAIL %s:%d: %s (%lu) != %s (%lu)\n", __FILE__, __LINE__, #a, (unsigned long)(a), #b, (unsigned long)(b)); \
        return 1; \
    } \
} while (0)

static int find_one(CK_FUNCTION_LIST_3_2_PTR f, CK_SESSION_HANDLE sess, CK_OBJECT_CLASS cls, const char *label, CK_OBJECT_HANDLE *out) {
    CK_ATTRIBUTE tmpl[2];
    tmpl[0].type = CKA_CLASS;
    tmpl[0].pValue = &cls;
    tmpl[0].ulValueLen = sizeof(cls);
    tmpl[1].type = CKA_LABEL;
    tmpl[1].pValue = (void *)label;
    tmpl[1].ulValueLen = (CK_ULONG)strlen(label);

    CHECK(f->C_FindObjectsInit(sess, tmpl, 2));
    CK_ULONG count = 0;
    CHECK(f->C_FindObjects(sess, out, 1, &count));
    CHECK(f->C_FindObjectsFinal(sess));
    CHECK_EQ(count, 1);
    return 0;
}

int main(int argc, char **argv) {
    if (argc != 2) {
        fprintf(stderr, "usage: %s <lib.so>\n", argv[0]);
        return 2;
    }
    void *dl = dlopen(argv[1], RTLD_NOW | RTLD_LOCAL);
    if (!dl) {
        fprintf(stderr, "dlopen(%s): %s\n", argv[1], dlerror());
        return 1;
    }

    CK_C_GetInterface get_if = (CK_C_GetInterface)dlsym(dl, "C_GetInterface");
    if (!get_if) { fprintf(stderr, "missing C_GetInterface\n"); return 1; }

    CK_VERSION v32 = {3, 2};
    CK_INTERFACE_PTR iface = NULL_PTR;
    CHECK(get_if((CK_UTF8CHAR_PTR)"PKCS 11", &v32, &iface, 0));
    CK_FUNCTION_LIST_3_2_PTR f = (CK_FUNCTION_LIST_3_2_PTR)iface->pFunctionList;

    CHECK(f->C_Initialize(NULL_PTR));

    CK_ULONG slotCount = 0;
    CHECK(f->C_GetSlotList(CK_TRUE, NULL_PTR, &slotCount));
    CHECK_EQ(slotCount, 1);
    CK_SLOT_ID slotID = 99;
    CHECK(f->C_GetSlotList(CK_TRUE, &slotID, &slotCount));
    CHECK_EQ(slotID, 0);

    CK_TOKEN_INFO tInfo;
    CHECK(f->C_GetTokenInfo(slotID, &tInfo));
    if (memcmp(tInfo.manufacturerID, "Yubico", 6) != 0) {
        fprintf(stderr, "unexpected token manufacturerID: '%.32s'\n", tInfo.manufacturerID);
        return 1;
    }

    CK_SESSION_HANDLE sess = 0;
    CHECK(f->C_OpenSession(slotID, CKF_SERIAL_SESSION | CKF_RW_SESSION, NULL_PTR, NULL_PTR, &sess));
    const char *pin = "123456";
    CHECK(f->C_Login(sess, CKU_USER, (CK_UTF8CHAR_PTR)pin, (CK_ULONG)strlen(pin)));

    /* 1. Hardware ECDSA P-256 on PIV 9A */
    CK_OBJECT_HANDLE ecPub = 0, ecPriv = 0;
    if (find_one(f, sess, CKO_PUBLIC_KEY, "PIV 9A", &ecPub)) return 1;
    if (find_one(f, sess, CKO_PRIVATE_KEY, "PIV 9A", &ecPriv)) return 1;

    const CK_BYTE msg[] = "piv-pkcs11 C dlopen hardware PQC test";
    CK_ULONG msgLen = (CK_ULONG)(sizeof(msg) - 1);
    CK_MECHANISM ecMech = { CKM_ECDSA_SHA256, NULL_PTR, 0 };
    CHECK(f->C_SignInit(sess, &ecMech, ecPriv));
    CK_BYTE ecSig[64];
    CK_ULONG ecSigLen = sizeof(ecSig);
    CHECK(f->C_Sign(sess, (CK_BYTE_PTR)msg, msgLen, ecSig, &ecSigLen));
    CHECK_EQ(ecSigLen, 64);
    CHECK(f->C_VerifyInit(sess, &ecMech, ecPub));
    CHECK(f->C_Verify(sess, (CK_BYTE_PTR)msg, msgLen, ecSig, ecSigLen));

    /* 2. Hardware ML-DSA-65 on PIV 9C */
    CK_OBJECT_HANDLE mlPriv = 0;
    if (find_one(f, sess, CKO_PRIVATE_KEY, "PIV 9C", &mlPriv)) return 1;
    CK_MECHANISM mlMech = { CKM_ML_DSA, NULL_PTR, 0 };
    CHECK(f->C_SignInit(sess, &mlMech, mlPriv));
    CK_ULONG mlSigLen = 0;
    CHECK(f->C_Sign(sess, (CK_BYTE_PTR)msg, msgLen, NULL_PTR, &mlSigLen));
    CHECK_EQ(mlSigLen, 3309);
    CK_BYTE mlSig[3309];
    CHECK(f->C_Sign(sess, (CK_BYTE_PTR)msg, msgLen, mlSig, &mlSigLen));
    CHECK_EQ(mlSigLen, 3309);

    /* 3. Hardware ML-KEM-768 Encapsulate + Decapsulate on PIV 9D */
    CK_OBJECT_HANDLE kemPub = 0, kemPriv = 0;
    if (find_one(f, sess, CKO_PUBLIC_KEY, "PIV 9D", &kemPub)) return 1;
    if (find_one(f, sess, CKO_PRIVATE_KEY, "PIV 9D", &kemPriv)) return 1;

    CK_MECHANISM kemMech = { CKM_ML_KEM, NULL_PTR, 0 };
    CK_BBOOL bTrue = CK_TRUE, bFalse = CK_FALSE;
    CK_ATTRIBUTE secTmpl[2] = {
        { CKA_EXTRACTABLE, &bTrue, sizeof(bTrue) },
        { CKA_SENSITIVE, &bFalse, sizeof(bFalse) }
    };
    CK_BYTE kemCT[1088];
    CK_ULONG kemCTLen = sizeof(kemCT);
    CK_OBJECT_HANDLE hEncap = 0, hDecap = 0;
    CHECK(f->C_EncapsulateKey(sess, &kemMech, kemPub, secTmpl, 2, kemCT, &kemCTLen, &hEncap));
    CHECK_EQ(kemCTLen, 1088);
    CHECK(f->C_DecapsulateKey(sess, &kemMech, kemPriv, secTmpl, 2, kemCT, kemCTLen, &hDecap));

    CK_BYTE ss1[32], ss2[32];
    CK_ATTRIBUTE a1 = { CKA_VALUE, ss1, sizeof(ss1) };
    CK_ATTRIBUTE a2 = { CKA_VALUE, ss2, sizeof(ss2) };
    CHECK(f->C_GetAttributeValue(sess, hEncap, &a1, 1));
    CHECK(f->C_GetAttributeValue(sess, hDecap, &a2, 1));
    CHECK_EQ(a1.ulValueLen, 32);
    CHECK_EQ(a2.ulValueLen, 32);
    if (memcmp(ss1, ss2, 32) != 0) {
        fprintf(stderr, "ML-KEM-768 shared secret mismatch\n");
        return 1;
    }

    CHECK(f->C_Logout(sess));
    CHECK(f->C_CloseSession(sess));
    CHECK(f->C_Finalize(NULL_PTR));
    printf("piv-pkcs11 C dlopen v3.2 E2E OK\n");
    return 0;
}
`

func TestCSharedPIVModuleDlopenE2E(t *testing.T) {
	cc, err := exec.LookPath("gcc")
	if err != nil {
		cc, err = exec.LookPath("cc")
		if err != nil {
			t.Skip("C compiler (gcc/cc) not available")
		}
	}

	var modInfo struct {
		Dir string
	}
	listOut, err := exec.Command("go", "list", "-m", "-json", "github.com/smartcard-go/pkcs11").Output()
	if err != nil {
		t.Fatalf("go list pkcs11 module: %v", err)
	}
	if err := json.NewDecoder(bytes.NewReader(listOut)).Decode(&modInfo); err != nil {
		t.Fatalf("decode go list json: %v", err)
	}
	includeDir := filepath.Join(modInfo.Dir, "cabi", "include")

	tmp := t.TempDir()
	ext := ".so"
	if runtime.GOOS == "darwin" {
		ext = ".dylib"
	}
	soPath := filepath.Join(tmp, "libpiv_pkcs11_test"+ext)

	buildCmd := exec.Command("go", "build", "-buildmode=c-shared", "-o", soPath, "./internal/testmodule")
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("go build -buildmode=c-shared failed: %v\n%s", err, out)
	}

	cSrc := filepath.Join(tmp, "harness.c")
	if err := os.WriteFile(cSrc, []byte(cHarness), 0o600); err != nil {
		t.Fatal(err)
	}
	binPath := filepath.Join(tmp, "harness")
	ccArgs := []string{"-Wall", "-Wextra", "-Werror", "-I", includeDir, cSrc, "-o", binPath}
	if runtime.GOOS == "linux" {
		ccArgs = append(ccArgs, "-ldl")
	}
	if out, err := exec.Command(cc, ccArgs...).CombinedOutput(); err != nil {
		t.Fatalf("compile C harness failed: %v\n%s", err, out)
	}

	out, err := exec.Command(binPath, soPath).CombinedOutput()
	if err != nil {
		t.Fatalf("C dlopen harness failed: %v\n%s", err, out)
	}
	if !strings.Contains(string(out), "E2E OK") {
		t.Fatalf("unexpected harness output: %s", out)
	}
	t.Logf("%s", out)
}
