.PHONY: test vet build clean

build:
	go build -buildmode=c-shared -o piv_pkcs11.so ./cmd/piv-pkcs11

test:
	CGO_ENABLED=0 go test -v -race -count=1 .
	CGO_ENABLED=1 go test -v -race -count=1 ./...

vet:
	go vet ./...
	CGO_ENABLED=0 GOOS=darwin go vet .
	CGO_ENABLED=0 GOOS=windows go vet .

clean:
	rm -f piv_pkcs11.so piv_pkcs11.dylib piv_pkcs11.dll piv_pkcs11.h coverage.out
