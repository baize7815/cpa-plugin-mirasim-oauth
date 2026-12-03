.PHONY: build test clean

build:
	CGO_ENABLED=1 go build -buildmode=c-shared -trimpath -ldflags "-s -w" -o bin/mirasim.dll ./cmd/mirasim-plugin

test:
	go test -v ./...

clean:
	rm -rf bin out *.zip checksums.txt
