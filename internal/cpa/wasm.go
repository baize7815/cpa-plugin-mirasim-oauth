package cpa

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	sigVersionPrefix = "mrs-sig-v2"

	hdrMirasimDevice = "x-mirasim-device"
	hdrMirasimTS     = "x-mirasim-ts"
	hdrMirasimNonce  = "x-mirasim-nonce"
	hdrMirasimSig    = "x-mirasim-sig"
	hdrMirasimClient = "x-mirasim-client"
)

type deviceIdentity struct {
	DeviceID      string
	PublicKeyB64  string
	PrivateKeyPEM string
	Seed          []byte
}

func generateDeviceIdentity() (*deviceIdentity, error) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate ed25519 key: %w", err)
	}
	pkcs8, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, fmt.Errorf("marshal pkcs8: %w", err)
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8})
	return deriveDeviceIdentity(priv, string(pemBytes))
}

func parseDeviceIdentity(pemStr string) (*deviceIdentity, error) {
	block, _ := pem.Decode([]byte(strings.TrimSpace(pemStr)))
	if block == nil {
		return nil, errors.New("invalid PEM block for device private key")
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse pkcs8 private key: %w", err)
	}
	priv, ok := parsed.(ed25519.PrivateKey)
	if !ok {
		return nil, errors.New("device private key is not Ed25519")
	}
	return deriveDeviceIdentity(priv, strings.TrimSpace(pemStr))
}

func deriveDeviceIdentity(priv ed25519.PrivateKey, pemStr string) (*deviceIdentity, error) {
	seed := priv.Seed()
	if len(seed) != ed25519.SeedSize {
		return nil, errors.New("invalid ed25519 seed length")
	}
	spkiDER, err := x509.MarshalPKIXPublicKey(priv.Public())
	if err != nil {
		return nil, fmt.Errorf("marshal spki public key: %w", err)
	}
	pubB64 := base64.StdEncoding.EncodeToString(spkiDER)
	sum := sha256.Sum256([]byte(pubB64))
	deviceID := base64.RawURLEncoding.EncodeToString(sum[:])[:22]
	return &deviceIdentity{
		DeviceID:      deviceID,
		PublicKeyB64:  pubB64,
		PrivateKeyPEM: pemStr,
		Seed:          append([]byte(nil), seed...),
	}, nil
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func checkNoControl(s string) error {
	if strings.ContainsAny(s, "\x00\r\n") {
		return errors.New("signature field contains forbidden control characters")
	}
	return nil
}

// signCanonicalMirasim computes the mrs-sig-v2 Ed25519 request signature using Go stdlib.
func signCanonicalMirasim(seed []byte, method, path, ts, nonce, deviceID, clientVersion, credential string, meta map[string]string, body []byte) ([]byte, error) {
	if len(seed) != ed25519.SeedSize {
		return nil, errors.New("ed25519 seed must be 32 bytes")
	}
	fields := []string{strings.ToUpper(method), path, ts, nonce, deviceID, clientVersion}
	for _, f := range fields {
		if err := checkNoControl(f); err != nil {
			return nil, err
		}
	}
	if strings.IndexByte(credential, 0) >= 0 {
		return nil, errors.New("credential contains NUL byte")
	}

	metaHash := ""
	if len(meta) > 0 {
		keys := make([]string, 0, len(meta))
		for k, v := range meta {
			if v != "" {
				keys = append(keys, strings.ToLower(strings.TrimSpace(k)))
			}
		}
		if len(keys) > 0 {
			sort.Strings(keys)
			lines := make([]string, 0, len(keys))
			for _, k := range keys {
				v := meta[k]
				if v == "" {
					for origK, origV := range meta {
						if strings.EqualFold(strings.TrimSpace(origK), k) {
							v = origV
							break
						}
					}
				}
				if err := checkNoControl(k); err != nil {
					return nil, err
				}
				if err := checkNoControl(v); err != nil {
					return nil, err
				}
				lines = append(lines, k+":"+v)
			}
			metaHash = sha256Hex([]byte(strings.Join(lines, "\n")))
		}
	}

	canonical := strings.Join([]string{
		sigVersionPrefix,
		strings.ToUpper(method),
		path,
		ts,
		nonce,
		deviceID,
		clientVersion,
		sha256Hex([]byte(credential)),
		metaHash,
		sha256Hex(body),
	}, "\n")

	priv := ed25519.NewKeyFromSeed(seed)
	return ed25519.Sign(priv, []byte(canonical)), nil
}

func signRelayHeaders(dev *deviceIdentity, method, path, credential, clientVersion string, meta map[string]string, body []byte) (map[string]string, error) {
	if dev == nil || len(dev.Seed) != ed25519.SeedSize {
		return nil, errors.New("missing valid Ed25519 device identity")
	}
	ts := strconv.FormatInt(time.Now().UnixMilli(), 10)
	var nonceBuf [12]byte
	if _, err := rand.Read(nonceBuf[:]); err != nil {
		return nil, err
	}
	nonce := base64.RawURLEncoding.EncodeToString(nonceBuf[:])
	sig, err := signCanonicalMirasim(dev.Seed, method, path, ts, nonce, dev.DeviceID, clientVersion, credential, meta, body)
	if err != nil {
		return nil, err
	}
	headers := map[string]string{
		hdrMirasimDevice: dev.DeviceID,
		hdrMirasimTS:     ts,
		hdrMirasimNonce:  nonce,
		hdrMirasimSig:    base64.RawURLEncoding.EncodeToString(sig),
	}
	if clientVersion != "" {
		headers[hdrMirasimClient] = clientVersion
	}
	return headers, nil
}
