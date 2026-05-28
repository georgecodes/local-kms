package kms

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"fmt"
	"io"
)

func GenerateKeyMaterial(spec KeySpec) (symmetric []byte, private interface{}, err error) {
	switch spec {
	case SpecSymmetricDefault:
		buf := make([]byte, 32)
		if _, err := io.ReadFull(rand.Reader, buf); err != nil {
			return nil, nil, err
		}
		return buf, nil, nil
	case SpecRSA2048:
		k, err := rsa.GenerateKey(rand.Reader, 2048)
		return nil, k, err
	case SpecRSA3072:
		k, err := rsa.GenerateKey(rand.Reader, 3072)
		return nil, k, err
	case SpecRSA4096:
		k, err := rsa.GenerateKey(rand.Reader, 4096)
		return nil, k, err
	case SpecECCNistP256:
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		return nil, k, err
	case SpecECCNistP384:
		k, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
		return nil, k, err
	case SpecECCNistP521:
		k, err := ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
		return nil, k, err
	default:
		return nil, nil, fmt.Errorf("unsupported KeySpec: %s", spec)
	}
}

func NewKeyID() string {
	var b [16]byte
	if _, err := io.ReadFull(rand.Reader, b[:]); err != nil {
		panic(err)
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}
