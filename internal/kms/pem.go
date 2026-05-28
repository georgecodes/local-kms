package kms

import (
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
)

func LoadPrivateKeyPEM(path string) (interface{}, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, fmt.Errorf("no PEM block in %s", path)
	}
	if k, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
		switch k.(type) {
		case *rsa.PrivateKey, *ecdsa.PrivateKey:
			return k, nil
		default:
			return nil, errors.New("unsupported private key type in PKCS8")
		}
	}
	if k, err := x509.ParsePKCS1PrivateKey(block.Bytes); err == nil {
		return k, nil
	}
	if k, err := x509.ParseECPrivateKey(block.Bytes); err == nil {
		return k, nil
	}
	return nil, fmt.Errorf("could not parse private key in %s", path)
}

func SpecFromPrivateKey(priv interface{}) (KeySpec, error) {
	switch k := priv.(type) {
	case *rsa.PrivateKey:
		switch k.N.BitLen() {
		case 2048:
			return SpecRSA2048, nil
		case 3072:
			return SpecRSA3072, nil
		case 4096:
			return SpecRSA4096, nil
		default:
			return "", fmt.Errorf("unsupported RSA bit length: %d", k.N.BitLen())
		}
	case *ecdsa.PrivateKey:
		switch k.Curve.Params().Name {
		case "P-256":
			return SpecECCNistP256, nil
		case "P-384":
			return SpecECCNistP384, nil
		case "P-521":
			return SpecECCNistP521, nil
		default:
			return "", fmt.Errorf("unsupported curve: %s", k.Curve.Params().Name)
		}
	default:
		return "", fmt.Errorf("unsupported key type: %T", priv)
	}
}

func MarshalPrivateKeyPEM(priv interface{}) ([]byte, error) {
	b, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: b}), nil
}

func MarshalPublicKeyDER(priv interface{}) ([]byte, error) {
	switch k := priv.(type) {
	case *rsa.PrivateKey:
		return x509.MarshalPKIXPublicKey(&k.PublicKey)
	case *ecdsa.PrivateKey:
		return x509.MarshalPKIXPublicKey(&k.PublicKey)
	default:
		return nil, fmt.Errorf("unsupported key type: %T", priv)
	}
}
