package kms

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/rsa"
	_ "crypto/sha256" // register SHA-256
	_ "crypto/sha512" // register SHA-384, SHA-512
	"errors"
	"fmt"
)

type MessageType string

const (
	MessageRaw    MessageType = "RAW"
	MessageDigest MessageType = "DIGEST"
)

func Sign(k *Key, message []byte, messageType MessageType, algorithm string) ([]byte, error) {
	if k.Metadata.KeyUsage != UsageSignVerify {
		return nil, errors.New("key is not configured for SIGN_VERIFY")
	}
	hashed, hashType, err := digest(message, messageType, algorithm)
	if err != nil {
		return nil, err
	}
	switch priv := k.Private.(type) {
	case *rsa.PrivateKey:
		switch algorithm {
		case "RSASSA_PSS_SHA_256", "RSASSA_PSS_SHA_384", "RSASSA_PSS_SHA_512":
			return rsa.SignPSS(rand.Reader, priv, hashType, hashed, &rsa.PSSOptions{
				SaltLength: rsa.PSSSaltLengthEqualsHash,
				Hash:       hashType,
			})
		case "RSASSA_PKCS1_V1_5_SHA_256", "RSASSA_PKCS1_V1_5_SHA_384", "RSASSA_PKCS1_V1_5_SHA_512":
			return rsa.SignPKCS1v15(rand.Reader, priv, hashType, hashed)
		default:
			return nil, fmt.Errorf("unsupported signing algorithm for RSA: %s", algorithm)
		}
	case *ecdsa.PrivateKey:
		if !ecdsaAlgMatches(priv, algorithm) {
			return nil, fmt.Errorf("algorithm %s does not match curve %s", algorithm, priv.Curve.Params().Name)
		}
		return ecdsa.SignASN1(rand.Reader, priv, hashed)
	default:
		return nil, fmt.Errorf("unsupported key type for signing: %T", priv)
	}
}

func Verify(k *Key, message, signature []byte, messageType MessageType, algorithm string) (bool, error) {
	if k.Metadata.KeyUsage != UsageSignVerify {
		return false, errors.New("key is not configured for SIGN_VERIFY")
	}
	hashed, hashType, err := digest(message, messageType, algorithm)
	if err != nil {
		return false, err
	}
	switch priv := k.Private.(type) {
	case *rsa.PrivateKey:
		switch algorithm {
		case "RSASSA_PSS_SHA_256", "RSASSA_PSS_SHA_384", "RSASSA_PSS_SHA_512":
			err := rsa.VerifyPSS(&priv.PublicKey, hashType, hashed, signature, &rsa.PSSOptions{
				SaltLength: rsa.PSSSaltLengthEqualsHash,
				Hash:       hashType,
			})
			return err == nil, nil
		case "RSASSA_PKCS1_V1_5_SHA_256", "RSASSA_PKCS1_V1_5_SHA_384", "RSASSA_PKCS1_V1_5_SHA_512":
			err := rsa.VerifyPKCS1v15(&priv.PublicKey, hashType, hashed, signature)
			return err == nil, nil
		default:
			return false, fmt.Errorf("unsupported signing algorithm for RSA: %s", algorithm)
		}
	case *ecdsa.PrivateKey:
		if !ecdsaAlgMatches(priv, algorithm) {
			return false, fmt.Errorf("algorithm %s does not match curve %s", algorithm, priv.Curve.Params().Name)
		}
		return ecdsa.VerifyASN1(&priv.PublicKey, hashed, signature), nil
	default:
		return false, fmt.Errorf("unsupported key type for verifying: %T", priv)
	}
}

func ecdsaAlgMatches(priv *ecdsa.PrivateKey, algorithm string) bool {
	switch priv.Curve.Params().Name {
	case "P-256":
		return algorithm == "ECDSA_SHA_256"
	case "P-384":
		return algorithm == "ECDSA_SHA_384"
	case "P-521":
		return algorithm == "ECDSA_SHA_512"
	}
	return false
}

func digest(message []byte, mt MessageType, algorithm string) ([]byte, crypto.Hash, error) {
	hashType, err := hashFromAlgorithm(algorithm)
	if err != nil {
		return nil, 0, err
	}
	if mt == MessageDigest {
		if len(message) != hashType.Size() {
			return nil, 0, fmt.Errorf("digest length %d does not match algorithm %s", len(message), algorithm)
		}
		return message, hashType, nil
	}
	h := hashType.New()
	h.Write(message)
	return h.Sum(nil), hashType, nil
}

func hashFromAlgorithm(alg string) (crypto.Hash, error) {
	switch alg {
	case "RSASSA_PSS_SHA_256", "RSASSA_PKCS1_V1_5_SHA_256", "ECDSA_SHA_256":
		return crypto.SHA256, nil
	case "RSASSA_PSS_SHA_384", "RSASSA_PKCS1_V1_5_SHA_384", "ECDSA_SHA_384":
		return crypto.SHA384, nil
	case "RSASSA_PSS_SHA_512", "RSASSA_PKCS1_V1_5_SHA_512", "ECDSA_SHA_512":
		return crypto.SHA512, nil
	default:
		return 0, fmt.Errorf("unsupported signing algorithm: %s", alg)
	}
}

