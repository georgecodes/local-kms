package kms

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"errors"
	"fmt"
	"hash"
	"io"
)

func Encrypt(k *Key, plaintext []byte, algorithm string, encContext map[string]string) ([]byte, string, error) {
	switch k.Metadata.KeySpec {
	case SpecSymmetricDefault:
		if algorithm != "" && algorithm != "SYMMETRIC_DEFAULT" {
			return nil, "", fmt.Errorf("invalid algorithm %q for symmetric key", algorithm)
		}
		return encryptSymmetric(k, plaintext, encContext)
	default:
		if !k.Metadata.KeySpec.IsRSA() {
			return nil, "", fmt.Errorf("KeySpec %s does not support Encrypt", k.Metadata.KeySpec)
		}
		if algorithm == "" {
			algorithm = "RSAES_OAEP_SHA_256"
		}
		return encryptRSA(k, plaintext, algorithm)
	}
}

func encryptSymmetric(k *Key, plaintext []byte, encContext map[string]string) ([]byte, string, error) {
	block, err := aes.NewCipher(k.Symmetric)
	if err != nil {
		return nil, "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, "", err
	}
	iv := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, iv); err != nil {
		return nil, "", err
	}
	ctx, err := CanonicalEncryptionContext(encContext)
	if err != nil {
		return nil, "", err
	}
	ct := gcm.Seal(nil, iv, plaintext, ctx)
	blob := Blob{
		KeyID:   k.Metadata.KeyID,
		AlgID:   AlgAESGCM,
		EncCtx:  ctx,
		IV:      iv,
		Payload: ct,
	}
	return MarshalBlob(blob), "SYMMETRIC_DEFAULT", nil
}

func encryptRSA(k *Key, plaintext []byte, algorithm string) ([]byte, string, error) {
	priv, ok := k.Private.(*rsa.PrivateKey)
	if !ok {
		return nil, "", fmt.Errorf("expected RSA private key")
	}
	var algID byte
	var ct []byte
	var err error
	switch algorithm {
	case "RSAES_OAEP_SHA_1":
		ct, err = rsa.EncryptOAEP(sha1.New(), rand.Reader, &priv.PublicKey, plaintext, nil)
		algID = AlgRSAOAEPSHA1
	case "RSAES_OAEP_SHA_256":
		ct, err = rsa.EncryptOAEP(sha256.New(), rand.Reader, &priv.PublicKey, plaintext, nil)
		algID = AlgRSAOAEP256
	default:
		return nil, "", fmt.Errorf("unsupported RSA encryption algorithm: %s", algorithm)
	}
	if err != nil {
		return nil, "", err
	}
	blob := Blob{KeyID: k.Metadata.KeyID, AlgID: algID, Payload: ct}
	return MarshalBlob(blob), algorithm, nil
}

// Decrypt resolves the key by the keyId embedded in the blob, decrypts, and
// validates the encryption context.
func Decrypt(store *Store, ciphertext []byte, expectedKeyID, algorithm string, encContext map[string]string) (plaintext []byte, keyID, alg string, err error) {
	b, err := UnmarshalBlob(ciphertext)
	if err != nil {
		return nil, "", "", err
	}
	if expectedKeyID != "" {
		ek, err := store.Resolve(expectedKeyID)
		if err != nil {
			return nil, "", "", err
		}
		if ek.Metadata.KeyID != b.KeyID {
			return nil, "", "", errors.New("blob key id does not match supplied KeyId")
		}
	}
	k, err := store.Resolve(b.KeyID)
	if err != nil {
		return nil, "", "", err
	}
	switch b.AlgID {
	case AlgAESGCM:
		if algorithm != "" && algorithm != "SYMMETRIC_DEFAULT" {
			return nil, "", "", fmt.Errorf("algorithm mismatch")
		}
		block, err := aes.NewCipher(k.Symmetric)
		if err != nil {
			return nil, "", "", err
		}
		gcm, err := cipher.NewGCM(block)
		if err != nil {
			return nil, "", "", err
		}
		ctx, err := CanonicalEncryptionContext(encContext)
		if err != nil {
			return nil, "", "", err
		}
		if !bytesEqual(ctx, b.EncCtx) {
			return nil, "", "", errors.New("encryption context mismatch")
		}
		pt, err := gcm.Open(nil, b.IV, b.Payload, ctx)
		if err != nil {
			return nil, "", "", err
		}
		return pt, k.Metadata.KeyID, "SYMMETRIC_DEFAULT", nil
	case AlgRSAOAEPSHA1, AlgRSAOAEP256:
		priv, ok := k.Private.(*rsa.PrivateKey)
		if !ok {
			return nil, "", "", errors.New("key type / blob mismatch")
		}
		var hashFn func() hash.Hash
		var name string
		if b.AlgID == AlgRSAOAEPSHA1 {
			name = "RSAES_OAEP_SHA_1"
			hashFn = sha1.New
		} else {
			name = "RSAES_OAEP_SHA_256"
			hashFn = sha256.New
		}
		if algorithm != "" && algorithm != name {
			return nil, "", "", fmt.Errorf("algorithm mismatch")
		}
		pt, err := rsa.DecryptOAEP(hashFn(), rand.Reader, priv, b.Payload, nil)
		if err != nil {
			return nil, "", "", err
		}
		return pt, k.Metadata.KeyID, name, nil
	default:
		return nil, "", "", fmt.Errorf("unsupported algorithm id: %d", b.AlgID)
	}
}

func bytesEqual(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// GenerateDataKey returns a fresh AES key plus its ciphertext under the named CMK.
func GenerateDataKey(store *Store, keyRef string, keySpec string, numberOfBytes int, encContext map[string]string) (plaintextKey, ciphertext []byte, keyID string, err error) {
	k, err := store.Resolve(keyRef)
	if err != nil {
		return nil, nil, "", err
	}
	n := numberOfBytes
	if n == 0 {
		switch keySpec {
		case "", "AES_256":
			n = 32
		case "AES_128":
			n = 16
		default:
			return nil, nil, "", fmt.Errorf("unsupported KeySpec for data key: %s", keySpec)
		}
	}
	if n < 1 || n > 1024 {
		return nil, nil, "", fmt.Errorf("NumberOfBytes out of range")
	}
	plaintextKey = make([]byte, n)
	if _, err := io.ReadFull(rand.Reader, plaintextKey); err != nil {
		return nil, nil, "", err
	}
	ct, _, err := Encrypt(k, plaintextKey, "", encContext)
	if err != nil {
		return nil, nil, "", err
	}
	return plaintextKey, ct, k.Metadata.KeyID, nil
}
