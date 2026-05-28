package kms

import (
	"bytes"
	"testing"
)

func newStoreForTest(t *testing.T) *Store {
	t.Helper()
	return NewStore("us-east-1", "000000000000", nil)
}

func mustPut(t *testing.T, s *Store, spec KeySpec, usage KeyUsage) *Key {
	t.Helper()
	sym, priv, err := GenerateKeyMaterial(spec)
	if err != nil {
		t.Fatalf("GenerateKeyMaterial: %v", err)
	}
	k := &Key{
		Metadata:  KeyMetadata{KeySpec: spec, KeyUsage: usage},
		Symmetric: sym,
		Private:   priv,
	}
	if err := s.Put(k); err != nil {
		t.Fatalf("Put: %v", err)
	}
	return k
}

func TestSymmetricEncryptDecryptRoundtrip(t *testing.T) {
	store := newStoreForTest(t)
	k := mustPut(t, store, SpecSymmetricDefault, UsageEncryptDecrypt)
	plaintext := []byte("hello kms")
	ctx := map[string]string{"purpose": "test", "tenant": "elevenware"}

	ct, alg, err := Encrypt(k, plaintext, "", ctx)
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	if alg != "SYMMETRIC_DEFAULT" {
		t.Fatalf("unexpected algorithm: %s", alg)
	}

	pt, _, _, err := Decrypt(store, ct, "", "", ctx)
	if err != nil {
		t.Fatalf("Decrypt: %v", err)
	}
	if !bytes.Equal(pt, plaintext) {
		t.Fatalf("roundtrip mismatch: %q", pt)
	}

	// Tampered encryption context must fail.
	if _, _, _, err := Decrypt(store, ct, "", "", map[string]string{"purpose": "other"}); err == nil {
		t.Fatalf("expected decrypt to fail with mismatched context")
	}
}

func TestRSAEncryptDecryptRoundtrip(t *testing.T) {
	store := newStoreForTest(t)
	k := mustPut(t, store, SpecRSA2048, UsageEncryptDecrypt)
	plaintext := []byte("hello rsa")

	for _, alg := range []string{"RSAES_OAEP_SHA_1", "RSAES_OAEP_SHA_256"} {
		ct, gotAlg, err := Encrypt(k, plaintext, alg, nil)
		if err != nil {
			t.Fatalf("Encrypt %s: %v", alg, err)
		}
		if gotAlg != alg {
			t.Fatalf("alg %s round-tripped as %s", alg, gotAlg)
		}
		pt, _, _, err := Decrypt(store, ct, "", alg, nil)
		if err != nil {
			t.Fatalf("Decrypt %s: %v", alg, err)
		}
		if !bytes.Equal(pt, plaintext) {
			t.Fatalf("%s roundtrip mismatch", alg)
		}
	}
}

func TestRSASignVerifyRoundtrip(t *testing.T) {
	store := newStoreForTest(t)
	k := mustPut(t, store, SpecRSA2048, UsageSignVerify)
	msg := []byte("sign me")

	for _, alg := range []string{
		"RSASSA_PSS_SHA_256",
		"RSASSA_PSS_SHA_384",
		"RSASSA_PSS_SHA_512",
		"RSASSA_PKCS1_V1_5_SHA_256",
	} {
		sig, err := Sign(k, msg, MessageRaw, alg)
		if err != nil {
			t.Fatalf("Sign %s: %v", alg, err)
		}
		ok, err := Verify(k, msg, sig, MessageRaw, alg)
		if err != nil {
			t.Fatalf("Verify %s: %v", alg, err)
		}
		if !ok {
			t.Fatalf("Verify %s returned false", alg)
		}
		// Tampered message must fail.
		ok, _ = Verify(k, []byte("not the message"), sig, MessageRaw, alg)
		if ok {
			t.Fatalf("Verify %s passed for tampered message", alg)
		}
	}
}

func TestECDSASignVerifyRoundtrip(t *testing.T) {
	store := newStoreForTest(t)
	cases := []struct {
		spec KeySpec
		alg  string
	}{
		{SpecECCNistP256, "ECDSA_SHA_256"},
		{SpecECCNistP384, "ECDSA_SHA_384"},
		{SpecECCNistP521, "ECDSA_SHA_512"},
	}
	for _, c := range cases {
		k := mustPut(t, store, c.spec, UsageSignVerify)
		msg := []byte("ecdsa message for " + c.alg)
		sig, err := Sign(k, msg, MessageRaw, c.alg)
		if err != nil {
			t.Fatalf("%s Sign: %v", c.alg, err)
		}
		ok, err := Verify(k, msg, sig, MessageRaw, c.alg)
		if err != nil {
			t.Fatalf("%s Verify: %v", c.alg, err)
		}
		if !ok {
			t.Fatalf("%s Verify returned false", c.alg)
		}
	}
}

func TestGenerateDataKey(t *testing.T) {
	store := newStoreForTest(t)
	cmk := mustPut(t, store, SpecSymmetricDefault, UsageEncryptDecrypt)

	pt, ct, keyID, err := GenerateDataKey(store, cmk.Metadata.KeyID, "AES_256", 0, nil)
	if err != nil {
		t.Fatalf("GenerateDataKey: %v", err)
	}
	if len(pt) != 32 {
		t.Fatalf("expected 32-byte data key, got %d", len(pt))
	}
	if keyID != cmk.Metadata.KeyID {
		t.Fatalf("wrong key id in response")
	}
	decrypted, _, _, err := Decrypt(store, ct, "", "", nil)
	if err != nil {
		t.Fatalf("Decrypt data key: %v", err)
	}
	if !bytes.Equal(pt, decrypted) {
		t.Fatalf("data key ciphertext does not decrypt to plaintext")
	}
}

func TestAliasResolution(t *testing.T) {
	store := newStoreForTest(t)
	k := mustPut(t, store, SpecSymmetricDefault, UsageEncryptDecrypt)
	if err := store.PutAlias("alias/foo", k.Metadata.KeyID); err != nil {
		t.Fatalf("PutAlias: %v", err)
	}
	resolved, err := store.Resolve("alias/foo")
	if err != nil {
		t.Fatalf("Resolve alias: %v", err)
	}
	if resolved.Metadata.KeyID != k.Metadata.KeyID {
		t.Fatalf("alias resolved to wrong key")
	}
	resolved, err = store.Resolve(k.Metadata.Arn)
	if err != nil {
		t.Fatalf("Resolve ARN: %v", err)
	}
	if resolved.Metadata.KeyID != k.Metadata.KeyID {
		t.Fatalf("ARN resolved to wrong key")
	}
}
