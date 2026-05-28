package kms

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"sort"
)

// Blob layout:
//   [version 1B = 0x01]
//   [keyIdLen 2B BE] [keyId N B]
//   [algId 1B]
//   algorithm-specific payload:
//     AES-GCM (0x01):
//       [encCtxLen 2B BE] [encCtx (canonical JSON) N B]
//       [iv 12B]
//       [ciphertext+tag]
//     RSAES-OAEP-SHA1   (0x02): [ciphertext]
//     RSAES-OAEP-SHA256 (0x03): [ciphertext]

const (
	blobVersion = 0x01

	AlgAESGCM      byte = 0x01
	AlgRSAOAEPSHA1 byte = 0x02
	AlgRSAOAEP256  byte = 0x03
)

type Blob struct {
	KeyID   string
	AlgID   byte
	EncCtx  []byte // canonical JSON; empty if none
	IV      []byte // 12 bytes for AES-GCM, empty otherwise
	Payload []byte // ciphertext (and tag for GCM)
}

func MarshalBlob(b Blob) []byte {
	out := []byte{blobVersion}
	out = appendLP16(out, []byte(b.KeyID))
	out = append(out, b.AlgID)
	switch b.AlgID {
	case AlgAESGCM:
		out = appendLP16(out, b.EncCtx)
		out = append(out, b.IV...)
		out = append(out, b.Payload...)
	case AlgRSAOAEPSHA1, AlgRSAOAEP256:
		out = append(out, b.Payload...)
	}
	return out
}

func UnmarshalBlob(in []byte) (Blob, error) {
	if len(in) < 4 {
		return Blob{}, fmt.Errorf("ciphertext blob too short")
	}
	if in[0] != blobVersion {
		return Blob{}, fmt.Errorf("unknown ciphertext blob version: %d", in[0])
	}
	p := 1
	keyIDLen := int(binary.BigEndian.Uint16(in[p : p+2]))
	p += 2
	if len(in) < p+keyIDLen+1 {
		return Blob{}, fmt.Errorf("truncated ciphertext blob")
	}
	keyID := string(in[p : p+keyIDLen])
	p += keyIDLen
	alg := in[p]
	p++

	b := Blob{KeyID: keyID, AlgID: alg}
	switch alg {
	case AlgAESGCM:
		if len(in) < p+2 {
			return Blob{}, fmt.Errorf("truncated GCM blob")
		}
		ctxLen := int(binary.BigEndian.Uint16(in[p : p+2]))
		p += 2
		if len(in) < p+ctxLen+12 {
			return Blob{}, fmt.Errorf("truncated GCM blob")
		}
		b.EncCtx = append([]byte(nil), in[p:p+ctxLen]...)
		p += ctxLen
		b.IV = append([]byte(nil), in[p:p+12]...)
		p += 12
		b.Payload = append([]byte(nil), in[p:]...)
	case AlgRSAOAEPSHA1, AlgRSAOAEP256:
		b.Payload = append([]byte(nil), in[p:]...)
	default:
		return Blob{}, fmt.Errorf("unknown algorithm id: %d", alg)
	}
	return b, nil
}

func appendLP16(out, data []byte) []byte {
	var l [2]byte
	binary.BigEndian.PutUint16(l[:], uint16(len(data)))
	out = append(out, l[:]...)
	out = append(out, data...)
	return out
}

// CanonicalEncryptionContext serialises a string map as deterministic JSON.
// AWS uses encryption context as additional authenticated data; if the
// caller-provided context differs at decrypt time, decryption must fail.
func CanonicalEncryptionContext(m map[string]string) ([]byte, error) {
	if len(m) == 0 {
		return nil, nil
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	ordered := make([][2]string, 0, len(m))
	for _, k := range keys {
		ordered = append(ordered, [2]string{k, m[k]})
	}
	// Manual encode to guarantee key order regardless of json package behaviour.
	buf := []byte{'{'}
	for i, kv := range ordered {
		if i > 0 {
			buf = append(buf, ',')
		}
		kb, err := json.Marshal(kv[0])
		if err != nil {
			return nil, err
		}
		vb, err := json.Marshal(kv[1])
		if err != nil {
			return nil, err
		}
		buf = append(buf, kb...)
		buf = append(buf, ':')
		buf = append(buf, vb...)
	}
	buf = append(buf, '}')
	return buf, nil
}
