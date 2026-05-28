package kms

import (
	"crypto"
)

type KeyUsage string

const (
	UsageEncryptDecrypt KeyUsage = "ENCRYPT_DECRYPT"
	UsageSignVerify     KeyUsage = "SIGN_VERIFY"
)

type KeySpec string

const (
	SpecSymmetricDefault KeySpec = "SYMMETRIC_DEFAULT"
	SpecRSA2048          KeySpec = "RSA_2048"
	SpecRSA3072          KeySpec = "RSA_3072"
	SpecRSA4096          KeySpec = "RSA_4096"
	SpecECCNistP256      KeySpec = "ECC_NIST_P256"
	SpecECCNistP384      KeySpec = "ECC_NIST_P384"
	SpecECCNistP521      KeySpec = "ECC_NIST_P521"
)

func (s KeySpec) IsSymmetric() bool { return s == SpecSymmetricDefault }
func (s KeySpec) IsRSA() bool {
	return s == SpecRSA2048 || s == SpecRSA3072 || s == SpecRSA4096
}
func (s KeySpec) IsECC() bool {
	return s == SpecECCNistP256 || s == SpecECCNistP384 || s == SpecECCNistP521
}

type KeyMetadata struct {
	KeyID        string   `json:"KeyId"`
	Arn          string   `json:"Arn"`
	Description  string   `json:"Description,omitempty"`
	KeyUsage     KeyUsage `json:"KeyUsage"`
	KeySpec      KeySpec  `json:"KeySpec"`
	Enabled      bool     `json:"Enabled"`
	CreationDate float64  `json:"CreationDate"`
	Origin       string   `json:"Origin"`

	EncryptionAlgorithms []string `json:"EncryptionAlgorithms,omitempty"`
	SigningAlgorithms    []string `json:"SigningAlgorithms,omitempty"`
}

type Key struct {
	Metadata KeyMetadata

	// Exactly one of these is populated based on KeySpec.
	Symmetric []byte            // 32-byte AES-256 key
	Private   crypto.PrivateKey // *rsa.PrivateKey or *ecdsa.PrivateKey
}

func EncryptionAlgorithmsFor(spec KeySpec) []string {
	switch {
	case spec.IsSymmetric():
		return []string{"SYMMETRIC_DEFAULT"}
	case spec.IsRSA():
		return []string{"RSAES_OAEP_SHA_1", "RSAES_OAEP_SHA_256"}
	default:
		return nil
	}
}

func SigningAlgorithmsFor(spec KeySpec) []string {
	switch spec {
	case SpecRSA2048, SpecRSA3072, SpecRSA4096:
		return []string{
			"RSASSA_PSS_SHA_256", "RSASSA_PSS_SHA_384", "RSASSA_PSS_SHA_512",
			"RSASSA_PKCS1_V1_5_SHA_256", "RSASSA_PKCS1_V1_5_SHA_384", "RSASSA_PKCS1_V1_5_SHA_512",
		}
	case SpecECCNistP256:
		return []string{"ECDSA_SHA_256"}
	case SpecECCNistP384:
		return []string{"ECDSA_SHA_384"}
	case SpecECCNistP521:
		return []string{"ECDSA_SHA_512"}
	default:
		return nil
	}
}
