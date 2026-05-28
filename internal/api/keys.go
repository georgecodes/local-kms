package api

import (
	"encoding/base64"
	"net/http"

	"github.com/elevenware/local-kms/internal/kms"
)

type createKeyReq struct {
	Description             string `json:"Description"`
	KeyUsage                string `json:"KeyUsage"`
	KeySpec                 string `json:"KeySpec"`
	CustomerMasterKeySpec   string `json:"CustomerMasterKeySpec"`
	Origin                  string `json:"Origin"`
}

type keyMetadataResp struct {
	KeyMetadata kms.KeyMetadata `json:"KeyMetadata"`
}

func (h *Handler) createKey(w http.ResponseWriter, body []byte) {
	var req createKeyReq
	if err := decode(body, &req); err != nil {
		invalidRequest(w, err.Error())
		return
	}
	spec := kms.KeySpec(req.KeySpec)
	if spec == "" {
		spec = kms.KeySpec(req.CustomerMasterKeySpec)
	}
	if spec == "" {
		spec = kms.SpecSymmetricDefault
	}
	usage := kms.KeyUsage(req.KeyUsage)
	if usage == "" {
		if spec.IsSymmetric() {
			usage = kms.UsageEncryptDecrypt
		} else {
			usage = kms.UsageSignVerify
		}
	}

	symmetric, priv, err := kms.GenerateKeyMaterial(spec)
	if err != nil {
		invalidRequest(w, err.Error())
		return
	}
	k := &kms.Key{
		Metadata: kms.KeyMetadata{
			Description: req.Description,
			KeyUsage:    usage,
			KeySpec:     spec,
		},
		Symmetric: symmetric,
		Private:   priv,
	}
	if err := h.Store.Put(k); err != nil {
		internalErr(w, err)
		return
	}
	writeJSON(w, keyMetadataResp{KeyMetadata: k.Metadata})
}

type describeKeyReq struct {
	KeyID string `json:"KeyId"`
}

func (h *Handler) describeKey(w http.ResponseWriter, body []byte) {
	var req describeKeyReq
	if err := decode(body, &req); err != nil {
		invalidRequest(w, err.Error())
		return
	}
	k, err := h.Store.Resolve(req.KeyID)
	if mapStoreError(w, err) {
		return
	}
	writeJSON(w, keyMetadataResp{KeyMetadata: k.Metadata})
}

type listKeysResp struct {
	Keys []listKeysEntry `json:"Keys"`
}
type listKeysEntry struct {
	KeyID  string `json:"KeyId"`
	KeyArn string `json:"KeyArn"`
}

func (h *Handler) listKeys(w http.ResponseWriter, _ []byte) {
	keys := h.Store.ListKeys()
	out := listKeysResp{Keys: make([]listKeysEntry, 0, len(keys))}
	for _, k := range keys {
		out.Keys = append(out.Keys, listKeysEntry{
			KeyID:  k.Metadata.KeyID,
			KeyArn: k.Metadata.Arn,
		})
	}
	writeJSON(w, out)
}

type getPublicKeyReq struct {
	KeyID string `json:"KeyId"`
}
type getPublicKeyResp struct {
	KeyID                string   `json:"KeyId"`
	PublicKey            string   `json:"PublicKey"` // base64 SubjectPublicKeyInfo DER
	KeyUsage             string   `json:"KeyUsage"`
	KeySpec              string   `json:"KeySpec"`
	EncryptionAlgorithms []string `json:"EncryptionAlgorithms,omitempty"`
	SigningAlgorithms    []string `json:"SigningAlgorithms,omitempty"`
}

func (h *Handler) getPublicKey(w http.ResponseWriter, body []byte) {
	var req getPublicKeyReq
	if err := decode(body, &req); err != nil {
		invalidRequest(w, err.Error())
		return
	}
	k, err := h.Store.Resolve(req.KeyID)
	if mapStoreError(w, err) {
		return
	}
	if k.Metadata.KeySpec.IsSymmetric() {
		invalidRequest(w, "GetPublicKey not supported for symmetric keys")
		return
	}
	der, err := kms.MarshalPublicKeyDER(k.Private)
	if err != nil {
		internalErr(w, err)
		return
	}
	writeJSON(w, getPublicKeyResp{
		KeyID:                k.Metadata.KeyID,
		PublicKey:            base64.StdEncoding.EncodeToString(der),
		KeyUsage:             string(k.Metadata.KeyUsage),
		KeySpec:              string(k.Metadata.KeySpec),
		EncryptionAlgorithms: k.Metadata.EncryptionAlgorithms,
		SigningAlgorithms:    k.Metadata.SigningAlgorithms,
	})
}
