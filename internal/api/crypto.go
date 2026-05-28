package api

import (
	"encoding/base64"
	"net/http"

	"github.com/elevenware/local-kms/internal/kms"
)

type encryptReq struct {
	KeyID               string            `json:"KeyId"`
	Plaintext           string            `json:"Plaintext"`
	EncryptionAlgorithm string            `json:"EncryptionAlgorithm"`
	EncryptionContext   map[string]string `json:"EncryptionContext"`
}
type encryptResp struct {
	CiphertextBlob      string `json:"CiphertextBlob"`
	KeyID               string `json:"KeyId"`
	EncryptionAlgorithm string `json:"EncryptionAlgorithm"`
}

func (h *Handler) encrypt(w http.ResponseWriter, body []byte) {
	var req encryptReq
	if err := decode(body, &req); err != nil {
		invalidRequest(w, err.Error())
		return
	}
	pt, err := base64.StdEncoding.DecodeString(req.Plaintext)
	if err != nil {
		invalidRequest(w, "Plaintext is not valid base64")
		return
	}
	k, err := h.Store.Resolve(req.KeyID)
	if mapStoreError(w, err) {
		return
	}
	ct, alg, err := kms.Encrypt(k, pt, req.EncryptionAlgorithm, req.EncryptionContext)
	if err != nil {
		invalidRequest(w, err.Error())
		return
	}
	writeJSON(w, encryptResp{
		CiphertextBlob:      base64.StdEncoding.EncodeToString(ct),
		KeyID:               k.Metadata.KeyID,
		EncryptionAlgorithm: alg,
	})
}

type decryptReq struct {
	KeyID               string            `json:"KeyId"`
	CiphertextBlob      string            `json:"CiphertextBlob"`
	EncryptionAlgorithm string            `json:"EncryptionAlgorithm"`
	EncryptionContext   map[string]string `json:"EncryptionContext"`
}
type decryptResp struct {
	KeyID               string `json:"KeyId"`
	Plaintext           string `json:"Plaintext"`
	EncryptionAlgorithm string `json:"EncryptionAlgorithm"`
}

func (h *Handler) decrypt(w http.ResponseWriter, body []byte) {
	var req decryptReq
	if err := decode(body, &req); err != nil {
		invalidRequest(w, err.Error())
		return
	}
	ct, err := base64.StdEncoding.DecodeString(req.CiphertextBlob)
	if err != nil {
		invalidRequest(w, "CiphertextBlob is not valid base64")
		return
	}
	pt, keyID, alg, err := kms.Decrypt(h.Store, ct, req.KeyID, req.EncryptionAlgorithm, req.EncryptionContext)
	if err != nil {
		writeError(w, http.StatusBadRequest, "InvalidCiphertextException", err.Error())
		return
	}
	writeJSON(w, decryptResp{
		KeyID:               keyID,
		Plaintext:           base64.StdEncoding.EncodeToString(pt),
		EncryptionAlgorithm: alg,
	})
}

type generateDataKeyReq struct {
	KeyID             string            `json:"KeyId"`
	KeySpec           string            `json:"KeySpec"`
	NumberOfBytes     int               `json:"NumberOfBytes"`
	EncryptionContext map[string]string `json:"EncryptionContext"`
}
type generateDataKeyResp struct {
	KeyID          string `json:"KeyId"`
	Plaintext      string `json:"Plaintext,omitempty"`
	CiphertextBlob string `json:"CiphertextBlob"`
}

func (h *Handler) generateDataKey(w http.ResponseWriter, body []byte, includePlaintext bool) {
	var req generateDataKeyReq
	if err := decode(body, &req); err != nil {
		invalidRequest(w, err.Error())
		return
	}
	pt, ct, keyID, err := kms.GenerateDataKey(h.Store, req.KeyID, req.KeySpec, req.NumberOfBytes, req.EncryptionContext)
	if err != nil {
		if mapStoreError(w, err) {
			return
		}
		invalidRequest(w, err.Error())
		return
	}
	resp := generateDataKeyResp{
		KeyID:          keyID,
		CiphertextBlob: base64.StdEncoding.EncodeToString(ct),
	}
	if includePlaintext {
		resp.Plaintext = base64.StdEncoding.EncodeToString(pt)
	}
	writeJSON(w, resp)
}
