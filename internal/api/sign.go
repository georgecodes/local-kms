package api

import (
	"encoding/base64"
	"net/http"

	"github.com/elevenware/local-kms/internal/kms"
)

type signReq struct {
	KeyID            string `json:"KeyId"`
	Message          string `json:"Message"`
	MessageType      string `json:"MessageType"`
	SigningAlgorithm string `json:"SigningAlgorithm"`
}
type signResp struct {
	KeyID            string `json:"KeyId"`
	Signature        string `json:"Signature"`
	SigningAlgorithm string `json:"SigningAlgorithm"`
}

func (h *Handler) sign(w http.ResponseWriter, body []byte) {
	var req signReq
	if err := decode(body, &req); err != nil {
		invalidRequest(w, err.Error())
		return
	}
	msg, err := base64.StdEncoding.DecodeString(req.Message)
	if err != nil {
		invalidRequest(w, "Message is not valid base64")
		return
	}
	k, err := h.Store.Resolve(req.KeyID)
	if mapStoreError(w, err) {
		return
	}
	mt := kms.MessageType(req.MessageType)
	if mt == "" {
		mt = kms.MessageRaw
	}
	sig, err := kms.Sign(k, msg, mt, req.SigningAlgorithm)
	if err != nil {
		invalidRequest(w, err.Error())
		return
	}
	writeJSON(w, signResp{
		KeyID:            k.Metadata.KeyID,
		Signature:        base64.StdEncoding.EncodeToString(sig),
		SigningAlgorithm: req.SigningAlgorithm,
	})
}

type verifyReq struct {
	KeyID            string `json:"KeyId"`
	Message          string `json:"Message"`
	MessageType      string `json:"MessageType"`
	Signature        string `json:"Signature"`
	SigningAlgorithm string `json:"SigningAlgorithm"`
}
type verifyResp struct {
	KeyID            string `json:"KeyId"`
	SignatureValid   bool   `json:"SignatureValid"`
	SigningAlgorithm string `json:"SigningAlgorithm"`
}

func (h *Handler) verify(w http.ResponseWriter, body []byte) {
	var req verifyReq
	if err := decode(body, &req); err != nil {
		invalidRequest(w, err.Error())
		return
	}
	msg, err := base64.StdEncoding.DecodeString(req.Message)
	if err != nil {
		invalidRequest(w, "Message is not valid base64")
		return
	}
	sig, err := base64.StdEncoding.DecodeString(req.Signature)
	if err != nil {
		invalidRequest(w, "Signature is not valid base64")
		return
	}
	k, err := h.Store.Resolve(req.KeyID)
	if mapStoreError(w, err) {
		return
	}
	mt := kms.MessageType(req.MessageType)
	if mt == "" {
		mt = kms.MessageRaw
	}
	valid, err := kms.Verify(k, msg, sig, mt, req.SigningAlgorithm)
	if err != nil {
		invalidRequest(w, err.Error())
		return
	}
	if !valid {
		writeError(w, http.StatusBadRequest, "KMSInvalidSignatureException", "signature is not valid")
		return
	}
	writeJSON(w, verifyResp{
		KeyID:            k.Metadata.KeyID,
		SignatureValid:   true,
		SigningAlgorithm: req.SigningAlgorithm,
	})
}
