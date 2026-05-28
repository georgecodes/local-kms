package api

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"

	"github.com/elevenware/local-kms/internal/kms"
)

type Handler struct {
	Store *kms.Store
}

func New(store *kms.Store) *Handler {
	return &Handler{Store: store}
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/health" {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
		return
	}
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "InvalidRequestException", "only POST is supported")
		return
	}
	target := r.Header.Get("X-Amz-Target")
	if i := strings.LastIndex(target, "."); i >= 0 {
		target = target[i+1:]
	}
	body, err := io.ReadAll(r.Body)
	if err != nil {
		invalidRequest(w, "could not read body")
		return
	}
	switch target {
	case "CreateKey":
		h.createKey(w, body)
	case "DescribeKey":
		h.describeKey(w, body)
	case "ListKeys":
		h.listKeys(w, body)
	case "CreateAlias":
		h.createAlias(w, body)
	case "UpdateAlias":
		h.updateAlias(w, body)
	case "DeleteAlias":
		h.deleteAlias(w, body)
	case "ListAliases":
		h.listAliases(w, body)
	case "Encrypt":
		h.encrypt(w, body)
	case "Decrypt":
		h.decrypt(w, body)
	case "GenerateDataKey":
		h.generateDataKey(w, body, true)
	case "GenerateDataKeyWithoutPlaintext":
		h.generateDataKey(w, body, false)
	case "Sign":
		h.sign(w, body)
	case "Verify":
		h.verify(w, body)
	case "GetPublicKey":
		h.getPublicKey(w, body)
	default:
		writeError(w, http.StatusBadRequest, "InvalidAction", "unknown target: "+target)
	}
}

func writeJSON(w http.ResponseWriter, v interface{}) {
	w.Header().Set("Content-Type", "application/x-amz-json-1.1")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(v)
}

func decode(body []byte, v interface{}) error {
	if len(body) == 0 {
		return nil
	}
	return json.Unmarshal(body, v)
}

func mapStoreError(w http.ResponseWriter, err error) bool {
	if err == nil {
		return false
	}
	switch {
	case errors.Is(err, kms.ErrNotFound):
		notFound(w, err.Error())
	case errors.Is(err, kms.ErrAliasNotFound):
		notFound(w, err.Error())
	case errors.Is(err, kms.ErrAliasExists):
		writeError(w, http.StatusBadRequest, "AlreadyExistsException", err.Error())
	case errors.Is(err, kms.ErrInvalidKeyName):
		invalidRequest(w, err.Error())
	default:
		internalErr(w, err)
	}
	return true
}
