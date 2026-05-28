package api

import (
	"encoding/json"
	"net/http"
)

type errorBody struct {
	Type    string `json:"__type"`
	Message string `json:"message"`
}

func writeError(w http.ResponseWriter, status int, errType, msg string) {
	w.Header().Set("Content-Type", "application/x-amz-json-1.1")
	w.Header().Set("X-Amzn-Errortype", errType)
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(errorBody{Type: errType, Message: msg})
}

func notFound(w http.ResponseWriter, msg string) {
	writeError(w, http.StatusBadRequest, "NotFoundException", msg)
}

func invalidRequest(w http.ResponseWriter, msg string) {
	writeError(w, http.StatusBadRequest, "ValidationException", msg)
}

func internalErr(w http.ResponseWriter, err error) {
	writeError(w, http.StatusInternalServerError, "KMSInternalException", err.Error())
}
