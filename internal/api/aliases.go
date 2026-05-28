package api

import "net/http"

type aliasReq struct {
	AliasName   string `json:"AliasName"`
	TargetKeyID string `json:"TargetKeyId"`
}

func (h *Handler) createAlias(w http.ResponseWriter, body []byte) {
	var req aliasReq
	if err := decode(body, &req); err != nil {
		invalidRequest(w, err.Error())
		return
	}
	k, err := h.Store.Resolve(req.TargetKeyID)
	if mapStoreError(w, err) {
		return
	}
	if err := h.Store.PutAlias(req.AliasName, k.Metadata.KeyID); err != nil {
		mapStoreError(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/x-amz-json-1.1")
	w.WriteHeader(http.StatusOK)
}

func (h *Handler) updateAlias(w http.ResponseWriter, body []byte) {
	var req aliasReq
	if err := decode(body, &req); err != nil {
		invalidRequest(w, err.Error())
		return
	}
	k, err := h.Store.Resolve(req.TargetKeyID)
	if mapStoreError(w, err) {
		return
	}
	if err := h.Store.UpdateAlias(req.AliasName, k.Metadata.KeyID); err != nil {
		mapStoreError(w, err)
		return
	}
	w.WriteHeader(http.StatusOK)
}

type deleteAliasReq struct {
	AliasName string `json:"AliasName"`
}

func (h *Handler) deleteAlias(w http.ResponseWriter, body []byte) {
	var req deleteAliasReq
	if err := decode(body, &req); err != nil {
		invalidRequest(w, err.Error())
		return
	}
	if err := h.Store.DeleteAlias(req.AliasName); err != nil {
		mapStoreError(w, err)
		return
	}
	w.WriteHeader(http.StatusOK)
}

type listAliasesResp struct {
	Aliases []listAliasEntry `json:"Aliases"`
}
type listAliasEntry struct {
	AliasName   string `json:"AliasName"`
	AliasArn    string `json:"AliasArn"`
	TargetKeyID string `json:"TargetKeyId"`
}

func (h *Handler) listAliases(w http.ResponseWriter, _ []byte) {
	entries := h.Store.ListAliases()
	out := listAliasesResp{Aliases: make([]listAliasEntry, 0, len(entries))}
	for _, e := range entries {
		out.Aliases = append(out.Aliases, listAliasEntry{
			AliasName:   e.AliasName,
			AliasArn:    e.AliasArn,
			TargetKeyID: e.TargetKeyID,
		})
	}
	writeJSON(w, out)
}
