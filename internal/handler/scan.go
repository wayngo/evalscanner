package handler

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
)

// scanRequest is the Go shape of the JSON body the client sends.
// The client sends: {"yaml": "apiVersion: v1\n..."}
type scanRequest struct {
	YAML string `json:"yaml"` // maps JSON key "yaml" to this field
}

type scanResponse struct {
	Issues []string `json:"issues"`
}

type errorResponse struct {
	Error string `json:"error"`
}

var (
	errReadBody    = errors.New("could not read request body")
	errInvalidJSON = errors.New("request body must be valid JSON")
)

// Scan accepts Kubernetes YAML inside a JSON body (stub — no real scanning yet).
func Scan(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")

	req, err := parseScanRequest(r)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, errorResponse{
			Error: err.Error(),
		})
		return
	}

	req.YAML = strings.TrimSpace(req.YAML)
	if req.YAML == "" {
		writeJSON(w, http.StatusBadRequest, errorResponse{
			Error: `field "yaml" is required`,
		})
		return
	}

	writeJSON(w, http.StatusOK, scanResponse{
		Issues: []string{},
	})
}

// parseScanRequest reads r.Body and decodes JSON into scanRequest.
func parseScanRequest(r *http.Request) (scanRequest, error) {
	body, err := io.ReadAll(r.Body)
	if err != nil {
		return scanRequest{}, errReadBody
	}

	var req scanRequest
	if err := json.Unmarshal(body, &req); err != nil {
		return scanRequest{}, errInvalidJSON
	}

	return req, nil
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
