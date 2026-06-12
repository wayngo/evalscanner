package handler

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"

	"github.com/wayngo/evalscanner/internal/k8s"
	"github.com/wayngo/evalscanner/internal/scanner"
)

// scanRequest is the Go shape of the JSON body the client sends.
// The client sends: {"yaml": "apiVersion: v1\n..."}
type scanRequest struct {
	YAML string `json:"yaml"` // maps JSON key "yaml" to this field
}

type errorResponse struct {
	Error string `json:"error"`
}

var (
	errReadBody    = errors.New("could not read request body")
	errInvalidJSON = errors.New("request body must be valid JSON")
)

// Scan accepts Kubernetes YAML inside a JSON body, parses it, and returns extracted fields.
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

	parsed, err := k8s.ParseDeploymentYAML(req.YAML)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, errorResponse{
			Error: err.Error(),
		})
		return
	}

	issues := scanner.RunRules(parsed)
	writeJSON(w, http.StatusOK, scanner.BuildResponse(parsed, issues))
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
