package main

import (
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

func (s *server) handleCVEReport(w http.ResponseWriter, r *http.Request) {
	format := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("format")))
	if format == "" {
		format = "pdf"
	}
	var extension, contentType string
	switch format {
	case "pdf":
		extension = "pdf"
		contentType = "application/pdf"
	case "csv":
		extension = "csv"
		contentType = "text/csv; charset=utf-8"
	case "json":
		extension = "json"
		contentType = "application/json; charset=utf-8"
	default:
		writeAPIError(w, http.StatusBadRequest, "validation",
			"format must be pdf, csv, or json")
		return
	}
	if s.rpc == nil {
		writeAPIError(w, http.StatusServiceUnavailable, "unavailable",
			"database service is unavailable")
		return
	}
	dir, err := os.MkdirTemp("", "cmdb-cve-report-*")
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, "internal",
			"cannot create vulnerability report")
		return
	}
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, "report."+extension)
	actor := ""
	if sess := s.fullSession(r); sess != nil {
		actor = sess.username
	}
	var result struct {
		Exported bool `json:"exported"`
	}
	if err := s.rpc.callResult("cve.export_file", map[string]any{
		"format": format,
		"path":   path,
	}, actor, &result); err != nil {
		writeAPIError(w, http.StatusBadGateway, "rpc", err.Error())
		return
	}
	data, err := os.ReadFile(path)
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, "internal",
			"cannot read vulnerability report")
		return
	}
	filename := "cmdb-vulnerability-report-" +
		time.Now().UTC().Format("2006-01-02") + "." + extension
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Content-Disposition",
		`attachment; filename="`+filename+`"`)
	w.Header().Set("Content-Length", strconv.Itoa(len(data)))
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write(data)
	}
}
