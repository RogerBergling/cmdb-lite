package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDiscoverAgentDownloads(t *testing.T) {
	dir := t.TempDir()
	linuxData := []byte("linux archive bytes")
	windowsData := []byte("windows zip bytes")
	if err := os.WriteFile(filepath.Join(dir, agentDownloadLinuxFile), linuxData, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, agentDownloadWindowsFile), windowsData, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "ignored.txt"), []byte("ignored"), 0o644); err != nil {
		t.Fatal(err)
	}
	items := discoverAgentDownloads(dir)
	if len(items) != 2 {
		t.Fatalf("agent download items = %#v", items)
	}
	linux := items[0]
	if linux.Platform != agentDownloadLinuxPlatform ||
		linux.Filename != agentDownloadLinuxFile ||
		linux.URL != "/api/v1/agent/download/linux-amd64" ||
		linux.Size != int64(len(linuxData)) {
		t.Fatalf("unexpected linux download: %#v", linux)
	}
	sum := sha256.Sum256(linuxData)
	if linux.SHA256 != hex.EncodeToString(sum[:]) {
		t.Fatalf("linux sha256 = %s", linux.SHA256)
	}
	if items[1].Platform != agentDownloadWindowsPlatform ||
		items[1].Filename != agentDownloadWindowsFile ||
		items[1].URL != "/api/v1/agent/download/windows-amd64" {
		t.Fatalf("unexpected windows download: %#v", items[1])
	}
	if got := discoverAgentDownloads(""); len(got) != 0 {
		t.Fatalf("empty dir downloads = %#v", got)
	}
	if got := discoverAgentDownloads(filepath.Join(dir, "missing")); len(got) != 0 {
		t.Fatalf("missing dir downloads = %#v", got)
	}
}

func TestAgentDownloadHandlers(t *testing.T) {
	dir := t.TempDir()
	linuxData := []byte("linux archive bytes")
	windowsData := []byte("windows zip bytes")
	if err := os.WriteFile(filepath.Join(dir, agentDownloadLinuxFile), linuxData, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, agentDownloadWindowsFile), windowsData, 0o644); err != nil {
		t.Fatal(err)
	}
	s := &server{agentDownloads: discoverAgentDownloads(dir)}

	recorder := httptest.NewRecorder()
	s.handleAgentDownloads(recorder, httptest.NewRequest(http.MethodGet, "/api/v1/agent/downloads", nil))
	if recorder.Code != http.StatusOK {
		t.Fatalf("downloads status = %d", recorder.Code)
	}
	var listing struct {
		OK     bool `json:"ok"`
		Result struct {
			Version string          `json:"version"`
			Items   []agentDownload `json:"items"`
		} `json:"result"`
	}
	if err := json.Unmarshal(recorder.Body.Bytes(), &listing); err != nil {
		t.Fatal(err)
	}
	if !listing.OK || listing.Result.Version != version ||
		len(listing.Result.Items) != 2 {
		t.Fatalf("unexpected listing: %#v", listing)
	}
	if strings.Contains(recorder.Body.String(), dir) {
		t.Fatalf("download listing leaked server filesystem path: %s", recorder.Body.String())
	}

	request := httptest.NewRequest(http.MethodGet,
		"/api/v1/agent/download/linux-amd64", nil)
	request.SetPathValue("platform", "linux-amd64")
	recorder = httptest.NewRecorder()
	s.handleAgentDownload(recorder, request)
	if recorder.Code != http.StatusOK {
		t.Fatalf("linux download status = %d body=%s", recorder.Code, recorder.Body.String())
	}
	if got := recorder.Body.Bytes(); string(got) != string(linuxData) {
		t.Fatalf("linux download body = %q", got)
	}
	if disposition := recorder.Header().Get("Content-Disposition"); !strings.Contains(disposition, agentDownloadLinuxFile) {
		t.Fatalf("Content-Disposition = %q", disposition)
	}
	if contentType := recorder.Header().Get("Content-Type"); contentType != "application/gzip" {
		t.Fatalf("Content-Type = %q", contentType)
	}

	request = httptest.NewRequest(http.MethodGet,
		"/api/v1/agent/download/windows-amd64", nil)
	request.SetPathValue("platform", "windows-amd64")
	recorder = httptest.NewRecorder()
	s.handleAgentDownload(recorder, request)
	if recorder.Code != http.StatusOK || string(recorder.Body.Bytes()) != string(windowsData) {
		t.Fatalf("windows download status=%d body=%q", recorder.Code, recorder.Body.String())
	}

	request = httptest.NewRequest(http.MethodGet,
		"/api/v1/agent/download/unknown", nil)
	request.SetPathValue("platform", "unknown")
	recorder = httptest.NewRecorder()
	s.handleAgentDownload(recorder, request)
	if recorder.Code != http.StatusNotFound {
		t.Fatalf("unknown platform status = %d", recorder.Code)
	}
}

func TestAgentDownloadRoutesRequireAuth(t *testing.T) {
	s := &server{
		sessions: make(map[string]*session),
		state:    authState{Version: 1},
	}
	handler := s.handler()
	for _, path := range []string{
		"/api/v1/agent/downloads",
		"/api/v1/agent/download/linux-amd64",
	} {
		recorder := httptest.NewRecorder()
		handler.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, path, nil))
		if recorder.Code != http.StatusUnauthorized {
			t.Fatalf("%s without session status = %d", path, recorder.Code)
		}
	}
}
