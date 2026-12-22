package main

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
)

const (
	agentDownloadLinuxFile       = "cmdb-lite-agent-linux-amd64.tar.gz"
	agentDownloadWindowsFile     = "cmdb-lite-agent-windows-amd64.zip"
	agentDownloadLinuxPlatform   = "linux-amd64"
	agentDownloadWindowsPlatform = "windows-amd64"
)

type agentDownload struct {
	Platform    string `json:"platform"`
	Label       string `json:"label"`
	Description string `json:"description"`
	Filename    string `json:"filename"`
	Size        int64  `json:"size"`
	SHA256      string `json:"sha256"`
	URL         string `json:"url"`
	path        string
	contentType string
}

func resolveAgentDir(path string) string {
	if path != "" {
		return path
	}
	if env := os.Getenv("CMDB_AGENT_DIR"); env != "" {
		return env
	}
	if exe, err := os.Executable(); err == nil {
		dir := filepath.Dir(exe)
		for _, candidate := range []string{
			filepath.Join(dir, "agent"),
			filepath.Join(dir, "agent-downloads"),
			filepath.Join(dir, "..", "share", "cmdb-lite", "agent"),
		} {
			if info, statErr := os.Stat(candidate); statErr == nil && info.IsDir() {
				return candidate
			}
		}
	}
	return ""
}

func hashRegularFile(path string) (int64, string, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return 0, "", err
	}
	if !info.Mode().IsRegular() {
		return 0, "", fmt.Errorf("%s is not a regular file", path)
	}
	file, err := os.Open(path)
	if err != nil {
		return 0, "", err
	}
	defer file.Close()
	digest := sha256.New()
	written, err := io.Copy(digest, io.LimitReader(file, 256<<20))
	if err != nil {
		return 0, "", err
	}
	if written != info.Size() {
		return 0, "", fmt.Errorf("%s changed while hashing", path)
	}
	return written, hex.EncodeToString(digest.Sum(nil)), nil
}

func discoverAgentDownloads(dir string) []agentDownload {
	items := make([]agentDownload, 0, 2)
	if dir == "" {
		return items
	}
	specs := []struct {
		platform    string
		label       string
		description string
		filename    string
		contentType string
	}{
		{
			platform:    agentDownloadLinuxPlatform,
			label:       "Linux x86_64",
			description: "cmdb-agent binary, systemd unit, example configuration, and install.sh in a tar.gz archive.",
			filename:    agentDownloadLinuxFile,
			contentType: "application/gzip",
		},
		{
			platform:    agentDownloadWindowsPlatform,
			label:       "Windows x64",
			description: "cmdb-agent.exe in a zip archive; extract and run enroll from an elevated PowerShell.",
			filename:    agentDownloadWindowsFile,
			contentType: "application/zip",
		},
	}
	for _, spec := range specs {
		path := filepath.Join(dir, spec.filename)
		size, checksum, err := hashRegularFile(path)
		if err != nil {
			continue
		}
		items = append(items, agentDownload{
			Platform:    spec.platform,
			Label:       spec.label,
			Description: spec.description,
			Filename:    spec.filename,
			Size:        size,
			SHA256:      checksum,
			URL:         "/api/v1/agent/download/" + spec.platform,
			path:        path,
			contentType: spec.contentType,
		})
	}
	return items
}

func (s *server) handleAgentDownloads(w http.ResponseWriter, r *http.Request) {
	items := s.agentDownloads
	if items == nil {
		items = []agentDownload{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok": true,
		"result": map[string]any{
			"version": version,
			"items":   items,
		},
	})
}

func (s *server) handleAgentDownload(w http.ResponseWriter, r *http.Request) {
	platform := r.PathValue("platform")
	for _, item := range s.agentDownloads {
		if item.Platform != platform {
			continue
		}
		w.Header().Set("Content-Type", item.contentType)
		w.Header().Set("Content-Disposition",
			fmt.Sprintf("attachment; filename=%q", item.Filename))
		http.ServeFile(w, r, item.path)
		return
	}
	writeAPIError(w, http.StatusNotFound, "not_found", "agent download not found")
}
