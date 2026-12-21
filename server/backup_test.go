package main

import (
	"archive/zip"
	"bytes"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func buildBackupTestZip(t *testing.T, files map[string]string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "backup.zip")
	file, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	writer := zip.NewWriter(file)
	for name, content := range files {
		entry, err := writer.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := entry.Write([]byte(content)); err != nil {
			t.Fatal(err)
		}
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestExtractBackupZipEntryLimits(t *testing.T) {
	archivePath := buildBackupTestZip(t, map[string]string{
		"inventory.cmdb":      strings.Repeat("x", 2048),
		"inventory.cmdb.meta": "meta",
	})
	archive, err := zip.OpenReader(archivePath)
	if err != nil {
		t.Fatal(err)
	}
	defer archive.Close()
	var dbEntry, metaEntry *zip.File
	for _, file := range archive.File {
		switch file.Name {
		case backupZipNameDB:
			dbEntry = file
		case backupZipNameMeta:
			metaEntry = file
		}
	}
	if dbEntry == nil || metaEntry == nil {
		t.Fatal("fixture entries missing")
	}
	destDir := t.TempDir()
	dest := filepath.Join(destDir, "out.cmdb")
	if err := extractBackupZipEntry(dbEntry, dest, 1024); err == nil {
		t.Fatal("oversized entry accepted")
	}
	if _, err := os.Stat(dest); !os.IsNotExist(err) {
		t.Fatal("oversized entry left a file behind")
	}
	if err := extractBackupZipEntry(dbEntry, dest, 4096); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(dest)
	if err != nil || len(data) != 2048 {
		t.Fatalf("extracted data len=%d err=%v", len(data), err)
	}
	info, err := os.Stat(dest)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm()&0o077 != 0 {
		t.Fatalf("extracted file mode = %o", info.Mode().Perm())
	}
}

func TestBackupHandlersRequireSession(t *testing.T) {
	s := &server{sessions: make(map[string]*session)}
	for _, test := range []struct {
		name    string
		handler http.HandlerFunc
	}{
		{"backup", s.handleBackupDownload},
		{"restore", s.handleRestoreUpload},
	} {
		request := httptest.NewRequest(http.MethodPost, "/api/v1/"+test.name, bytes.NewReader(nil))
		recorder := httptest.NewRecorder()
		test.handler(recorder, request)
		if recorder.Code != http.StatusUnauthorized {
			t.Fatalf("%s without session status = %d", test.name, recorder.Code)
		}
		if !strings.Contains(recorder.Body.String(), "auth_required") {
			t.Fatalf("%s error = %s", test.name, recorder.Body.String())
		}
	}
}
