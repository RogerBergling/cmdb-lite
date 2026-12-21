package main

import (
	"archive/zip"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	backupUploadLimit    = 512 << 20
	backupExpandedLimit  = 1 << 30
	backupMetaLimit      = 64 << 10
	backupZipNameDB      = "inventory.cmdb"
	backupZipNameMeta    = "inventory.cmdb.meta"
	backupSafetyKeepMany = 5
)

func writeAPIErrorFromRPC(w http.ResponseWriter, err error, fallbackStatus int) {
	var rpcErr *rpcError
	if errors.As(err, &rpcErr) {
		switch rpcErr.Code {
		case "auth":
			writeAPIError(w, http.StatusBadRequest, "invalid_passphrase",
				"backup passphrase does not match this server")
		case "validation", "invalid_argument", "not_found", "conflict":
			writeAPIError(w, http.StatusBadRequest, rpcErr.Code, rpcErr.Message)
		default:
			writeAPIError(w, fallbackStatus, "backup_failed", rpcErr.Message)
		}
		return
	}
	writeAPIError(w, fallbackStatus, "backup_failed", "backup operation failed")
}

func (s *server) ensureBackupDir() error {
	if strings.TrimSpace(s.backupDir) == "" {
		return errors.New("backup directory is not configured")
	}
	if err := os.MkdirAll(s.backupDir, 0o700); err != nil {
		return err
	}
	_ = os.Chmod(s.backupDir, 0o700)
	return nil
}

func (s *server) pruneSafetyBackups() {
	entries, err := os.ReadDir(s.backupDir)
	if err != nil {
		return
	}
	type backupFile struct {
		name string
		when time.Time
		info os.FileInfo
	}
	var files []backupFile
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasPrefix(entry.Name(), "pre-restore-") ||
			!strings.HasSuffix(entry.Name(), ".cmdb") {
			continue
		}
		info, err := entry.Info()
		if err != nil {
			continue
		}
		files = append(files, backupFile{name: entry.Name(), when: info.ModTime(), info: info})
	}
	if len(files) <= backupSafetyKeepMany {
		return
	}
	// Sort newest first by mod time, then name.
	for i := 0; i < len(files); i++ {
		for j := i + 1; j < len(files); j++ {
			if files[j].when.After(files[i].when) {
				files[i], files[j] = files[j], files[i]
			}
		}
	}
	for _, file := range files[backupSafetyKeepMany:] {
		_ = os.Remove(filepath.Join(s.backupDir, file.name))
		_ = os.Remove(filepath.Join(s.backupDir, file.name+".meta"))
	}
}

func (s *server) handleBackupDownload(w http.ResponseWriter, r *http.Request) {
	sess := s.sessionFromRequest(r)
	if sess == nil {
		writeAPIError(w, http.StatusUnauthorized, "auth_required", "login required")
		return
	}
	tmpDir, err := os.MkdirTemp("", "cmdb-backup-*")
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, "backup_failed", "cannot create temporary backup directory")
		return
	}
	defer os.RemoveAll(tmpDir)
	_ = os.Chmod(tmpDir, 0o700)
	dbPath := filepath.Join(tmpDir, backupZipNameDB)
	metaPath := dbPath + ".meta"
	var result map[string]any
	if err := s.rpc.callResult("db.backup_to", map[string]any{"path": dbPath},
		sess.username, &result); err != nil {
		writeAPIErrorFromRPC(w, err, http.StatusInternalServerError)
		return
	}
	archivePath := filepath.Join(tmpDir, "backup.zip")
	archive, err := os.OpenFile(archivePath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, "backup_failed", "cannot create backup archive")
		return
	}
	zipWriter := zip.NewWriter(archive)
	for _, item := range []struct {
		name string
		path string
	}{
		{backupZipNameDB, dbPath},
		{backupZipNameMeta, metaPath},
	} {
		info, statErr := os.Stat(item.path)
		if statErr != nil || !info.Mode().IsRegular() {
			zipWriter.Close()
			archive.Close()
			writeAPIError(w, http.StatusInternalServerError, "backup_failed", "backup files are incomplete")
			return
		}
		header, headerErr := zip.FileInfoHeader(info)
		if headerErr != nil {
			zipWriter.Close()
			archive.Close()
			writeAPIError(w, http.StatusInternalServerError, "backup_failed", "cannot build backup archive")
			return
		}
		header.Name = item.name
		header.Method = zip.Deflate
		entry, createErr := zipWriter.CreateHeader(header)
		if createErr != nil {
			zipWriter.Close()
			archive.Close()
			writeAPIError(w, http.StatusInternalServerError, "backup_failed", "cannot write backup archive")
			return
		}
		input, openErr := os.Open(item.path)
		if openErr != nil {
			zipWriter.Close()
			archive.Close()
			writeAPIError(w, http.StatusInternalServerError, "backup_failed", "cannot read backup file")
			return
		}
		_, copyErr := io.Copy(entry, input)
		input.Close()
		if copyErr != nil {
			zipWriter.Close()
			archive.Close()
			writeAPIError(w, http.StatusInternalServerError, "backup_failed", "cannot copy backup file")
			return
		}
	}
	if err := zipWriter.Close(); err != nil {
		archive.Close()
		writeAPIError(w, http.StatusInternalServerError, "backup_failed", "cannot finish backup archive")
		return
	}
	if err := archive.Close(); err != nil {
		writeAPIError(w, http.StatusInternalServerError, "backup_failed", "cannot finish backup archive")
		return
	}
	file, err := os.Open(archivePath)
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, "backup_failed", "cannot open backup archive")
		return
	}
	defer file.Close()
	info, _ := file.Stat()
	filename := "cmdb-lite-backup-" + time.Now().UTC().Format("20060102-150405") + ".zip"
	w.Header().Set("Content-Type", "application/zip")
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", filename))
	if info != nil {
		w.Header().Set("Content-Length", fmt.Sprintf("%d", info.Size()))
	}
	w.WriteHeader(http.StatusOK)
	_, _ = io.Copy(w, file)
}

func extractBackupZipEntry(file *zip.File, destination string, maxBytes int64) error {
	reader, err := file.Open()
	if err != nil {
		return err
	}
	defer reader.Close()
	if file.UncompressedSize64 > uint64(maxBytes) {
		return errors.New("backup archive entry exceeds size limit")
	}
	out, err := os.OpenFile(destination, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	ok := false
	defer func() {
		_ = out.Close()
		if !ok {
			_ = os.Remove(destination)
		}
	}()
	written, err := io.Copy(out, io.LimitReader(reader, maxBytes+1))
	if err != nil {
		return err
	}
	if written > maxBytes {
		return errors.New("backup archive entry exceeds size limit")
	}
	if err := out.Sync(); err != nil {
		return err
	}
	if err := out.Close(); err != nil {
		return err
	}
	ok = true
	return nil
}

func (s *server) handleRestoreUpload(w http.ResponseWriter, r *http.Request) {
	sess := s.sessionFromRequest(r)
	if sess == nil {
		writeAPIError(w, http.StatusUnauthorized, "auth_required", "login required")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, backupUploadLimit)
	tmpDir, err := os.MkdirTemp("", "cmdb-restore-*")
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, "restore_failed", "cannot create temporary restore directory")
		return
	}
	defer os.RemoveAll(tmpDir)
	_ = os.Chmod(tmpDir, 0o700)
	uploadPath := filepath.Join(tmpDir, "backup.zip")
	upload, err := os.OpenFile(uploadPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, "restore_failed", "cannot create temporary upload file")
		return
	}
	_, copyErr := io.Copy(upload, r.Body)
	closeErr := upload.Close()
	if copyErr != nil {
		var maxErr *http.MaxBytesError
		if errors.As(copyErr, &maxErr) {
			writeAPIError(w, http.StatusRequestEntityTooLarge, "limit", "backup archive is too large")
			return
		}
		writeAPIError(w, http.StatusBadRequest, "invalid_backup", "cannot read backup archive")
		return
	}
	if closeErr != nil {
		writeAPIError(w, http.StatusInternalServerError, "restore_failed", "cannot store backup upload")
		return
	}
	archive, err := zip.OpenReader(uploadPath)
	if err != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid_backup", "uploaded file is not a cmdb-lite backup zip")
		return
	}
	defer archive.Close()
	var dbEntry, metaEntry *zip.File
	for _, file := range archive.File {
		if file.FileInfo().IsDir() {
			continue
		}
		clean := strings.TrimPrefix(strings.ReplaceAll(file.Name, "\\", "/"), "./")
		if strings.Contains(clean, "/") {
			writeAPIError(w, http.StatusBadRequest, "invalid_backup", "backup archive contains unexpected files")
			return
		}
		switch clean {
		case backupZipNameDB:
			if dbEntry != nil {
				writeAPIError(w, http.StatusBadRequest, "invalid_backup", "backup archive contains duplicate database entries")
				return
			}
			dbEntry = file
		case backupZipNameMeta:
			if metaEntry != nil {
				writeAPIError(w, http.StatusBadRequest, "invalid_backup", "backup archive contains duplicate metadata entries")
				return
			}
			metaEntry = file
		default:
			writeAPIError(w, http.StatusBadRequest, "invalid_backup", "backup archive contains unexpected files")
			return
		}
	}
	if dbEntry == nil || metaEntry == nil {
		writeAPIError(w, http.StatusBadRequest, "invalid_backup", "backup archive must contain inventory.cmdb and inventory.cmdb.meta")
		return
	}
	extractedDB := filepath.Join(tmpDir, backupZipNameDB)
	if err := extractBackupZipEntry(dbEntry, extractedDB, backupExpandedLimit); err != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid_backup", "cannot extract database from backup archive")
		return
	}
	extractedMeta := filepath.Join(tmpDir, backupZipNameMeta)
	if err := extractBackupZipEntry(metaEntry, extractedMeta, backupMetaLimit); err != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid_backup", "cannot extract metadata from backup archive")
		return
	}
	_ = os.Chmod(extractedDB, 0o600)
	_ = os.Chmod(extractedMeta, 0o600)
	if err := s.ensureBackupDir(); err != nil {
		writeAPIError(w, http.StatusInternalServerError, "restore_failed", "cannot create server backup directory")
		return
	}
	raw := make([]byte, 4)
	_, _ = rand.Read(raw)
	safetyName := "pre-restore-" + time.Now().UTC().Format("20060102-150405") + "-" + hex.EncodeToString(raw) + ".cmdb"
	safetyPath := filepath.Join(s.backupDir, safetyName)
	var restored map[string]any
	if err := s.rpc.callResult("db.restore_online", map[string]any{
		"source":      extractedDB,
		"passphrase":  s.passphrase,
		"backup_path": safetyPath,
	}, sess.username, &restored); err != nil {
		writeAPIErrorFromRPC(w, err, http.StatusInternalServerError)
		return
	}
	// Revoke every session as soon as the database has been replaced, before
	// attempting to reload authentication state.
	s.sessMu.Lock()
	s.sessions = make(map[string]*session)
	s.sessMu.Unlock()
	s.pruneSafetyBackups()
	s.stateMu.Lock()
	stateErr := s.loadState()
	s.stateMu.Unlock()
	if stateErr != nil {
		writeAPIError(w, http.StatusInternalServerError, "restore_failed", "database restored but authentication state could not be reloaded; restart the server")
		return
	}
	response := map[string]any{
		"ok":          true,
		"restored":    true,
		"backup_path": safetyPath,
	}
	writeJSON(w, http.StatusOK, response)
}
