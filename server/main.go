package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/term"
)

//go:embed login.html security.html users.html
var pageFiles embed.FS

// These are overridden at build time with -ldflags by CMake. The defaults keep
// a plain `go build` usable for development.
var (
	version     = "0.0.0"
	buildNumber = "dev"
	buildCommit = "unknown"
	buildDate   = "unknown"
	buildTarget = "unknown"
	buildType   = "unknown"
)

func serverBuildInfo() map[string]any {
	return map[string]any{
		"version":      version,
		"build_number": buildNumber,
		"build_commit": buildCommit,
		"build_date":   buildDate,
		"build_target": buildTarget,
		"build_type":   buildType,
	}
}

const (
	sessionCookieName = "cmdb_session"
	defaultIdle       = 30 * time.Minute
	defaultAbsolute   = 12 * time.Hour
	pendingTTL        = 5 * time.Minute
	setupTokenTTL     = 24 * time.Hour
)

type session struct {
	tokenHash       string
	userID          string
	username        string
	isAdmin         bool
	csrf            string
	created         time.Time
	lastSeen        time.Time
	idleExpires     time.Time
	absoluteExpires time.Time
	mfaVerified     bool
	pending         bool
	passkey         *passkeyCeremony
}

type server struct {
	rpc                 *rpcClient
	webDir              string
	state               authState
	stateMu             sync.Mutex
	sessions            map[string]*session
	sessMu              sync.Mutex
	reqMu               sync.Mutex
	loginIP             *attemptLimiter
	loginUser           *attemptLimiter
	mfaIP               *attemptLimiter
	reauth              *attemptLimiter
	agentEnroll         *attemptLimiter
	agentReportIP       *attemptLimiter
	agentReportToken    *attemptLimiter
	setupHash           string
	setupExp            time.Time
	idle                time.Duration
	absolute            time.Duration
	agentInterval       time.Duration
	agentRetentionDays  int
	agentReportsPerHost int
	proxies             []*net.IPNet
	appTheme            string
	passkeys            *passkeyService
	cveSync             *cveSync
	passphrase          string
	backupDir           string
	agentDir            string
	agentDownloads      []agentDownload
}

type attemptLimiter struct {
	mu      sync.Mutex
	limit   int
	window  time.Duration
	entries map[string]attemptEntry
}

type attemptEntry struct {
	count int
	reset time.Time
}

func newAttemptLimiter(limit int, window time.Duration) *attemptLimiter {
	return &attemptLimiter{limit: limit, window: window, entries: make(map[string]attemptEntry)}
}

func (l *attemptLimiter) allow(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	entry, ok := l.entries[key]
	if !ok || time.Now().After(entry.reset) {
		return true
	}
	return entry.count < l.limit
}

func (l *attemptLimiter) fail(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	entry, ok := l.entries[key]
	if !ok || now.After(entry.reset) {
		entry = attemptEntry{reset: now.Add(l.window)}
	}
	entry.count++
	l.entries[key] = entry
}

func (l *attemptLimiter) reset(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.entries, key)
}

func main() {
	var (
		dbPath        = flag.String("db", "", "encrypted database path")
		listen        = flag.String("listen", "127.0.0.1:8080", "HTTP listen address")
		rpcPath       = flag.String("rpc", "", "cmdb-rpc executable path")
		webDir        = flag.String("web-dir", "", "directory containing index.html, app.js, and style.css")
		proxyList     = flag.String("proxy", "127.0.0.1/32,::1/128", "trusted proxy CIDRs for X-Forwarded-*")
		idleFlag      = flag.Duration("session-idle", defaultIdle, "idle session timeout")
		absolute      = flag.Duration("session-absolute", defaultAbsolute, "absolute session timeout")
		agentInterval = flag.Duration("agent-interval", 24*time.Hour,
			"advertised agent reporting interval")
		agentRetentionDays = flag.Int("agent-retention-days", 365,
			"days of application history to keep")
		agentReportsPerHost = flag.Int("agent-reports-per-host", 90,
			"application reports to keep per host")
		backupDir = flag.String("backup-dir", "",
			"directory for server-side safety backups (default: <database dir>/backups)")
		agentDir = flag.String("agent-dir", "",
			"directory containing downloadable cmdb-agent archives (default: bundled share/cmdb-lite/agent)")
		cveSyncInterval = flag.Duration("cve-sync-interval", 6*time.Hour,
			"CVE feed sync interval (0 disables; 1h-168h)")
		webauthnRPID = flag.String("webauthn-rp-id", "",
			"WebAuthn RP ID for passkeys, for example cmdb.example.com")
		webauthnOrigin = flag.String("webauthn-origin", "",
			"WebAuthn origin for passkeys, for example https://cmdb.example.com")
		resetAuth = flag.Bool("reset-auth", false, "clear accounts/TOTP/recovery state and exit (break-glass)")
		createDB  = flag.Bool("create-db", false, "create a new encrypted database and exit")
		showVer   = flag.Bool("version", false, "print version and build information")
	)
	flag.Parse()
	if *showVer {
		fmt.Printf("cmdb-server %s\n", version)
		fmt.Printf("build:  %s\n", buildNumber)
		fmt.Printf("commit: %s\n", buildCommit)
		fmt.Printf("date:   %s\n", buildDate)
		fmt.Printf("target: %s\n", buildTarget)
		fmt.Printf("type:   %s\n", buildType)
		return
	}
	if *dbPath == "" {
		log.Fatal("--db is required")
	}
	log.Printf("cmdb-server %s build %s commit %s date %s target %s type %s",
		version, buildNumber, buildCommit, buildDate, buildTarget, buildType)
	if *idleFlag <= 0 || *absolute <= 0 || *idleFlag > *absolute {
		log.Fatal("invalid session timeouts")
	}
	if *agentInterval < 15*time.Minute || *agentInterval > 7*24*time.Hour {
		log.Fatal("--agent-interval must be between 15m and 168h")
	}
	if *agentRetentionDays < 1 || *agentRetentionDays > 3650 {
		log.Fatal("--agent-retention-days must be between 1 and 3650")
	}
	if *agentReportsPerHost < 1 || *agentReportsPerHost > 3650 {
		log.Fatal("--agent-reports-per-host must be between 1 and 3650")
	}
	if *cveSyncInterval != 0 &&
		(*cveSyncInterval < time.Hour || *cveSyncInterval > 168*time.Hour) {
		log.Fatal("--cve-sync-interval must be 0 (disabled) or between 1h and 168h")
	}
	if (*webauthnRPID == "") != (*webauthnOrigin == "") {
		log.Fatal("--webauthn-rp-id and --webauthn-origin must be set together")
	}
	var passkeySvc *passkeyService
	if *webauthnRPID != "" {
		var err error
		passkeySvc, err = newPasskeyService(*webauthnRPID, *webauthnOrigin)
		if err != nil {
			log.Fatalf("passkeys: %v", err)
		}
	}

	passphrase, err := readPassphrase()
	if err != nil {
		log.Fatal(err)
	}
	defer func() { passphrase = "" }()

	rpcPathResolved := resolveRPC(*rpcPath)
	rpc, err := startRPC(rpcPathResolved)
	if err != nil {
		log.Fatalf("start %s: %v", rpcPathResolved, err)
	}
	defer rpc.close()

	if *createDB {
		var result map[string]any
		if err := rpc.callResult("db.create", map[string]any{
			"path":       *dbPath,
			"passphrase": passphrase,
		}, "system", &result); err != nil {
			log.Fatalf("create database: %v", err)
		}
		log.Printf("database created: %s", *dbPath)
		log.Printf("keep the passphrase safe; it cannot be recovered")
		return
	}

	opened, err := rpc.call("db.open", map[string]any{
		"path":       *dbPath,
		"passphrase": passphrase,
	}, "system")
	if err != nil {
		log.Fatalf("open database: %v", err)
	}
	rpc.setReconnect(*dbPath, passphrase)
	log.Printf("database opened: %s", string(opened))

	if *resetAuth {
		var result map[string]any
		state := `{"version":1,"users":[]}`
		if err := rpc.callResult("auth.state.set", map[string]any{"state": state}, "break-glass", &result); err != nil {
			log.Fatalf("reset auth state: %v", err)
		}
		_ = rpc.callResult("auth.audit", map[string]any{
			"actor":       "break-glass",
			"action":      "reset-auth-state",
			"entity_type": "auth",
			"entity_id":   "",
			"detail":      `{"reason":"operator break-glass"}`,
		}, "break-glass", &result)
		log.Printf("Authentication state cleared. Restart cmdb-server and use the new first-run setup token.")
		return
	}

	s := &server{
		rpc:                 rpc,
		webDir:              resolveWebDir(*webDir),
		sessions:            make(map[string]*session),
		loginIP:             newAttemptLimiter(demoLoginIPLimit, 15*time.Minute),
		loginUser:           newAttemptLimiter(demoLoginUserLimit, 15*time.Minute),
		mfaIP:               newAttemptLimiter(demoMFAIPLimit, 15*time.Minute),
		reauth:              newAttemptLimiter(demoReauthLimit, 15*time.Minute),
		agentEnroll:         newAttemptLimiter(10, 15*time.Minute),
		agentReportIP:       newAttemptLimiter(240, 15*time.Minute),
		agentReportToken:    newAttemptLimiter(60, 15*time.Minute),
		idle:                *idleFlag,
		absolute:            *absolute,
		agentInterval:       *agentInterval,
		agentRetentionDays:  *agentRetentionDays,
		agentReportsPerHost: *agentReportsPerHost,
		appTheme:            themeDefault(),
		passkeys:            passkeySvc,
		passphrase:          passphrase,
		backupDir:           *backupDir,
		agentDir:            resolveAgentDir(*agentDir),
	}
	s.agentDownloads = discoverAgentDownloads(s.agentDir)
	if s.backupDir == "" {
		s.backupDir = filepath.Join(filepath.Dir(*dbPath), "backups")
	}
	if *cveSyncInterval > 0 {
		s.cveSync = newCVESync(rpc, *cveSyncInterval)
	}
	s.proxies, err = parseProxies(*proxyList)
	if err != nil {
		log.Fatalf("proxy CIDR: %v", err)
	}
	if err := s.loadState(); err != nil {
		log.Fatalf("load auth state: %v", err)
	}
	if len(s.state.Users) == 0 {
		token, hash, err := newSetupToken()
		if err != nil {
			log.Fatalf("setup token: %v", err)
		}
		s.setupHash = hash
		s.setupExp = time.Now().Add(setupTokenTTL)
		log.Printf("FIRST-RUN SETUP TOKEN: %s", token)
		log.Printf("Create the first admin at http://%s/login", *listen)
	}

	srv := &http.Server{
		Addr:              *listen,
		Handler:           s.handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       120 * time.Second,
	}

	shutdownSignal, stopSignals := signal.NotifyContext(context.Background(),
		os.Interrupt, syscall.SIGTERM)
	defer stopSignals()
	if s.cveSync != nil {
		go s.cveSync.Run(shutdownSignal)
	}
	go func() {
		<-shutdownSignal.Done()
		log.Printf("cmdb-server shutting down")
		shutdownContext, cancel := context.WithTimeout(context.Background(),
			10*time.Second)
		defer cancel()
		if err := srv.Shutdown(shutdownContext); err != nil {
			log.Printf("shutdown: %v", err)
		}
	}()

	log.Printf("cmdb-server listening on http://%s", *listen)
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Fatal(err)
	}
	log.Printf("cmdb-server stopped")
}

func readPassphrase() (string, error) {
	if value := os.Getenv("CMDB_DB_PASSPHRASE"); value != "" {
		_ = os.Unsetenv("CMDB_DB_PASSPHRASE")
		return value, nil
	}
	if !term.IsTerminal(int(os.Stdin.Fd())) {
		return "", errors.New("database passphrase required: set CMDB_DB_PASSPHRASE or run interactively")
	}
	fmt.Fprint(os.Stderr, "Database passphrase: ")
	value, err := term.ReadPassword(int(os.Stdin.Fd()))
	fmt.Fprintln(os.Stderr)
	if err != nil {
		return "", err
	}
	return string(value), nil
}

func resolveRPC(path string) string {
	if path != "" {
		return path
	}
	if exe, err := os.Executable(); err == nil {
		candidate := filepath.Join(filepath.Dir(exe), "cmdb-rpc")
		if _, err := os.Stat(candidate); err == nil {
			return candidate
		}
	}
	return "cmdb-rpc"
}

func resolveWebDir(path string) string {
	if path != "" {
		return path
	}
	if env := os.Getenv("CMDB_WEB_DIR"); env != "" {
		return env
	}
	if exe, err := os.Executable(); err == nil {
		dir := filepath.Dir(exe)
		for _, candidate := range []string{
			filepath.Join(dir, "web"),
			filepath.Join(dir, "..", "share", "cmdb-lite", "web"),
			filepath.Join(dir, "..", "share", "cmdb-lite", "web"),
		} {
			if _, err := os.Stat(filepath.Join(candidate, "index.html")); err == nil {
				return candidate
			}
		}
	}
	return "src/web"
}

func parseProxies(value string) ([]*net.IPNet, error) {
	var result []*net.IPNet
	for _, item := range strings.Split(value, ",") {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		if !strings.Contains(item, "/") {
			if ip := net.ParseIP(item); ip != nil {
				if ip.To4() != nil {
					item += "/32"
				} else {
					item += "/128"
				}
			}
		}
		_, network, err := net.ParseCIDR(item)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", item, err)
		}
		result = append(result, network)
	}
	return result, nil
}

func newSetupToken() (string, string, error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", "", err
	}
	token := hex.EncodeToString(raw)
	sum := sha256.Sum256([]byte(token))
	return token, hex.EncodeToString(sum[:]), nil
}

func (s *server) loadState() error {
	var result struct {
		State string `json:"state"`
	}
	if err := s.rpc.callResult("auth.state.get", map[string]any{}, "system", &result); err != nil {
		return err
	}
	s.state = authState{Version: 1}
	if strings.TrimSpace(result.State) != "" {
		if err := json.Unmarshal([]byte(result.State), &s.state); err != nil {
			return err
		}
	}
	if s.state.Version == 0 {
		s.state.Version = 1
	}
	return nil
}

func (s *server) saveState() error {
	s.stateMu.Lock()
	defer s.stateMu.Unlock()
	payload, err := json.Marshal(s.state)
	if err != nil {
		return err
	}
	var result map[string]any
	return s.rpc.callResult("auth.state.set", map[string]any{"state": string(payload)}, "system", &result)
}

func (s *server) audit(actor, action, entityType, entityID, detail string) {
	if detail == "" {
		detail = "{}"
	}
	var result map[string]any
	if err := s.rpc.callResult("auth.audit", map[string]any{
		"actor":       actor,
		"action":      action,
		"entity_type": entityType,
		"entity_id":   entityID,
		"detail":      detail,
	}, actor, &result); err != nil {
		log.Printf("audit %s/%s: %v", actor, action, err)
	}
}

func (s *server) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /login", s.handleLoginPage)
	mux.HandleFunc("GET /security", s.handleSecurityPage)
	mux.HandleFunc("GET /users", s.handleUsersPage)
	mux.HandleFunc("GET /api/v1/auth/status", s.handleAuthStatus)
	mux.HandleFunc("POST /api/v1/auth/setup", s.handleSetup)
	mux.HandleFunc("POST /api/v1/auth/login", s.handleLogin)
	mux.HandleFunc("POST /api/v1/auth/mfa", s.handleMFA)
	mux.HandleFunc("POST /api/v1/auth/recovery", s.handleRecovery)
	mux.HandleFunc("POST /api/v1/auth/passkey/login/begin", s.handlePasskeyLoginBegin)
	mux.HandleFunc("POST /api/v1/auth/passkey/login/complete", s.handlePasskeyLoginComplete)
	mux.HandleFunc("POST /api/v1/auth/passkey/register/begin", s.requireSetupAuth(s.handlePasskeyRegisterBegin))
	mux.HandleFunc("POST /api/v1/auth/passkey/register/complete", s.requireSetupAuth(s.handlePasskeyRegisterComplete))
	mux.HandleFunc("POST /api/v1/auth/passkey/delete", s.requireSetupAuth(s.handlePasskeyDelete))
	mux.HandleFunc("POST /api/v1/auth/logout", s.handleLogout)
	mux.HandleFunc("GET /api/v1/auth/session", s.handleSession)
	mux.HandleFunc("POST /api/v1/auth/password", s.requireSetupAuth(s.handlePassword))
	mux.HandleFunc("POST /api/v1/auth/totp/setup", s.requireSetupAuth(s.handleTOTPSetup))
	mux.HandleFunc("POST /api/v1/auth/totp/confirm", s.requireSetupAuth(s.handleTOTPConfirm))
	mux.HandleFunc("POST /api/v1/auth/recovery/generate", s.requireMFAReady(s.handleRecoveryGenerate))
	mux.HandleFunc("POST /api/v1/agent/enroll", s.handleAgentEnroll)
	mux.HandleFunc("POST /api/v1/agent/report", s.handleAgentReport)
	mux.HandleFunc("GET /api/v1/agent/downloads", s.requireAdmin(s.handleAgentDownloads))
	mux.HandleFunc("GET /api/v1/agent/download/{platform}", s.requireAdmin(s.handleAgentDownload))
	mux.HandleFunc("GET /api/v1/users", s.requireAdmin(s.handleListUsers))
	mux.HandleFunc("POST /api/v1/users", s.requireAdmin(s.handleCreateUser))
	mux.HandleFunc("POST /api/v1/users/{id}/disable", s.requireAdmin(s.handleDisableUser))
	mux.HandleFunc("POST /api/v1/users/{id}/enable", s.requireAdmin(s.handleEnableUser))
	mux.HandleFunc("POST /api/v1/users/{id}/reset-password", s.requireAdmin(s.handleResetPassword))
	mux.HandleFunc("POST /api/v1/users/{id}/reset-mfa", s.requireAdmin(s.handleResetMFA))
	mux.HandleFunc("DELETE /api/v1/users/{id}", s.requireAdmin(s.handleDeleteUser))
	mux.HandleFunc("POST /api/v1/rpc", s.requireReady(s.handleRPC))
	mux.HandleFunc("GET /api/v1/cve/report", s.requireReady(s.handleCVEReport))
	mux.HandleFunc("POST /api/v1/backup", s.requireAdmin(s.handleBackupDownload))
	mux.HandleFunc("POST /api/v1/restore", s.requireAdmin(s.handleRestoreUpload))
	mux.HandleFunc("GET /", s.handleIndex)
	mux.HandleFunc("GET /index.html", s.handleIndex)
	mux.HandleFunc("GET /theme.js", s.handleTheme)
	mux.HandleFunc("GET /app.js", s.handleStatic("app.js", "application/javascript"))
	mux.HandleFunc("GET /style.css", s.handleStatic("style.css", "text/css"))
	mux.HandleFunc("GET /healthz", s.handleHealth)
	mux.HandleFunc("GET /readyz", s.handleHealth)
	demoRegisterRoutes(mux, s)
	return securityHeaders(s.serializeAPI(mux))
}

func (s *server) handleHealth(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *server) serializeAPI(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/api/") ||
			r.URL.Path == "/" || r.URL.Path == "/index.html" ||
			r.URL.Path == "/login" || r.URL.Path == "/security" ||
			r.URL.Path == "/users" {
			s.reqMu.Lock()
			defer s.reqMu.Unlock()
		}
		next.ServeHTTP(w, r)
	})
}

func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Cache-Control", "no-store")
		next.ServeHTTP(w, r)
	})
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

func writeAPIError(w http.ResponseWriter, status int, code, message string) {
	writeJSON(w, status, map[string]any{
		"ok": false,
		"error": map[string]any{
			"code":    code,
			"message": message,
		},
	})
}

func decodeJSON(r *http.Request, out any) error {
	return decodeJSONLimit(r, out, 1<<20)
}

func decodeJSONLimit(r *http.Request, out any, limit int64) error {
	if !strings.HasPrefix(strings.ToLower(r.Header.Get("Content-Type")), "application/json") {
		return errors.New("Content-Type must be application/json")
	}
	defer r.Body.Close()
	decoder := json.NewDecoder(io.LimitReader(r.Body, limit))
	return decoder.Decode(out)
}

func (s *server) handleLoginPage(w http.ResponseWriter, r *http.Request) {
	if s.fullSession(r) != nil {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	data, _ := pageFiles.ReadFile("login.html")
	data = demoLoginPage(data)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'; img-src data:; form-action 'self'; base-uri 'none'")
	_, _ = w.Write(data)
}

func (s *server) handleSecurityPage(w http.ResponseWriter, r *http.Request) {
	if s.sessionFromRequest(r) == nil {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	data, _ := pageFiles.ReadFile("security.html")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'; img-src data:; form-action 'self'; base-uri 'none'")
	_, _ = w.Write(data)
}

func (s *server) handleUsersPage(w http.ResponseWriter, r *http.Request) {
	sess := s.fullSession(r)
	if sess == nil {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	if !sess.isAdmin {
		http.Error(w, "admin required", http.StatusForbidden)
		return
	}
	if readiness(s.userForSession(sess)) != "" {
		http.Redirect(w, r, "/security", http.StatusSeeOther)
		return
	}
	data, _ := pageFiles.ReadFile("users.html")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'; img-src data:; form-action 'self'; base-uri 'none'")
	_, _ = w.Write(data)
}

func (s *server) handleIndex(w http.ResponseWriter, r *http.Request) {
	if len(s.state.Users) == 0 {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	sess := s.fullSession(r)
	if sess == nil {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	if readiness(s.userForSession(sess)) != "" {
		http.Redirect(w, r, "/security", http.StatusSeeOther)
		return
	}
	path := filepath.Join(s.webDir, "index.html")
	http.ServeFile(w, r, path)
}

func themeDefault() string {
	switch strings.ToLower(strings.TrimSpace(os.Getenv("APP_THEME"))) {
	case "light", "white":
		return "light"
	case "system", "auto":
		return "system"
	default:
		return "dark"
	}
}

func (s *server) handleTheme(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/javascript; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	script := `(function () {
  var root = document.documentElement;
  var theme = null;
  try {
    var saved = localStorage.getItem("cmdb.theme");
    if (saved === "light" || saved === "dark" || saved === "system") theme = saved;
  } catch (e) { /* storage can be unavailable */ }
  if (!theme) {
    var configured = "` + s.appTheme + `";
    if (configured === "light" || configured === "dark" || configured === "system") {
      theme = configured;
    } else {
      theme = "dark";
    }
  }
  root.setAttribute("data-theme", theme);
})();
`
	_, _ = io.WriteString(w, script)
}

func (s *server) handleStatic(name, contentType string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", contentType)
		http.ServeFile(w, r, filepath.Join(s.webDir, name))
	}
}

func (s *server) fullSession(r *http.Request) *session {
	sess := s.sessionFromRequest(r)
	if sess == nil || !sess.mfaVerified || sess.pending {
		return nil
	}
	return sess
}

func (s *server) sessionFromRequest(r *http.Request) *session {
	cookie, err := r.Cookie(sessionCookieName)
	if err != nil || cookie.Value == "" {
		return nil
	}
	hash := sha256Hex(cookie.Value)
	s.sessMu.Lock()
	defer s.sessMu.Unlock()
	sess, ok := s.sessions[hash]
	if !ok {
		return nil
	}
	now := time.Now()
	if now.After(sess.idleExpires) || now.After(sess.absoluteExpires) {
		delete(s.sessions, hash)
		return nil
	}
	user := s.state.findUserByID(sess.userID)
	if user == nil || user.Disabled {
		delete(s.sessions, hash)
		return nil
	}
	sess.lastSeen = now
	sess.idleExpires = now.Add(s.idle)
	if sess.idleExpires.After(sess.absoluteExpires) {
		sess.idleExpires = sess.absoluteExpires
	}
	return sess
}

func (s *server) requireAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		sess := s.fullSession(r)
		if sess == nil {
			writeAPIError(w, http.StatusUnauthorized, "auth_required", "login required")
			return
		}
		if r.Method != http.MethodGet && !s.validCSRF(r, sess) {
			writeAPIError(w, http.StatusForbidden, "csrf", "invalid CSRF token")
			return
		}
		next(w, r)
	}
}

func (s *server) requireSetupAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		sess := s.sessionFromRequest(r)
		if sess == nil {
			writeAPIError(w, http.StatusUnauthorized, "auth_required", "login required")
			return
		}
		// A pending session exists only for first-time MFA enrollment. It must
		// never authorize a password, TOTP, passkey or recovery-code change for
		// an account that already has a confirmed factor: otherwise a password
		// holder could bypass MFA by changing credentials from the pending
		// session issued by /auth/login.
		if sess.pending {
			if user := s.state.findUserByID(sess.userID); user != nil && user.TOTPConfirmed {
				writeAPIError(
					w,
					http.StatusForbidden,
					"mfa_required",
					"verify the authenticator before changing credentials",
				)
				return
			}
		}
		if r.Method != http.MethodGet && !s.validCSRF(r, sess) {
			writeAPIError(w, http.StatusForbidden, "csrf", "invalid CSRF token")
			return
		}
		next(w, r)
	}
}

func (s *server) requireMFAReady(next http.HandlerFunc) http.HandlerFunc {
	return s.requireAuth(func(w http.ResponseWriter, r *http.Request) {
		sess := s.fullSession(r)
		user := s.userForSession(sess)
		if user == nil {
			writeAPIError(w, http.StatusUnauthorized, "auth_required", "login required")
			return
		}
		if user.MustChangePassword {
			writeAPIError(w, http.StatusForbidden, "password_change_required", "change the account password before continuing")
			return
		}
		if !user.TOTPConfirmed {
			writeAPIError(w, http.StatusForbidden, "mfa_enrollment_required", "enroll an authenticator app before continuing")
			return
		}
		next(w, r)
	})
}

func (s *server) requireReady(next http.HandlerFunc) http.HandlerFunc {
	return s.requireMFAReady(func(w http.ResponseWriter, r *http.Request) {
		sess := s.fullSession(r)
		user := s.userForSession(sess)
		if user == nil {
			writeAPIError(w, http.StatusUnauthorized, "auth_required", "login required")
			return
		}
		if recoveryCodesRemaining(user) == 0 {
			writeAPIError(w, http.StatusForbidden, "recovery_codes_required", "generate recovery codes before continuing")
			return
		}
		next(w, r)
	})
}

func (s *server) requireAdmin(next http.HandlerFunc) http.HandlerFunc {
	return s.requireReady(func(w http.ResponseWriter, r *http.Request) {
		sess := s.fullSession(r)
		if sess == nil || !sess.isAdmin {
			writeAPIError(w, http.StatusForbidden, "admin_required", "admin required")
			return
		}
		next(w, r)
	})
}

func (s *server) userForSession(sess *session) *userRecord {
	if sess == nil {
		return nil
	}
	return s.state.findUserByID(sess.userID)
}

func (s *server) verifyCurrentPassword(w http.ResponseWriter, r *http.Request, user *userRecord, password string) bool {
	key := "user:" + user.ID + "|ip:" + s.clientIP(r)
	if !s.reauth.allow(key) {
		writeAPIError(w, http.StatusTooManyRequests, "rate_limited", "too many password attempts; try again later")
		return false
	}
	if !verifyPassword(user.PasswordHash, password) {
		s.reauth.fail(key)
		writeAPIError(w, http.StatusUnauthorized, "invalid_password", "current password is incorrect")
		return false
	}
	s.reauth.reset(key)
	return true
}

func (s *server) validCSRF(r *http.Request, sess *session) bool {
	value := r.Header.Get("X-CSRF-Token")
	return value != "" && subtleCompare(value, sess.csrf)
}

func subtleCompare(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	var diff byte
	for i := 0; i < len(a); i++ {
		diff |= a[i] ^ b[i]
	}
	return diff == 0
}

func (s *server) createSession(w http.ResponseWriter, r *http.Request, user *userRecord, mfa bool, ttl time.Duration) (*session, error) {
	token, err := randomHex(32)
	if err != nil {
		return nil, err
	}
	csrf, err := randomHex(32)
	if err != nil {
		return nil, err
	}
	now := time.Now()
	absolute := now.Add(ttl)
	idle := now.Add(s.idle)
	if !mfa {
		idle = now.Add(pendingTTL)
		absolute = now.Add(pendingTTL)
	}
	if idle.After(absolute) {
		idle = absolute
	}
	sess := &session{
		tokenHash:       sha256Hex(token),
		userID:          user.ID,
		username:        user.Username,
		isAdmin:         user.IsAdmin,
		csrf:            csrf,
		created:         now,
		lastSeen:        now,
		idleExpires:     idle,
		absoluteExpires: absolute,
		mfaVerified:     mfa,
		pending:         !mfa,
	}
	s.sessMu.Lock()
	s.sessions[sess.tokenHash] = sess
	s.sessMu.Unlock()
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    token,
		Path:     "/",
		HttpOnly: true,
		Secure:   s.isHTTPS(r),
		SameSite: http.SameSiteStrictMode,
		MaxAge:   int(time.Until(absolute).Seconds()),
	})
	return sess, nil
}

func (s *server) rotateSession(w http.ResponseWriter, r *http.Request, old *session, user *userRecord) (*session, error) {
	s.sessMu.Lock()
	delete(s.sessions, old.tokenHash)
	s.sessMu.Unlock()
	return s.createSession(w, r, user, true, s.absolute)
}

func (s *server) clearSession(w http.ResponseWriter, r *http.Request) {
	if cookie, err := r.Cookie(sessionCookieName); err == nil {
		hash := sha256Hex(cookie.Value)
		s.sessMu.Lock()
		delete(s.sessions, hash)
		s.sessMu.Unlock()
	}
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		Secure:   s.isHTTPS(r),
		SameSite: http.SameSiteStrictMode,
		MaxAge:   -1,
	})
}

func (s *server) revokeUserSessions(userID string) {
	s.sessMu.Lock()
	defer s.sessMu.Unlock()
	for key, sess := range s.sessions {
		if sess.userID == userID {
			delete(s.sessions, key)
		}
	}
}

func (s *server) revokeOtherUserSessions(userID, keepTokenHash string) {
	s.sessMu.Lock()
	defer s.sessMu.Unlock()
	for key, sess := range s.sessions {
		if sess.userID == userID && key != keepTokenHash {
			delete(s.sessions, key)
		}
	}
}

func (s *server) clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	if s.trustedProxy(net.ParseIP(host)) {
		if forwarded := r.Header.Get("X-Forwarded-For"); forwarded != "" {
			parts := strings.Split(forwarded, ",")
			// Take the rightmost entry: a trusted proxy that appends the peer
			// address puts the real client last, even if the client supplied a
			// forged header.
			last := strings.TrimSpace(parts[len(parts)-1])
			if net.ParseIP(last) != nil {
				return last
			}
		}
	}
	return host
}

func (s *server) isHTTPS(r *http.Request) bool {
	if r.TLS != nil {
		return true
	}
	host, _, _ := net.SplitHostPort(r.RemoteAddr)
	if s.trustedProxy(net.ParseIP(host)) {
		return strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https")
	}
	return false
}

func (s *server) trustedProxy(ip net.IP) bool {
	if ip == nil {
		return false
	}
	for _, network := range s.proxies {
		if network.Contains(ip) {
			return true
		}
	}
	return false
}

func (s *server) handleAuthStatus(w http.ResponseWriter, r *http.Request) {
	response := map[string]any{
		"setup_required":   len(s.state.Users) == 0,
		"authenticated":    false,
		"passkeys_enabled": s.passkeysEnabled(),
		"server":           serverBuildInfo(),
	}
	sess := s.sessionFromRequest(r)
	if sess != nil {
		user := s.state.findUserByID(sess.userID)
		if user != nil {
			response["authenticated"] = sess.mfaVerified && !sess.pending
			response["mfa_required"] = sess.pending
			response["passkey_available"] = s.passkeyLoginAvailable(user)
			response["user"] = userView(user)
			if sess.mfaVerified && !sess.pending {
				response["csrf"] = sess.csrf
			}
		}
	}
	writeJSON(w, http.StatusOK, response)
}

func userView(user *userRecord) map[string]any {
	return map[string]any{
		"id":                       user.ID,
		"username":                 user.Username,
		"is_admin":                 user.IsAdmin,
		"disabled":                 user.Disabled,
		"must_change_password":     user.MustChangePassword,
		"totp_enabled":             user.TOTPConfirmed,
		"recovery_codes_remaining": recoveryCodesRemaining(user),
		"passkeys":                 passkeySummaries(user),
	}
}

func recoveryCodesRemaining(user *userRecord) int {
	remaining := 0
	for i := range user.RecoveryCodes {
		if user.RecoveryCodes[i].UsedAt == "" {
			remaining++
		}
	}
	return remaining
}

func readiness(user *userRecord) string {
	if user == nil || user.Disabled {
		return "auth_required"
	}
	if user.MustChangePassword {
		return "password_change_required"
	}
	if !user.TOTPConfirmed {
		return "mfa_enrollment_required"
	}
	if recoveryCodesRemaining(user) == 0 {
		return "recovery_codes_required"
	}
	return ""
}

func (s *server) handleSetup(w http.ResponseWriter, r *http.Request) {
	var request struct {
		Token    string `json:"token"`
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := decodeJSON(r, &request); err != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	if len(s.state.Users) > 0 {
		writeAPIError(w, http.StatusConflict, "setup_complete", "setup has already been completed")
		return
	}
	if s.setupHash == "" || time.Now().After(s.setupExp) ||
		sha256Hex(strings.TrimSpace(request.Token)) != s.setupHash {
		writeAPIError(w, http.StatusForbidden, "setup_token", "invalid or expired setup token")
		return
	}
	if err := validateUsername(request.Username); err != nil {
		writeAPIError(w, http.StatusBadRequest, "username", err.Error())
		return
	}
	hash, err := hashPassword(request.Password)
	if err != nil {
		writeAPIError(w, http.StatusBadRequest, "password", err.Error())
		return
	}
	user := userRecord{
		ID:           newID(),
		Username:     request.Username,
		PasswordHash: hash,
		IsAdmin:      true,
		CreatedAt:    nowISO(),
		UpdatedAt:    nowISO(),
	}
	s.state.Users = append(s.state.Users, user)
	if err := s.saveState(); err != nil {
		s.state.Users = s.state.Users[:len(s.state.Users)-1]
		writeAPIError(w, http.StatusInternalServerError, "state", err.Error())
		return
	}
	s.setupHash = ""
	sess, err := s.createSession(w, r, &s.state.Users[0], false, pendingTTL)
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, "session", err.Error())
		return
	}
	s.audit(user.Username, "setup", "user", user.ID, `{"role":"admin"}`)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":                      true,
		"mfa_enrollment_required": true,
		"user":                    userView(&s.state.Users[0]),
		"csrf":                    sess.csrf,
	})
}

func (s *server) handleLogin(w http.ResponseWriter, r *http.Request) {
	var request struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := decodeJSON(r, &request); err != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	ip := s.clientIP(r)
	ipKey := "ip:" + ip
	userKey := "user:" + strings.ToLower(strings.TrimSpace(request.Username))
	if !s.loginIP.allow(ipKey) || !s.loginUser.allow(userKey) {
		w.Header().Set("Retry-After", "900")
		writeAPIError(w, http.StatusTooManyRequests, "rate_limited", "too many login attempts; try again later")
		return
	}
	user := s.state.findUser(strings.TrimSpace(request.Username))
	hash := dummyPasswordHash()
	if user != nil {
		hash = user.PasswordHash
	}
	valid := verifyPassword(hash, request.Password)
	if user == nil || user.Disabled || !valid {
		s.loginIP.fail(ipKey)
		s.loginUser.fail(userKey)
		s.audit("anonymous", "login-failed", "user", "", `{"reason":"invalid_credentials"}`)
		writeAPIError(w, http.StatusUnauthorized, "invalid_credentials", "invalid username or password")
		return
	}
	s.loginIP.reset(ipKey)
	s.loginUser.reset(userKey)
	if user.TOTPConfirmed {
		if _, err := s.createSession(w, r, user, false, pendingTTL); err != nil {
			writeAPIError(w, http.StatusInternalServerError, "session", err.Error())
			return
		}
		s.audit(user.Username, "login-password", "user", user.ID, `{"mfa":"pending"}`)
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":                true,
			"mfa_required":      true,
			"passkey_available": s.passkeyLoginAvailable(user),
			"user":              userView(user),
		})
		return
	}
	sess, err := s.createSession(w, r, user, false, pendingTTL)
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, "session", err.Error())
		return
	}
	s.audit(user.Username, "login", "user", user.ID, `{"mfa":"enrollment_required"}`)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":                      true,
		"mfa_required":            true,
		"mfa_enrollment_required": true,
		"user":                    userView(user),
		"csrf":                    sess.csrf,
	})
}

func (s *server) handleMFA(w http.ResponseWriter, r *http.Request) {
	sess := s.sessionFromRequest(r)
	if sess == nil || !sess.pending {
		writeAPIError(w, http.StatusUnauthorized, "mfa_pending", "password login required")
		return
	}
	ipKey := "ip:" + s.clientIP(r)
	if !s.mfaIP.allow(ipKey) {
		writeAPIError(w, http.StatusTooManyRequests, "rate_limited", "too many attempts")
		return
	}
	var request struct {
		Code string `json:"code"`
	}
	if err := decodeJSON(r, &request); err != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	user := s.state.findUserByID(sess.userID)
	if user == nil || !user.TOTPConfirmed {
		writeAPIError(w, http.StatusBadRequest, "totp", "TOTP is not enrolled")
		return
	}
	step, ok := validateTOTP(user.TOTPSecret, request.Code, time.Now())
	if !ok || (!demoAllowTOTPReplay(user.Username) && step <= user.TOTPLastStep) {
		s.mfaIP.fail(ipKey)
		s.audit(user.Username, "mfa-failed", "user", user.ID, `{"method":"totp"}`)
		writeAPIError(w, http.StatusUnauthorized, "invalid_mfa", "invalid authentication code")
		return
	}
	s.mfaIP.reset(ipKey)
	user.TOTPLastStep = step
	user.touch()
	if err := s.saveState(); err != nil {
		writeAPIError(w, http.StatusInternalServerError, "state", err.Error())
		return
	}
	full, err := s.rotateSession(w, r, sess, user)
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, "session", err.Error())
		return
	}
	s.audit(user.Username, "login-mfa", "user", user.ID, `{"method":"totp"}`)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "user": userView(user), "csrf": full.csrf})
}

func (s *server) handleRecovery(w http.ResponseWriter, r *http.Request) {
	sess := s.sessionFromRequest(r)
	if sess == nil || !sess.pending {
		writeAPIError(w, http.StatusUnauthorized, "mfa_pending", "password login required")
		return
	}
	ipKey := "ip:" + s.clientIP(r)
	if !s.mfaIP.allow(ipKey) {
		writeAPIError(w, http.StatusTooManyRequests, "rate_limited", "too many attempts")
		return
	}
	var request struct {
		Code string `json:"code"`
	}
	if err := decodeJSON(r, &request); err != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	user := s.state.findUserByID(sess.userID)
	if user == nil {
		writeAPIError(w, http.StatusUnauthorized, "auth", "unknown user")
		return
	}
	code := strings.ToUpper(strings.TrimSpace(request.Code))
	matched := -1
	for i := range user.RecoveryCodes {
		if user.RecoveryCodes[i].UsedAt != "" {
			continue
		}
		if verifyRecoveryCode(user.RecoveryCodes[i].Hash, code) {
			matched = i
			break
		}
	}
	if matched < 0 {
		s.mfaIP.fail(ipKey)
		s.audit(user.Username, "recovery-failed", "user", user.ID, `{}`)
		writeAPIError(w, http.StatusUnauthorized, "invalid_recovery", "invalid recovery code")
		return
	}
	s.mfaIP.reset(ipKey)
	user.RecoveryCodes[matched].UsedAt = nowISO()
	user.touch()
	if err := s.saveState(); err != nil {
		writeAPIError(w, http.StatusInternalServerError, "state", err.Error())
		return
	}
	full, err := s.rotateSession(w, r, sess, user)
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, "session", err.Error())
		return
	}
	s.audit(user.Username, "recovery-login", "user", user.ID, `{}`)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "user": userView(user), "csrf": full.csrf})
}

func (s *server) handleLogout(w http.ResponseWriter, r *http.Request) {
	sess := s.sessionFromRequest(r)
	if sess != nil {
		s.audit(sess.username, "logout", "user", sess.userID, `{}`)
	}
	s.clearSession(w, r)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *server) handleSession(w http.ResponseWriter, r *http.Request) {
	sess := s.sessionFromRequest(r)
	if sess == nil {
		writeAPIError(w, http.StatusUnauthorized, "auth_required", "login required")
		return
	}
	user := s.state.findUserByID(sess.userID)
	if user == nil {
		writeAPIError(w, http.StatusUnauthorized, "auth_required", "login required")
		return
	}
	if !sess.mfaVerified || sess.pending {
		// A pending session is only usable for first-time MFA enrollment.
		if sess.pending && !user.TOTPConfirmed {
			writeJSON(w, http.StatusOK, map[string]any{
				"authenticated":           false,
				"mfa_required":            true,
				"mfa_enrollment_required": true,
				"user":                    userView(user),
				"csrf":                    sess.csrf,
				"server":                  serverBuildInfo(),
			})
			return
		}
		writeAPIError(w, http.StatusUnauthorized, "auth_required", "login required")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"authenticated":     true,
		"passkeys_enabled":  s.passkeysEnabled(),
		"passkey_available": s.passkeyLoginAvailable(user),
		"user":              userView(user),
		"csrf":              sess.csrf,
		"server":            serverBuildInfo(),
	})
}

func (s *server) handlePassword(w http.ResponseWriter, r *http.Request) {
	sess := s.sessionFromRequest(r)
	user := s.state.findUserByID(sess.userID)
	if user == nil {
		writeAPIError(w, http.StatusUnauthorized, "auth_required", "login required")
		return
	}
	if demoBlockCredentialChange(w, user) {
		return
	}
	var request struct {
		Current string `json:"current"`
		New     string `json:"new"`
	}
	if err := decodeJSON(r, &request); err != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	if !s.verifyCurrentPassword(w, r, user, request.Current) {
		return
	}
	if request.New == request.Current {
		writeAPIError(w, http.StatusBadRequest, "password", "new password must differ from the current password")
		return
	}
	hash, err := hashPassword(request.New)
	if err != nil {
		writeAPIError(w, http.StatusBadRequest, "password", err.Error())
		return
	}
	user.PasswordHash = hash
	user.MustChangePassword = false
	user.touch()
	if err := s.saveState(); err != nil {
		writeAPIError(w, http.StatusInternalServerError, "state", err.Error())
		return
	}
	s.revokeOtherUserSessions(user.ID, sess.tokenHash)
	s.audit(user.Username, "password-change", "user", user.ID, `{}`)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *server) handleTOTPSetup(w http.ResponseWriter, r *http.Request) {
	sess := s.sessionFromRequest(r)
	user := s.userForSession(sess)
	if user == nil {
		writeAPIError(w, http.StatusUnauthorized, "auth_required", "login required")
		return
	}
	if demoBlockCredentialChange(w, user) {
		return
	}
	var request struct {
		Current string `json:"current"`
	}
	if err := decodeJSON(r, &request); err != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	if !s.verifyCurrentPassword(w, r, user, request.Current) {
		return
	}
	secret, err := generateTOTPSecret()
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, "totp", err.Error())
		return
	}
	user.TOTPSecret = secret
	user.TOTPConfirmed = false
	user.TOTPLastStep = 0
	user.touch()
	if err := s.saveState(); err != nil {
		writeAPIError(w, http.StatusInternalServerError, "state", err.Error())
		return
	}
	uri := totpURI("cmdb-lite", user.Username, secret)
	response := map[string]any{
		"ok":     true,
		"secret": secret,
		"uri":    uri,
	}
	if qr, qrErr := totpQRCodeDataURL(uri); qrErr == nil {
		response["qr"] = qr
	} else {
		log.Printf("totp qr: %v", qrErr)
	}
	writeJSON(w, http.StatusOK, response)
}

func (s *server) handleTOTPConfirm(w http.ResponseWriter, r *http.Request) {
	sess := s.sessionFromRequest(r)
	user := s.state.findUserByID(sess.userID)
	if user == nil {
		writeAPIError(w, http.StatusUnauthorized, "auth_required", "login required")
		return
	}
	if demoBlockCredentialChange(w, user) {
		return
	}
	if user.TOTPSecret == "" {
		writeAPIError(w, http.StatusBadRequest, "totp", "TOTP setup has not started")
		return
	}
	var request struct {
		Code string `json:"code"`
	}
	if err := decodeJSON(r, &request); err != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	step, ok := validateTOTP(user.TOTPSecret, request.Code, time.Now())
	if !ok || step <= user.TOTPLastStep {
		writeAPIError(w, http.StatusUnauthorized, "invalid_totp", "invalid authentication code")
		return
	}
	user.TOTPConfirmed = true
	user.TOTPLastStep = step
	user.touch()
	if err := s.saveState(); err != nil {
		writeAPIError(w, http.StatusInternalServerError, "state", err.Error())
		return
	}
	s.audit(user.Username, "totp-enroll", "user", user.ID, `{}`)
	// Enrollment upgrades the short-lived setup session to a full session.
	// Revoke every old session so a password-only session cannot survive MFA
	// enrollment.
	s.revokeUserSessions(user.ID)
	newSess, err := s.createSession(w, r, user, true, s.absolute)
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, "session", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "csrf": newSess.csrf})
}

func (s *server) handleRecoveryGenerate(w http.ResponseWriter, r *http.Request) {
	sess := s.sessionFromRequest(r)
	user := s.userForSession(sess)
	if user == nil {
		writeAPIError(w, http.StatusUnauthorized, "auth_required", "login required")
		return
	}
	if demoBlockCredentialChange(w, user) {
		return
	}
	var request struct {
		Current string `json:"current"`
	}
	if err := decodeJSON(r, &request); err != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	if !s.verifyCurrentPassword(w, r, user, request.Current) {
		return
	}
	plain, hashed, err := generateRecoveryCodes()
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, "recovery", err.Error())
		return
	}
	user.RecoveryCodes = hashed
	user.touch()
	if err := s.saveState(); err != nil {
		writeAPIError(w, http.StatusInternalServerError, "state", err.Error())
		return
	}
	s.audit(user.Username, "recovery-generate", "user", user.ID, `{}`)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "codes": plain})
}

func (s *server) handleListUsers(w http.ResponseWriter, r *http.Request) {
	users := make([]map[string]any, 0, len(s.state.Users))
	for i := range s.state.Users {
		users = append(users, userView(&s.state.Users[i]))
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "users": users})
}

func (s *server) handleCreateUser(w http.ResponseWriter, r *http.Request) {
	var request struct {
		Username string `json:"username"`
		Password string `json:"password"`
		IsAdmin  bool   `json:"is_admin"`
	}
	if err := decodeJSON(r, &request); err != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	if err := validateUsername(request.Username); err != nil {
		writeAPIError(w, http.StatusBadRequest, "username", err.Error())
		return
	}
	if s.state.findUser(request.Username) != nil {
		writeAPIError(w, http.StatusConflict, "username", "username already exists")
		return
	}
	hash, err := hashPassword(request.Password)
	if err != nil {
		writeAPIError(w, http.StatusBadRequest, "password", err.Error())
		return
	}
	user := userRecord{
		ID:                 newID(),
		Username:           request.Username,
		PasswordHash:       hash,
		IsAdmin:            request.IsAdmin,
		MustChangePassword: true,
		CreatedAt:          nowISO(),
		UpdatedAt:          nowISO(),
	}
	s.state.Users = append(s.state.Users, user)
	if err := s.saveState(); err != nil {
		s.state.Users = s.state.Users[:len(s.state.Users)-1]
		writeAPIError(w, http.StatusInternalServerError, "state", err.Error())
		return
	}
	actor := s.fullSession(r)
	actorName := "system"
	if actor != nil {
		actorName = actor.username
	}
	s.audit(actorName, "user-create", "user", user.ID, `{"username":"`+user.Username+`"}`)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "user": userView(&s.state.Users[len(s.state.Users)-1])})
}

func (s *server) handleDeleteUser(w http.ResponseWriter, r *http.Request) {
	actor := s.fullSession(r)
	id := r.PathValue("id")
	user := s.state.findUserByID(id)
	if user == nil {
		writeAPIError(w, http.StatusNotFound, "not_found", "user not found")
		return
	}
	if demoBlockCredentialChange(w, user) {
		return
	}
	if actor != nil && actor.userID == user.ID {
		writeAPIError(w, http.StatusConflict, "self_delete", "cannot delete the signed-in account")
		return
	}
	if user.IsAdmin && !user.Disabled && s.adminCount() <= 1 {
		writeAPIError(w, http.StatusConflict, "last_admin", "cannot delete the last administrator")
		return
	}
	oldUsers := s.state.Users
	index := -1
	for i := range oldUsers {
		if oldUsers[i].ID == id {
			index = i
			break
		}
	}
	if index < 0 {
		writeAPIError(w, http.StatusNotFound, "not_found", "user not found")
		return
	}
	nextUsers := make([]userRecord, 0, len(oldUsers)-1)
	nextUsers = append(nextUsers, oldUsers[:index]...)
	nextUsers = append(nextUsers, oldUsers[index+1:]...)
	s.state.Users = nextUsers
	if err := s.saveState(); err != nil {
		s.state.Users = oldUsers
		writeAPIError(w, http.StatusInternalServerError, "state", err.Error())
		return
	}
	s.revokeUserSessions(user.ID)
	actorName := "system"
	if actor != nil {
		actorName = actor.username
	}
	s.audit(actorName, "user-delete", "user", user.ID, `{"username":"`+user.Username+`"}`)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *server) handleDisableUser(w http.ResponseWriter, r *http.Request) {
	s.setUserDisabled(w, r, true)
}

func (s *server) handleEnableUser(w http.ResponseWriter, r *http.Request) {
	s.setUserDisabled(w, r, false)
}

func (s *server) setUserDisabled(w http.ResponseWriter, r *http.Request, disabled bool) {
	actor := s.fullSession(r)
	id := r.PathValue("id")
	user := s.state.findUserByID(id)
	if user == nil {
		writeAPIError(w, http.StatusNotFound, "not_found", "user not found")
		return
	}
	if demoBlockCredentialChange(w, user) {
		return
	}
	if user.IsAdmin && disabled && s.adminCount() <= 1 {
		writeAPIError(w, http.StatusConflict, "last_admin", "cannot disable the last admin")
		return
	}
	user.Disabled = disabled
	user.touch()
	if err := s.saveState(); err != nil {
		writeAPIError(w, http.StatusInternalServerError, "state", err.Error())
		return
	}
	if disabled {
		s.revokeUserSessions(user.ID)
	}
	action := "user-enable"
	if disabled {
		action = "user-disable"
	}
	actorName := "system"
	if actor != nil {
		actorName = actor.username
	}
	s.audit(actorName, action, "user", user.ID, `{"username":"`+user.Username+`"}`)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "user": userView(user)})
}

func (s *server) handleResetPassword(w http.ResponseWriter, r *http.Request) {
	actor := s.fullSession(r)
	id := r.PathValue("id")
	user := s.state.findUserByID(id)
	if user == nil {
		writeAPIError(w, http.StatusNotFound, "not_found", "user not found")
		return
	}
	if demoBlockCredentialChange(w, user) {
		return
	}
	suffix, err := randomHex(8)
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, "password", err.Error())
		return
	}
	temp := "cmdb-" + suffix
	hash, err := hashPassword(temp)
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, "password", err.Error())
		return
	}
	user.PasswordHash = hash
	user.MustChangePassword = true
	user.touch()
	if err := s.saveState(); err != nil {
		writeAPIError(w, http.StatusInternalServerError, "state", err.Error())
		return
	}
	s.revokeUserSessions(user.ID)
	actorName := "system"
	if actor != nil {
		actorName = actor.username
	}
	s.audit(actorName, "admin-reset-password", "user", user.ID, `{"username":"`+user.Username+`"}`)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "password": temp})
}

func resetUserMFAAndPassword(user *userRecord) (string, error) {
	// Losing an MFA device is a full credential-recovery event: rotate the
	// password as well. Otherwise an attacker who knows the old password could
	// log into the password-only window and enroll their own authenticator.
	suffix, err := randomHex(8)
	if err != nil {
		return "", err
	}
	temp := "cmdb-" + suffix
	hash, err := hashPassword(temp)
	if err != nil {
		return "", err
	}
	user.PasswordHash = hash
	user.MustChangePassword = true
	user.TOTPSecret = ""
	user.TOTPConfirmed = false
	user.TOTPLastStep = 0
	user.RecoveryCodes = nil
	user.Passkeys = nil
	user.touch()
	return temp, nil
}

func (s *server) handleResetMFA(w http.ResponseWriter, r *http.Request) {
	actor := s.fullSession(r)
	id := r.PathValue("id")
	user := s.state.findUserByID(id)
	if user == nil {
		writeAPIError(w, http.StatusNotFound, "not_found", "user not found")
		return
	}
	if demoBlockCredentialChange(w, user) {
		return
	}
	temp, err := resetUserMFAAndPassword(user)
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, "password", err.Error())
		return
	}
	if err := s.saveState(); err != nil {
		writeAPIError(w, http.StatusInternalServerError, "state", err.Error())
		return
	}
	s.revokeUserSessions(user.ID)
	actorName := "system"
	if actor != nil {
		actorName = actor.username
	}
	s.audit(actorName, "admin-reset-mfa", "user", user.ID, `{"username":"`+user.Username+`"}`)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "password": temp})
}

func (s *server) adminCount() int {
	count := 0
	for i := range s.state.Users {
		if s.state.Users[i].IsAdmin && !s.state.Users[i].Disabled {
			count++
		}
	}
	return count
}

// serverRPCAllowed is an allowlist. New C API methods are not exposed in server
// mode until they are reviewed and added here.
var serverRPCAllowed = map[string]bool{
	"prefs.get":                true,
	"prefs.set":                true,
	"security.info":            true,
	"audit.list":               true,
	"audit.verify":             true,
	"agents.apps_search":       true,
	"agents.delete":            true,
	"agents.fill_ci":           true,
	"agents.get":               true,
	"agents.history":           true,
	"agents.link_ci":           true,
	"agents.list":              true,
	"agents.prune":             true,
	"agents.revoke":            true,
	"agents.token_clear":       true,
	"agents.token_create":      true,
	"agents.token_list":        true,
	"agents.token_revoke":      true,
	"categories.create":        true,
	"categories.delete":        true,
	"categories.list":          true,
	"categories.update":        true,
	"cve.advisory_get":         true,
	"cve.assessments_list":     true,
	"cve.history_capture":      true,
	"cve.history_list":         true,
	"cve.import_vex":           true,
	"sbom.import":              true,
	"containers.list":          true,
	"containers.events":        true,
	"containers.link_ci":       true,
	"artifacts.list":           true,
	"artifacts.events":         true,
	"cve.match_events":         true,
	"cve.match_groups":         true,
	"cve.match_set_status":     true,
	"cve.matches_list":         true,
	"cve.matches_summary":      true,
	"cve.set_cve_status":       true,
	"cve.sources_list":         true,
	"cis.create":               true,
	"cis.delete":               true,
	"cis.get":                  true,
	"cis.list":                 true,
	"cis.update":               true,
	"diagrams.delete":          true,
	"diagrams.get":             true,
	"diagrams.list":            true,
	"diagrams.save":            true,
	"graph.dependencies":       true,
	"import.commit":            true,
	"import.preview":           true,
	"ipam.address_create":      true,
	"ipam.address_delete":      true,
	"ipam.address_update":      true,
	"ipam.addresses_for_ci":    true,
	"ipam.addresses_list":      true,
	"ipam.subnet_create":       true,
	"ipam.subnet_delete":       true,
	"ipam.subnet_update":       true,
	"ipam.subnets_list":        true,
	"relationships.create":     true,
	"relationships.delete":     true,
	"relationships.list":       true,
	"relationships.set_impact": true,
	"relationships.types":      true,
	"scan.cancel":              true,
	"scan.discard":             true,
	"scan.import":              true,
	"scan.job":                 true,
	"scan.jobs":                true,
	"scan.start":               true,
	"scan.status":              true,
	"types.create":             true,
	"types.delete":             true,
	"types.field_add":          true,
	"types.field_delete":       true,
	"types.field_update":       true,
	"types.get":                true,
	"types.list":               true,
	"types.update":             true,
}

var serverAdminRPC = map[string]bool{
	"agents.delete":       true,
	"agents.prune":        true,
	"agents.revoke":       true,
	"agents.token_clear":  true,
	"agents.token_create": true,
	"agents.token_list":   true,
	"agents.token_revoke": true,
}

func (s *server) handleRPC(w http.ResponseWriter, r *http.Request) {
	sess := s.sessionFromRequest(r)
	if sess == nil {
		writeAPIError(w, http.StatusUnauthorized, "auth_required", "login required")
		return
	}
	var request struct {
		Method string         `json:"method"`
		Params map[string]any `json:"params"`
	}
	if err := decodeJSONLimit(r, &request, 64<<20); err != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	if request.Params == nil {
		request.Params = map[string]any{}
	}
	if request.Method == "cve.sync_now" || request.Method == "cve.sync_state" {
		if request.Method == "cve.sync_now" && !sess.isAdmin {
			writeAPIError(w, http.StatusForbidden, "admin_required", "admin required")
			return
		}
		if s.cveSync == nil {
			writeJSON(w, http.StatusOK, map[string]any{
				"ok": true,
				"result": map[string]any{
					"enabled":        false,
					"running":        false,
					"interval_hours": 0,
					"started":        false,
				},
			})
			return
		}
		if request.Method == "cve.sync_now" {
			started := s.cveSync.Trigger()
			writeJSON(w, http.StatusOK, map[string]any{
				"ok": true,
				"result": map[string]any{
					"enabled":        true,
					"running":        s.cveSync.Running(),
					"interval_hours": int(s.cveSync.interval / time.Hour),
					"started":        started,
				},
			})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"ok": true,
			"result": map[string]any{
				"enabled":        true,
				"running":        s.cveSync.Running(),
				"interval_hours": int(s.cveSync.interval / time.Hour),
			},
		})
		return
	}
	if !serverRPCAllowed[request.Method] {
		writeAPIError(w, http.StatusForbidden, "forbidden", "method is not available in server mode")
		return
	}
	if serverAdminRPC[request.Method] && !sess.isAdmin {
		writeAPIError(w, http.StatusForbidden, "admin_required", "admin required")
		return
	}
	raw, err := s.rpc.call(request.Method, request.Params, sess.username)
	if err != nil {
		writeAPIError(w, http.StatusBadGateway, "rpc", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":     true,
		"result": json.RawMessage(raw),
	})
}

func newID() string {
	raw := make([]byte, 16)
	_, _ = rand.Read(raw)
	raw[6] = (raw[6] & 0x0f) | 0x40
	raw[8] = (raw[8] & 0x3f) | 0x80
	return fmt.Sprintf("%s-%s-%s-%s-%s",
		hex.EncodeToString(raw[0:4]),
		hex.EncodeToString(raw[4:6]),
		hex.EncodeToString(raw[6:8]),
		hex.EncodeToString(raw[8:10]),
		hex.EncodeToString(raw[10:16]))
}

var dummyHash = func() string {
	hash, _ := hashPassword("cmdb-lite-dummy-password-never-used")
	return hash
}()

func dummyPasswordHash() string { return dummyHash }
