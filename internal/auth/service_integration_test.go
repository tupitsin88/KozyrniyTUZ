package auth

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/tupitsin88/KozyrniyTUZ/internal/config"
	"github.com/tupitsin88/KozyrniyTUZ/internal/database"
)

func TestPostgresAuthenticationLifecycle(t *testing.T) {
	baseURL := os.Getenv("AUTH_TEST_DATABASE_URL")
	if baseURL == "" {
		t.Skip("AUTH_TEST_DATABASE_URL is not set")
	}

	adminDB, err := sql.Open("pgx", baseURL)
	if err != nil {
		t.Fatal(err)
	}
	defer adminDB.Close()
	schema := fmt.Sprintf("auth_test_%d", time.Now().UnixNano())
	if _, err := adminDB.Exec("CREATE SCHEMA " + schema); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = adminDB.Exec("DROP SCHEMA " + schema + " CASCADE")
	})
	parsedURL, err := url.Parse(baseURL)
	if err != nil {
		t.Fatal(err)
	}
	query := parsedURL.Query()
	query.Set("search_path", schema)
	parsedURL.RawQuery = query.Encode()

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	db, err := database.Open(ctx, parsedURL.String(), database.PoolConfig{
		MaxOpenConns: 5, MaxIdleConns: 2, ConnMaxLifetime: time.Minute, ConnMaxIdleTime: time.Minute,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	settings := config.Config{
		TrustedOrigin: "http://localhost:8080", SessionIdle: 30 * time.Minute, SessionAbsolute: 12 * time.Hour,
		ArgonMemory: 19 * 1024, ArgonIterations: 2, ArgonParallelism: 1,
	}
	service, err := NewService(db, settings)
	if err != nil {
		t.Fatal(err)
	}
	if err := service.Bootstrap(ctx, "", ""); err == nil {
		t.Fatal("bootstrap without credentials succeeded on an empty database")
	}
	if err := service.Bootstrap(ctx, "Root.Admin", "bootstrap secret with enough length"); err != nil {
		t.Fatal(err)
	}
	if err := service.Bootstrap(ctx, "ignored", "ignored password long enough"); err != nil {
		t.Fatal(err)
	}
	var superCount int
	var rootVerifier string
	if err := db.QueryRowContext(ctx, "SELECT count(*), min(password_verifier) FROM users WHERE global_role = 'SuperUser'").Scan(&superCount, &rootVerifier); err != nil {
		t.Fatal(err)
	}
	if superCount != 1 || rootVerifier == "bootstrap secret with enough length" {
		t.Fatalf("bootstrap state is unsafe: count=%d verifier=%q", superCount, rootVerifier)
	}

	login := fmt.Sprintf("user%d", time.Now().UnixNano())
	password := "correct horse battery staple"
	userID, raw, csrf, err := service.Register(ctx, login, password, "")
	if err != nil {
		t.Fatal(err)
	}
	var role, verifier string
	if err := db.QueryRowContext(ctx, "SELECT global_role, password_verifier FROM users WHERE id = $1", userID).Scan(&role, &verifier); err != nil {
		t.Fatal(err)
	}
	if role != "User" || verifier == password || !strings.HasPrefix(verifier, "v=1$argon2id$") {
		t.Fatalf("registration created unsafe account state: role=%q verifier=%q", role, verifier)
	}
	initialHash := sha256.Sum256(raw)
	var storedTokenHash []byte
	if err := db.QueryRowContext(ctx, "SELECT token_hash FROM user_sessions WHERE user_id = $1 ORDER BY created_at DESC LIMIT 1", userID).Scan(&storedTokenHash); err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(storedTokenHash, raw) || !bytes.Equal(storedTokenHash, initialHash[:]) {
		t.Fatal("database did not retain only the SHA-256 session token fingerprint")
	}
	if _, _, _, err := service.Register(ctx, login, password, ""); !errors.Is(err, ErrLoginExists) {
		t.Fatalf("duplicate login error = %v, want ErrLoginExists", err)
	}

	oldToken := base64Token(raw)
	if _, _, _, err := service.Login(ctx, login, "wrong password value", ""); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("wrong password error = %v", err)
	}
	if _, _, _, err := service.Login(ctx, login+"missing", password, ""); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("unknown login error = %v", err)
	}
	_, rotatedRaw, rotatedCSRF, err := service.Login(ctx, strings.ToUpper(login), password, oldToken)
	if err != nil {
		t.Fatal(err)
	}
	if oldToken == base64Token(rotatedRaw) || string(csrf) == string(rotatedCSRF) {
		t.Fatal("login reused a session token or CSRF token")
	}
	if _, err := service.Authenticate(ctx, oldToken); !errors.Is(err, ErrSessionInvalid) {
		t.Fatalf("replaced session remained valid: %v", err)
	}
	principal, err := service.Authenticate(ctx, base64Token(rotatedRaw))
	if err != nil {
		t.Fatal(err)
	}
	if principal.UserID != userID || principal.Role != "User" || string(principal.CSRF) != string(rotatedCSRF) {
		t.Fatalf("authenticated principal = %#v", principal)
	}
	if err := service.Touch(ctx, principal); err != nil {
		t.Fatal(err)
	}
	if err := service.Revoke(ctx, principal); err != nil {
		t.Fatal(err)
	}
	if _, err := service.Authenticate(ctx, base64Token(rotatedRaw)); !errors.Is(err, ErrSessionInvalid) {
		t.Fatalf("revoked session remained valid: %v", err)
	}

	legacyVerifier, err := hashPassword(password, argonParameters{memory: 19 * 1024, iterations: 2, parallel: 1})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, "UPDATE users SET password_verifier = $1 WHERE id = $2", legacyVerifier, userID); err != nil {
		t.Fatal(err)
	}
	upgradingSettings := settings
	upgradingSettings.ArgonParallelism = 2
	upgradingService, err := NewService(db, upgradingSettings)
	if err != nil {
		t.Fatal(err)
	}
	_, upgradedRaw, _, err := upgradingService.Login(ctx, login, password, "")
	if err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRowContext(ctx, "SELECT password_verifier FROM users WHERE id = $1", userID).Scan(&verifier); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(verifier, "v=1$argon2id$m=19456,t=2,p=2$") {
		t.Fatalf("successful login did not upgrade Argon2id parameters: %q", verifier)
	}
	if _, err := upgradingService.Authenticate(ctx, base64Token(upgradedRaw)); err != nil {
		t.Fatalf("upgraded login session is not valid: %v", err)
	}

	_, idleRaw, _, err := upgradingService.Login(ctx, login, password, "")
	if err != nil {
		t.Fatal(err)
	}
	idleHash := sha256.Sum256(idleRaw)
	if _, err := db.ExecContext(ctx, `
		UPDATE user_sessions
		SET created_at = now() - interval '32 minutes',
		    last_seen_at = now() - interval '31 minutes'
		WHERE token_hash = $1`, idleHash[:]); err != nil {
		t.Fatal(err)
	}
	if _, err := upgradingService.Authenticate(ctx, base64Token(idleRaw)); !errors.Is(err, ErrSessionInvalid) {
		t.Fatalf("idle-expired session remained valid: %v", err)
	}

	_, absoluteRaw, _, err := upgradingService.Login(ctx, login, password, "")
	if err != nil {
		t.Fatal(err)
	}
	absoluteHash := sha256.Sum256(absoluteRaw)
	if _, err := db.ExecContext(ctx, `
		UPDATE user_sessions
		SET created_at = now() - interval '13 hours',
		    last_seen_at = now() - interval '12 hours 59 minutes 59 seconds',
		    expires_at = now() - interval '1 hour'
		WHERE token_hash = $1`, absoluteHash[:]); err != nil {
		t.Fatal(err)
	}
	if _, err := upgradingService.Authenticate(ctx, base64Token(absoluteRaw)); !errors.Is(err, ErrSessionInvalid) {
		t.Fatalf("absolute-expired session remained valid: %v", err)
	}

	cleanupNow := time.Now().UTC()
	cleanupCandidates := []struct {
		name      string
		created   time.Time
		lastSeen  time.Time
		expires   time.Time
		revokedAt *time.Time
		remove    bool
	}{
		{name: "revoked-old", created: cleanupNow.Add(-40 * 24 * time.Hour), lastSeen: cleanupNow.Add(-39*24*time.Hour - time.Second), expires: cleanupNow.Add(-39 * 24 * time.Hour), revokedAt: timePointer(cleanupNow.Add(-38 * 24 * time.Hour)), remove: true},
		{name: "absolute-old", created: cleanupNow.Add(-40 * 24 * time.Hour), lastSeen: cleanupNow.Add(-39 * 24 * time.Hour), expires: cleanupNow.Add(-31 * 24 * time.Hour), remove: true},
		{name: "idle-old", created: cleanupNow.Add(-40 * 24 * time.Hour), lastSeen: cleanupNow.Add(-31*24*time.Hour - time.Hour), expires: cleanupNow.Add(time.Hour), remove: true},
		{name: "recent-revoked", created: cleanupNow.Add(-48 * time.Hour), lastSeen: cleanupNow.Add(-24 * time.Hour), expires: cleanupNow.Add(12 * time.Hour), revokedAt: timePointer(cleanupNow.Add(-12 * time.Hour))},
		{name: "active", created: cleanupNow.Add(-time.Hour), lastSeen: cleanupNow, expires: cleanupNow.Add(12 * time.Hour)},
	}
	cleanupHashes := make(map[string][32]byte, len(cleanupCandidates))
	cleanupCSRF := make([]byte, 32)
	for _, candidate := range cleanupCandidates {
		hash := sha256.Sum256([]byte("cleanup-session-" + candidate.name))
		cleanupHashes[candidate.name] = hash
		if _, err := db.ExecContext(ctx, `
			INSERT INTO user_sessions (token_hash, csrf_token, user_id, created_at, last_seen_at, expires_at, revoked_at)
			VALUES ($1, $2, $3, $4, $5, $6, $7)`, hash[:], cleanupCSRF, userID,
			candidate.created, candidate.lastSeen, candidate.expires, candidate.revokedAt); err != nil {
			t.Fatalf("insert %s cleanup fixture: %v", candidate.name, err)
		}
	}
	deleted, err := upgradingService.CleanupExpiredSessions(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if deleted != 3 {
		t.Fatalf("deleted session count = %d, want 3", deleted)
	}
	for _, candidate := range cleanupCandidates {
		var exists bool
		hash := cleanupHashes[candidate.name]
		if err := db.QueryRowContext(ctx, "SELECT EXISTS (SELECT 1 FROM user_sessions WHERE token_hash = $1)", hash[:]).Scan(&exists); err != nil {
			t.Fatal(err)
		}
		if exists == candidate.remove {
			t.Errorf("session %q exists = %t, remove = %t", candidate.name, exists, candidate.remove)
		}
	}

	t.Run("SR-10 HTTP responses and server logs omit plaintext passwords", func(t *testing.T) {
		verifyPasswordDoesNotReachOutputs(t, ctx, db, service, settings)
	})
}

func verifyPasswordDoesNotReachOutputs(t *testing.T, ctx context.Context, db *sql.DB, service *Service, settings config.Config) {
	t.Helper()
	const login = "auth_http_evidence"
	const password = "sample password for HTTP evidence"
	const wrongPassword = "different password for HTTP evidence"
	var applicationLog, httpLog bytes.Buffer
	previousLog := log.Writer()
	log.SetOutput(&applicationLog)
	defer log.SetOutput(previousLog)

	checkRedacted := func(output []byte, destination string) {
		t.Helper()
		for _, value := range []string{password, wrongPassword} {
			if bytes.Contains(output, []byte(value)) {
				t.Errorf("%s contains a plaintext test password", destination)
			}
		}
	}
	postCredentials := func(server *httptest.Server, path, inputPassword string, wantStatus int) {
		t.Helper()
		body, err := json.Marshal(credentials{Login: login, Password: inputPassword})
		if err != nil {
			t.Fatal(err)
		}
		request, err := http.NewRequestWithContext(ctx, http.MethodPost, server.URL+path, bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set("Origin", settings.TrustedOrigin)
		response, err := server.Client().Do(request)
		if err != nil {
			t.Fatalf("%s: HTTP request failed: %v", path, err)
		}
		defer response.Body.Close()
		rawResponse, err := httputil.DumpResponse(response, true)
		if err != nil {
			t.Fatal(err)
		}
		checkRedacted(rawResponse, path+" response")
		if response.StatusCode != wantStatus {
			t.Fatalf("%s response = %d, want %d", path, response.StatusCode, wantStatus)
		}
	}
	startServer := func(service *Service) *httptest.Server {
		t.Helper()
		server := httptest.NewUnstartedServer(NewHTTPHandler(service))
		server.Config.ErrorLog = log.New(&httpLog, "", 0)
		server.Start()
		t.Cleanup(server.Close)
		return server
	}

	server := startServer(service)
	postCredentials(server, "/api/register", password, http.StatusCreated)
	postCredentials(server, "/api/login", password, http.StatusOK)
	postCredentials(server, "/api/login", wrongPassword, http.StatusUnauthorized)

	var stored string
	if err := db.QueryRowContext(ctx, "SELECT password_verifier FROM users WHERE login = $1", login).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	checkRedacted([]byte(stored), "stored password verifier")
	if !strings.HasPrefix(stored, "v=1$argon2id$") {
		t.Fatal("database did not store a versioned Argon2id verifier")
	}

	closedDB, err := sql.Open("pgx", "")
	if err != nil {
		t.Fatal(err)
	}
	if err := closedDB.Close(); err != nil {
		t.Fatal(err)
	}
	unavailableService, err := NewService(closedDB, settings)
	if err != nil {
		t.Fatal(err)
	}
	unavailableServer := startServer(unavailableService)
	postCredentials(unavailableServer, "/api/login", password, http.StatusInternalServerError)
	server.Close()
	unavailableServer.Close()

	checkRedacted(applicationLog.Bytes(), "application log")
	checkRedacted(httpLog.Bytes(), "HTTP error log")
	if !t.Failed() {
		t.Log("SR-10: registration 201, login 200, rejected login 401 and database error 500; neither HTTP responses nor server logs contained the test passwords; PostgreSQL stored an Argon2id verifier")
	}
}

func timePointer(value time.Time) *time.Time { return &value }

func base64Token(raw []byte) string {
	return base64.RawURLEncoding.EncodeToString(raw)
}
