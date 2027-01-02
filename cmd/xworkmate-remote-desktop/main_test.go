package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ai-workspace-lab/xworkmate-remote-desktop/server/desktop"
	"golang.org/x/net/websocket"
)

func TestParseFlagsAndEnvDefaults(t *testing.T) {
	cfg, printVer, err := parseFlagsAndEnv([]string{})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if printVer {
		t.Fatal("expected printVer=false")
	}
	if cfg.ListenAddr != "127.0.0.1:8090" {
		t.Errorf("expected default listen addr 127.0.0.1:8090, got %s", cfg.ListenAddr)
	}
	if cfg.Display != ":1" {
		t.Errorf("expected default display :1, got %s", cfg.Display)
	}
	if cfg.Width != 1280 || cfg.Height != 720 || cfg.FPS != 30 {
		t.Errorf("expected default capture 1280x720@30, got %dx%d@%d", cfg.Width, cfg.Height, cfg.FPS)
	}
	if cfg.UseGPU {
		t.Error("expected default UseGPU=false (software x264enc)")
	}
	if cfg.CaptureTool != "gstreamer" {
		t.Errorf("expected default capture-tool gstreamer, got %s", cfg.CaptureTool)
	}
}

func TestParseFlagsAndEnvSecurityCheck(t *testing.T) {
	// Refuse non-loopback bind without token
	_, _, err := parseFlagsAndEnv([]string{"--listen=0.0.0.0:8090"})
	if err == nil {
		t.Fatal("expected error when binding non-loopback without token, got nil")
	}

	// Allowed non-loopback with token
	cfg, _, err := parseFlagsAndEnv([]string{"--listen=0.0.0.0:8090", "--token=secret-token"})
	if err != nil {
		t.Fatalf("unexpected error with token: %v", err)
	}
	if cfg.Token != "secret-token" {
		t.Errorf("expected token secret-token, got %s", cfg.Token)
	}
}

func TestParseFlagsAndEnvTokenFile(t *testing.T) {
	tmpFile, err := os.CreateTemp("", "token-*")
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(tmpFile.Name())

	_, _ = tmpFile.WriteString("file-secret-123\n")
	_ = tmpFile.Close()

	cfg, _, err := parseFlagsAndEnv([]string{"--token-file=" + tmpFile.Name()})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.Token != "file-secret-123" {
		t.Errorf("expected file-secret-123, got %s", cfg.Token)
	}
}

func TestHealthzEndpoint(t *testing.T) {
	srv := NewServer(Config{Token: "test"})
	mux := srv.setupRoutes()

	req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	rr := httptest.NewRecorder()
	mux.ServeHTTP(rr, req)

	if rr.Code != http.StatusOK {
		t.Errorf("expected 200, got %d", rr.Code)
	}
	if rr.Body.String() != "ok\n" {
		t.Errorf("expected ok\\n, got %q", rr.Body.String())
	}
}

func TestAuthMiddleware(t *testing.T) {
	srv := NewServer(Config{Token: "secret123"})
	mux := srv.setupRoutes()

	// Missing token on protected endpoint
	req := httptest.NewRequest(http.MethodPost, "/api/session", strings.NewReader(`{"sdp":"test"}`))
	rr := httptest.NewRecorder()
	mux.ServeHTTP(rr, req)
	if rr.Code != http.StatusUnauthorized {
		t.Errorf("expected 401 Unauthorized, got %d", rr.Code)
	}

	// Invalid token in header
	req = httptest.NewRequest(http.MethodPost, "/api/session", strings.NewReader(`{"sdp":"test"}`))
	req.Header.Set("Authorization", "Bearer wrong")
	rr = httptest.NewRecorder()
	mux.ServeHTTP(rr, req)
	if rr.Code != http.StatusUnauthorized {
		t.Errorf("expected 401 Unauthorized for invalid token, got %d", rr.Code)
	}

	// Invalid token in body
	req = httptest.NewRequest(http.MethodPost, "/api/session", strings.NewReader(`{"sdp":"test","token":"wrong"}`))
	rr = httptest.NewRecorder()
	mux.ServeHTTP(rr, req)
	if rr.Code != http.StatusUnauthorized {
		t.Errorf("expected 401 Unauthorized for invalid body token, got %d", rr.Code)
	}
}

func TestParseFlagsAndEnvAccountsConfig(t *testing.T) {
	cfg, _, err := parseFlagsAndEnv([]string{
		"--listen=0.0.0.0:8090",
		"--accounts-url=https://accounts.svc.plus/",
		"--login-url=https://console.svc.plus/login",
		"--allowed-emails=Admin@svc.plus, ops@svc.plus",
		"--allowed-roles=Admin, Operator",
		"--auth-cache-ttl=45s",
	})
	if err != nil {
		t.Fatalf("expected accounts-url to satisfy non-loopback check, got: %v", err)
	}
	if cfg.AccountsURL != "https://accounts.svc.plus" {
		t.Errorf("expected trimmed accounts URL, got %q", cfg.AccountsURL)
	}
	if cfg.LoginURL != "https://console.svc.plus/login" {
		t.Errorf("expected login URL, got %q", cfg.LoginURL)
	}
	if len(cfg.AllowedEmails) != 2 || cfg.AllowedEmails[0] != "admin@svc.plus" || cfg.AllowedEmails[1] != "ops@svc.plus" {
		t.Errorf("unexpected allowed emails: %#v", cfg.AllowedEmails)
	}
	if len(cfg.AllowedRoles) != 2 || cfg.AllowedRoles[0] != "admin" || cfg.AllowedRoles[1] != "operator" {
		t.Errorf("unexpected allowed roles: %#v", cfg.AllowedRoles)
	}
	if cfg.AuthCacheTTL != 45*time.Second {
		t.Errorf("expected 45s cache TTL, got %v", cfg.AuthCacheTTL)
	}

	if _, _, err := parseFlagsAndEnv([]string{"--accounts-url=not-a-url"}); err == nil {
		t.Fatal("expected error for invalid accounts-url, got nil")
	}
}

func TestAccountsSessionAuthAndCache(t *testing.T) {
	var sessionCalls atomic.Int32
	mockAccounts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/auth/session" || r.Method != http.MethodGet {
			http.NotFound(w, r)
			return
		}
		sessionCalls.Add(1)
		auth := r.Header.Get("Authorization")
		if auth != "Bearer valid-sess-token" {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":"invalid session"}`))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"user":{"id":"u-1","email":"operator@svc.plus","name":"Operator","role":"operator"}}`))
	}))
	defer mockAccounts.Close()

	srv := NewServer(Config{
		Token:        "breakglass-token",
		AccountsURL:  mockAccounts.URL,
		AuthCacheTTL: 30 * time.Second,
	})
	mux := srv.setupRoutes()

	// 1. Static break-glass token succeeds locally without calling accounts.
	req := httptest.NewRequest(http.MethodDelete, "/api/session/test-id", nil)
	req.Header.Set("Authorization", "Bearer breakglass-token")
	rr := httptest.NewRecorder()
	mux.ServeHTTP(rr, req)
	if rr.Code != http.StatusNoContent {
		t.Fatalf("expected 204 for static token, got %d", rr.Code)
	}
	if got := sessionCalls.Load(); got != 0 {
		t.Fatalf("expected 0 accounts calls for static token, got %d", got)
	}

	// 2. xc_session cookie introspects accounts and passes auth (reaching payload check 400 on empty SDP).
	req = httptest.NewRequest(http.MethodPost, "/api/session", strings.NewReader(`{"sdp":""}`))
	req.AddCookie(&http.Cookie{Name: "xc_session", Value: "valid-sess-token"})
	rr = httptest.NewRecorder()
	mux.ServeHTTP(rr, req)
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 (past auth) for valid xc_session cookie, got %d (%s)", rr.Code, rr.Body.String())
	}
	if got := sessionCalls.Load(); got != 1 {
		t.Fatalf("expected 1 accounts call, got %d", got)
	}

	// 3. Bearer accounts token reuses cache entry without another upstream call.
	req = httptest.NewRequest(http.MethodDelete, "/api/session/test-id", nil)
	req.Header.Set("Authorization", "Bearer valid-sess-token")
	rr = httptest.NewRecorder()
	mux.ServeHTTP(rr, req)
	if rr.Code != http.StatusNoContent {
		t.Fatalf("expected 204 for cached accounts token, got %d", rr.Code)
	}
	if got := sessionCalls.Load(); got != 1 {
		t.Fatalf("expected cache hit keeping calls=1, got %d", got)
	}

	// 4. Invalid xc_session cookie returns 401.
	req = httptest.NewRequest(http.MethodPost, "/api/session", strings.NewReader(`{"sdp":"v=0"}`))
	req.AddCookie(&http.Cookie{Name: "xc_session", Value: "expired-token"})
	rr = httptest.NewRecorder()
	mux.ServeHTTP(rr, req)
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for invalid xc_session cookie, got %d", rr.Code)
	}
}

func TestAccountsRBACAllowlists(t *testing.T) {
	mockAccounts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Header.Get("Authorization") {
		case "Bearer viewer-tok":
			_, _ = w.Write([]byte(`{"user":{"id":"u-viewer","email":"viewer@svc.plus","role":"viewer"}}`))
		case "Bearer admin-wrong-email":
			_, _ = w.Write([]byte(`{"user":{"id":"u-admin2","email":"other@svc.plus","role":"admin"}}`))
		case "Bearer inactive-admin":
			_, _ = w.Write([]byte(`{"user":{"id":"u-inactive","email":"admin@svc.plus","role":"admin","active":false}}`))
		case "Bearer allowed-admin":
			_, _ = w.Write([]byte(`{"user":{"id":"u-admin","email":"Admin@svc.plus","roles":["User","Admin"]}}`))
		default:
			w.WriteHeader(http.StatusUnauthorized)
		}
	}))
	defer mockAccounts.Close()

	srv := NewServer(Config{
		AccountsURL:   mockAccounts.URL,
		AllowedEmails: []string{"admin@svc.plus", "viewer@svc.plus"},
		AllowedRoles:  []string{"admin"},
	})
	mux := srv.setupRoutes()

	cases := []struct {
		name       string
		token      string
		wantStatus int
	}{
		{"wrong_role", "viewer-tok", http.StatusForbidden},
		{"wrong_email", "admin-wrong-email", http.StatusForbidden},
		{"inactive_user", "inactive-admin", http.StatusForbidden},
		{"allowed_admin", "allowed-admin", http.StatusNoContent},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodDelete, "/api/session/s1", nil)
			req.AddCookie(&http.Cookie{Name: "xc_session", Value: tc.token})
			rr := httptest.NewRecorder()
			mux.ServeHTTP(rr, req)
			if rr.Code != tc.wantStatus {
				t.Errorf("%s: expected HTTP %d, got %d (%s)", tc.name, tc.wantStatus, rr.Code, rr.Body.String())
			}
		})
	}
}

func TestAuthEndpointsStatusLoginLogout(t *testing.T) {
	var deletedToken string
	mockAccounts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/api/auth/login" && r.Method == http.MethodPost:
			var body map[string]string
			_ = json.NewDecoder(r.Body).Decode(&body)
			switch body["identifier"] {
			case "mfa@svc.plus":
				_, _ = w.Write([]byte(`{"mfaRequired":true,"mfa_method":"totp","mfa_ticket":"ticket-123"}`))
			case "denied@svc.plus":
				_, _ = w.Write([]byte(`{"token":"denied-tok","expires_in":3600,"user":{"id":"u-denied","email":"denied@svc.plus","role":"viewer"}}`))
			case "admin@svc.plus":
				_, _ = w.Write([]byte(`{"token":"good-tok","expires_in":3600,"user":{"id":"u-admin","email":"admin@svc.plus","role":"admin"}}`))
			default:
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = w.Write([]byte(`{"error":"invalid_credentials","message":"invalid credentials"}`))
			}
		case r.URL.Path == "/api/auth/mfa/verify" && r.Method == http.MethodPost:
			var body map[string]string
			_ = json.NewDecoder(r.Body).Decode(&body)
			if body["mfa_ticket"] == "ticket-123" && body["code"] == "123456" {
				_, _ = w.Write([]byte(`{"token":"mfa-tok","expires_in":3600,"user":{"id":"u-mfa","email":"admin@svc.plus","role":"admin"}}`))
				return
			}
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":"invalid_mfa_code","message":"invalid totp code"}`))
		case r.URL.Path == "/api/auth/session" && r.Method == http.MethodGet:
			if r.Header.Get("Authorization") == "Bearer mfa-tok" || r.Header.Get("Authorization") == "Bearer good-tok" {
				_, _ = w.Write([]byte(`{"user":{"id":"u-admin","email":"admin@svc.plus","role":"admin"}}`))
				return
			}
			w.WriteHeader(http.StatusUnauthorized)
		case r.URL.Path == "/api/auth/session" && r.Method == http.MethodDelete:
			deletedToken = strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
			w.WriteHeader(http.StatusNoContent)
		default:
			http.NotFound(w, r)
		}
	}))
	defer mockAccounts.Close()

	srv := NewServer(Config{
		Token:        "breakglass-tok",
		AccountsURL:  "https://accounts.svc.plus",
		LoginURL:     "https://console.svc.plus/login",
		AllowedRoles: []string{"admin"},
		AuthCacheTTL: 30 * time.Second,
	})
	// Route server HTTP calls to mockAccounts while preserving accounts.svc.plus URL for cookie domain matching.
	srv.cfg.AccountsURL = mockAccounts.URL
	mux := srv.setupRoutes()

	// 1. Unauthenticated status.
	req := httptest.NewRequest(http.MethodGet, "/api/auth/status", nil)
	rr := httptest.NewRecorder()
	mux.ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("status expected 200, got %d", rr.Code)
	}
	var st map[string]any
	if err := json.Unmarshal(rr.Body.Bytes(), &st); err != nil {
		t.Fatal(err)
	}
	if st["authenticated"] != false || st["accounts_enabled"] != true || st["login_url"] != "https://console.svc.plus/login" {
		t.Fatalf("unexpected initial auth status: %v", st)
	}

	// 2. Static bearer status.
	req = httptest.NewRequest(http.MethodGet, "/api/auth/status", nil)
	req.Header.Set("Authorization", "Bearer breakglass-tok")
	rr = httptest.NewRecorder()
	mux.ServeHTTP(rr, req)
	_ = json.Unmarshal(rr.Body.Bytes(), &st)
	if st["authenticated"] != true || st["method"] != "static_token" {
		t.Fatalf("expected static_token status, got %v", st)
	}

	// 3. Login MFA challenge flow.
	req = httptest.NewRequest(http.MethodPost, "/api/auth/login", strings.NewReader(`{"email":"mfa@svc.plus","password":"pw"}`))
	rr = httptest.NewRecorder()
	mux.ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 on MFA challenge, got %d", rr.Code)
	}
	_ = json.Unmarshal(rr.Body.Bytes(), &st)
	if st["mfa_required"] != true || st["mfa_ticket"] != "ticket-123" || len(rr.Result().Cookies()) != 0 {
		t.Fatalf("unexpected MFA challenge response: %v cookies=%v", st, rr.Result().Cookies())
	}

	// 4. Complete MFA on desktop.svc.plus -> verify HttpOnly + Secure cookie set (host-only when AccountsURL is loopback mock).
	req = httptest.NewRequest(http.MethodPost, "/api/auth/login", strings.NewReader(`{"mfa_ticket":"ticket-123","code":"123456"}`))
	req.Header.Set("X-Forwarded-Proto", "https")
	rr = httptest.NewRecorder()
	mux.ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 after MFA verify, got %d (%s)", rr.Code, rr.Body.String())
	}
	cookies := rr.Result().Cookies()
	if len(cookies) != 1 || cookies[0].Name != "xc_session" || cookies[0].Value != "mfa-tok" || !cookies[0].HttpOnly || !cookies[0].Secure {
		t.Fatalf("unexpected session cookies: %#v", cookies)
	}

	// 5. Rejected role on login returns 403, sets NO cookie, and revokes upstream session.
	req = httptest.NewRequest(http.MethodPost, "/api/auth/login", strings.NewReader(`{"email":"denied@svc.plus","password":"pw"}`))
	rr = httptest.NewRecorder()
	mux.ServeHTTP(rr, req)
	if rr.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for disallowed role at login, got %d", rr.Code)
	}
	if len(rr.Result().Cookies()) != 0 {
		t.Fatalf("expected no cookie set for rejected user, got %#v", rr.Result().Cookies())
	}
	if deletedToken != "denied-tok" {
		t.Errorf("expected rejected session to be revoked upstream, got %q", deletedToken)
	}

	// 6. Status with valid xc_session cookie shows authenticated user.
	req = httptest.NewRequest(http.MethodGet, "/api/auth/status", nil)
	req.AddCookie(&http.Cookie{Name: "xc_session", Value: "mfa-tok"})
	rr = httptest.NewRecorder()
	mux.ServeHTTP(rr, req)
	_ = json.Unmarshal(rr.Body.Bytes(), &st)
	if st["authenticated"] != true || st["method"] != "accounts_session" {
		t.Fatalf("expected authenticated accounts_session status, got %v", st)
	}

	// 7. Logout revokes upstream session and clears xc_session cookie.
	req = httptest.NewRequest(http.MethodPost, "/api/auth/logout", nil)
	req.AddCookie(&http.Cookie{Name: "xc_session", Value: "mfa-tok"})
	rr = httptest.NewRecorder()
	mux.ServeHTTP(rr, req)
	if rr.Code != http.StatusOK || deletedToken != "mfa-tok" {
		t.Fatalf("unexpected logout result: code=%d deletedToken=%q", rr.Code, deletedToken)
	}
	cleared := rr.Result().Cookies()
	if len(cleared) == 0 || cleared[0].MaxAge >= 0 {
		t.Fatalf("expected MaxAge < 0 clearing cookie, got %#v", cleared)
	}

	// 8. Cookie domain resolver matches shared parent .svc.plus only for svc.plus requests.
	prodSrv := NewServer(Config{AccountsURL: "https://accounts.svc.plus"})
	rSvc := httptest.NewRequest(http.MethodGet, "https://desktop.svc.plus/", nil)
	rSvc.Header.Set("X-Forwarded-Host", "desktop.svc.plus")
	if got := prodSrv.resolveCookieDomain(rSvc); got != ".svc.plus" {
		t.Errorf("expected .svc.plus cookie domain, got %q", got)
	}
	rSit := httptest.NewRequest(http.MethodGet, "https://desktop.sit.onwalk.net/", nil)
	rSit.Header.Set("X-Forwarded-Host", "desktop.sit.onwalk.net")
	if got := prodSrv.resolveCookieDomain(rSit); got != "" {
		t.Errorf("expected empty host-only cookie domain for onwalk.net, got %q", got)
	}
}

func TestAPINotFoundReturnsJSONNotHTML(t *testing.T) {
	srv := NewServer(Config{Token: "test"})
	mux := srv.setupRoutes()

	// 1. Root and web routes serve HTML
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	rr := httptest.NewRecorder()
	mux.ServeHTTP(rr, req)
	if rr.Code != http.StatusOK || !strings.Contains(rr.Header().Get("Content-Type"), "text/html") {
		t.Fatalf("expected 200 text/html for /, got %d %s", rr.Code, rr.Header().Get("Content-Type"))
	}

	// 2. Unmatched /api/ routes MUST return 404 JSON, NEVER HTML!
	req = httptest.NewRequest(http.MethodPost, "/api/v1/non_existent_route", strings.NewReader(`{}`))
	rr = httptest.NewRecorder()
	mux.ServeHTTP(rr, req)
	if rr.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for unmatched /api route, got %d", rr.Code)
	}
	if !strings.Contains(rr.Header().Get("Content-Type"), "application/json") {
		t.Fatalf("expected application/json for unmatched /api route, got %s", rr.Header().Get("Content-Type"))
	}
	var errResp map[string]any
	if err := json.Unmarshal(rr.Body.Bytes(), &errResp); err != nil {
		t.Fatalf("failed to parse JSON 404 response: %v", err)
	}
	if errResp["error"] != "not_found" {
		t.Errorf("expected error=not_found, got %v", errResp["error"])
	}
}

func TestV1AuthCompatibilityAndDeviceAPIs(t *testing.T) {
	srv := NewServer(Config{Token: "test-secret-token-123456"})
	mux := srv.setupRoutes()

	// 1. Login with static token via /api/v1/auth/login
	loginReq := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", strings.NewReader(`{"email":"admin@svc.plus","password":"test-secret-token-123456"}`))
	rr := httptest.NewRecorder()
	mux.ServeHTTP(rr, loginReq)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 login with static token, got %d (%s)", rr.Code, rr.Body.String())
	}
	var loginResp map[string]any
	if err := json.Unmarshal(rr.Body.Bytes(), &loginResp); err != nil {
		t.Fatalf("failed to decode login response: %v", err)
	}
	if loginResp["token"] != "test-secret-token-123456" {
		t.Errorf("expected token in login response, got %v", loginResp["token"])
	}
	if loginResp["expiresAt"] == nil {
		t.Errorf("expected numeric expiresAt in login response")
	}
	if loginResp["isAdmin"] != true {
		t.Errorf("expected isAdmin true, got %v", loginResp["isAdmin"])
	}

	// 2. OAuth providers endpoint returns empty list for standard auth
	provReq := httptest.NewRequest(http.MethodGet, "/api/v1/auth/oauth/providers", nil)
	rr = httptest.NewRecorder()
	mux.ServeHTTP(rr, provReq)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 for oauth providers, got %d", rr.Code)
	}

	// 3. Device register endpoint returns valid tokens
	regReq := httptest.NewRequest(http.MethodPost, "/api/v1/devices/register", strings.NewReader(`{"v":1,"device":{"name":"dsh"}}`))
	regReq.Header.Set("Authorization", "Bearer test-secret-token-123456")
	rr = httptest.NewRecorder()
	mux.ServeHTTP(rr, regReq)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 for device registration, got %d", rr.Code)
	}
	var regResp map[string]any
	_ = json.Unmarshal(rr.Body.Bytes(), &regResp)
	if regResp["accessToken"] == nil || regResp["refreshToken"] == nil {
		t.Errorf("expected accessToken and refreshToken in response, got %v", regResp)
	}

	// 3a. Register owned role returns valid tokens (CRITICAL for DSH multi-role auth)
	ownedReq := httptest.NewRequest(http.MethodPost, "/api/v1/devices/register-owned-role", strings.NewReader(`{"v":1,"device":{"name":"dsh-host"}}`))
	ownedReq.Header.Set("Authorization", "Bearer test-secret-token-123456")
	rr = httptest.NewRecorder()
	mux.ServeHTTP(rr, ownedReq)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 for register-owned-role, got %d (body: %s)", rr.Code, rr.Body.String())
	}
	var ownedResp map[string]any
	_ = json.Unmarshal(rr.Body.Bytes(), &ownedResp)
	if ownedResp["accessToken"] == nil || ownedResp["refreshToken"] == nil {
		t.Errorf("expected accessToken and refreshToken in owned role response, got %v", ownedResp)
	}

	// 3b. Turn credentials endpoint
	turnReq := httptest.NewRequest(http.MethodGet, "/api/v1/turn/credentials?connection_id=conn-123", nil)
	turnReq.Header.Set("Authorization", "Bearer test-secret-token-123456")
	rr = httptest.NewRecorder()
	mux.ServeHTTP(rr, turnReq)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 for turn credentials, got %d", rr.Code)
	}

	// 4. Device list returns desktop host
	listReq := httptest.NewRequest(http.MethodGet, "/api/v1/devices", nil)
	listReq.Header.Set("Authorization", "Bearer test-secret-token-123456")
	rr = httptest.NewRecorder()
	mux.ServeHTTP(rr, listReq)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 for devices list, got %d", rr.Code)
	}
	var listResp map[string]any
	_ = json.Unmarshal(rr.Body.Bytes(), &listResp)
	items, ok := listResp["items"].([]any)
	if !ok || len(items) == 0 {
		t.Fatalf("expected at least 1 device in items, got %v", listResp["items"])
	}

	// 5. Device presence
	presenceReq := httptest.NewRequest(http.MethodGet, "/api/v1/devices/desktop-host/presence", nil)
	presenceReq.Header.Set("Authorization", "Bearer test-secret-token-123456")
	rr = httptest.NewRecorder()
	mux.ServeHTTP(rr, presenceReq)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 for presence, got %d", rr.Code)
	}
	var presResp map[string]any
	_ = json.Unmarshal(rr.Body.Bytes(), &presResp)
	if presResp["online"] != true {
		t.Fatalf("expected online=true in presence, got %v", presResp)
	}

	// 6. Device item inspection
	devReq := httptest.NewRequest(http.MethodGet, "/api/v1/devices/desktop-host", nil)
	devReq.Header.Set("Authorization", "Bearer test-secret-token-123456")
	rr = httptest.NewRecorder()
	mux.ServeHTTP(rr, devReq)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 for device item, got %d", rr.Code)
	}
	var devResp map[string]any
	_ = json.Unmarshal(rr.Body.Bytes(), &devResp)
	if devResp["role"] != "host" || devResp["deviceId"] != "desktop-host" {
		t.Fatalf("unexpected device item: %v", devResp)
	}

	// 7. Auth me profile endpoint
	meReq := httptest.NewRequest(http.MethodGet, "/api/v1/auth/me", nil)
	meReq.Header.Set("Authorization", "Bearer test-secret-token-123456")
	rr = httptest.NewRecorder()
	mux.ServeHTTP(rr, meReq)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 for auth/me, got %d", rr.Code)
	}
	var meResp map[string]any
	_ = json.Unmarshal(rr.Body.Bytes(), &meResp)
	if meResp["account"] == nil || meResp["isAdmin"] == nil {
		t.Fatalf("expected account and isAdmin in auth/me, got %v", meResp)
	}

	// 8. Account devices endpoint requires auth
	accDevUnauth := httptest.NewRequest(http.MethodGet, "/api/v1/account/devices", nil)
	rr = httptest.NewRecorder()
	mux.ServeHTTP(rr, accDevUnauth)
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for unauthenticated account/devices, got %d", rr.Code)
	}
	accDevReq := httptest.NewRequest(http.MethodGet, "/api/v1/account/devices", nil)
	accDevReq.Header.Set("Authorization", "Bearer test-secret-token-123456")
	rr = httptest.NewRecorder()
	mux.ServeHTTP(rr, accDevReq)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 for authenticated account/devices, got %d", rr.Code)
	}

	// 9. App hosts page
	hostsReq := httptest.NewRequest(http.MethodGet, "/app/hosts", nil)
	rr = httptest.NewRecorder()
	mux.ServeHTTP(rr, hostsReq)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 for /app/hosts, got %d", rr.Code)
	}
	if !strings.Contains(rr.Body.String(), "设备与主机管理") {
		t.Fatalf("expected hosts HTML page content, got %s", rr.Body.String()[:100])
	}
}

func TestAIAgentDesktopEndpoints(t *testing.T) {
	srv := NewServer(Config{Token: "agent-token-123"})
	mux := srv.setupRoutes()

	auth := func(req *http.Request) *http.Request {
		req.Header.Set("Authorization", "Bearer agent-token-123")
		return req
	}

	// 1. Desktop Info
	infoReq := auth(httptest.NewRequest(http.MethodGet, "/api/v1/desktop/info", nil))
	rr := httptest.NewRecorder()
	mux.ServeHTTP(rr, infoReq)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 for desktop info, got %d", rr.Code)
	}
	var info map[string]any
	_ = json.Unmarshal(rr.Body.Bytes(), &info)
	if info["width"] == nil || info["height"] == nil {
		t.Errorf("expected width and height in info, got %v", info)
	}

	// 2. Desktop Screenshot (JSON)
	shotReq := auth(httptest.NewRequest(http.MethodGet, "/api/v1/desktop/screenshot", nil))
	rr = httptest.NewRecorder()
	mux.ServeHTTP(rr, shotReq)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 for screenshot, got %d", rr.Code)
	}
	var shotResp map[string]any
	_ = json.Unmarshal(rr.Body.Bytes(), &shotResp)
	if shotResp["base64"] == nil || shotResp["format"] != "png" {
		t.Errorf("expected base64 png in screenshot response, got %v", shotResp)
	}

	// 3. Desktop Screenshot (Raw Image)
	shotRawReq := auth(httptest.NewRequest(http.MethodGet, "/api/v1/desktop/screenshot?raw=true", nil))
	rr = httptest.NewRecorder()
	mux.ServeHTTP(rr, shotRawReq)
	if rr.Code != http.StatusOK || rr.Header().Get("Content-Type") != "image/png" {
		t.Fatalf("expected 200 image/png, got %d %s", rr.Code, rr.Header().Get("Content-Type"))
	}

	// 4. Desktop Action (Single Sleep Action)
	actReq := httptest.NewRequest(http.MethodPost, "/api/v1/desktop/action", strings.NewReader(`{"action":"sleep","duration_ms":10}`))
	actReq.Header.Set("Authorization", "Bearer agent-token-123")
	rr = httptest.NewRecorder()
	mux.ServeHTTP(rr, actReq)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 for action, got %d (%s)", rr.Code, rr.Body.String())
	}
	var actResp map[string]any
	_ = json.Unmarshal(rr.Body.Bytes(), &actResp)
	if actResp["success"] != true {
		t.Errorf("expected action success=true, got %v", actResp)
	}

	// 5. Desktop Action (Batch with Return Screenshot)
	batchReq := httptest.NewRequest(http.MethodPost, "/api/v1/desktop/action", strings.NewReader(`{
		"actions": [
			{"action":"sleep","duration_ms":5},
			{"action":"sleep","duration_ms":5}
		],
		"return_screenshot": true
	}`))
	batchReq.Header.Set("Authorization", "Bearer agent-token-123")
	rr = httptest.NewRecorder()
	mux.ServeHTTP(rr, batchReq)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 for batch action, got %d", rr.Code)
	}
	var batchResp map[string]any
	_ = json.Unmarshal(rr.Body.Bytes(), &batchResp)
	if batchResp["success"] != true || batchResp["screenshot"] == nil {
		t.Errorf("expected batch success with screenshot, got %v", batchResp)
	}

	// 6. MCP Manifest
	mcpReq := auth(httptest.NewRequest(http.MethodGet, "/api/v1/desktop/mcp/manifest", nil))
	rr = httptest.NewRecorder()
	mux.ServeHTTP(rr, mcpReq)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 for MCP manifest, got %d", rr.Code)
	}

	// 7. OpenAPI Document is public and documents bearerAuth plus missing paths
	apiReq := httptest.NewRequest(http.MethodGet, "/api/v1/openapi.json", nil)
	rr = httptest.NewRecorder()
	mux.ServeHTTP(rr, apiReq)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 for OpenAPI spec, got %d", rr.Code)
	}
	var spec map[string]any
	if err := json.Unmarshal(rr.Body.Bytes(), &spec); err != nil {
		t.Fatalf("openapi json: %v", err)
	}
	paths, _ := spec["paths"].(map[string]any)
	for _, path := range []string{
		"/api/v1/desktop/windows",
		"/api/v1/desktop/windows/focus",
		"/api/v1/desktop/launch",
		"/api/v1/desktop/clipboard",
		"/api/v1/desktop/action",
		"/api/v1/session",
	} {
		if paths[path] == nil {
			t.Errorf("OpenAPI missing path %s", path)
		}
	}
	comps, _ := spec["components"].(map[string]any)
	schemes, _ := comps["securitySchemes"].(map[string]any)
	if schemes["bearerAuth"] == nil {
		t.Error("OpenAPI missing components.securitySchemes.bearerAuth")
	}
}

func TestAgentAPIsRequireBearerAndRejectCookieOnly(t *testing.T) {
	srv := NewServer(Config{Token: "agent-token-123"})
	mux := srv.setupRoutes()

	paths := []struct {
		method string
		url    string
		body   string
	}{
		{http.MethodGet, "/api/v1/desktop/info", ""},
		{http.MethodGet, "/api/v1/desktop/screenshot?raw=true", ""},
		{http.MethodGet, "/api/v1/desktop/mcp/manifest", ""},
		{http.MethodGet, "/api/v1/desktop/windows", ""},
		{http.MethodPost, "/api/v1/desktop/action", `{"action":"sleep","duration_ms":5}`},
	}
	for _, tc := range paths {
		req := httptest.NewRequest(tc.method, tc.url, strings.NewReader(tc.body))
		if tc.body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, req)
		if rr.Code != http.StatusUnauthorized {
			t.Errorf("%s %s without token: expected 401, got %d", tc.method, tc.url, rr.Code)
		}

		req = httptest.NewRequest(tc.method, tc.url, strings.NewReader(tc.body))
		if tc.body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		req.AddCookie(&http.Cookie{Name: "xc_session", Value: "agent-token-123"})
		rr = httptest.NewRecorder()
		mux.ServeHTTP(rr, req)
		if rr.Code != http.StatusUnauthorized {
			t.Errorf("%s %s cookie-only: expected 401, got %d", tc.method, tc.url, rr.Code)
		}

		req = httptest.NewRequest(tc.method, tc.url, strings.NewReader(tc.body))
		if tc.body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		req.Header.Set("Authorization", "Bearer agent-token-123")
		rr = httptest.NewRecorder()
		mux.ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Errorf("%s %s with Bearer: expected 200, got %d (%s)", tc.method, tc.url, rr.Code, rr.Body.String())
		}
	}

	// Health and OpenAPI stay public
	for _, url := range []string{"/healthz", "/api/v1/openapi.json"} {
		req := httptest.NewRequest(http.MethodGet, url, nil)
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Errorf("%s should stay public, got %d", url, rr.Code)
		}
	}

	// Human UI session routes still accept the SSO cookie
	req := httptest.NewRequest(http.MethodPost, "/api/v1/session", strings.NewReader(`{"sdp":""}`))
	req.AddCookie(&http.Cookie{Name: "xc_session", Value: "agent-token-123"})
	rr := httptest.NewRecorder()
	mux.ServeHTTP(rr, req)
	if rr.Code != http.StatusBadRequest {
		t.Errorf("session cookie should pass auth and fail on empty SDP, got %d", rr.Code)
	}

	// auth refresh is no longer unauthenticated
	req = httptest.NewRequest(http.MethodPost, "/api/v1/auth/refresh", nil)
	rr = httptest.NewRecorder()
	mux.ServeHTTP(rr, req)
	if rr.Code != http.StatusUnauthorized {
		t.Errorf("refresh without auth: expected 401, got %d", rr.Code)
	}
}

func TestParseUseGPUAndCaptureToolFlags(t *testing.T) {
	cfg, _, err := parseFlagsAndEnv([]string{"--use-gpu", "--capture-tool=ffmpeg", "--width=1920", "--height=1080", "--fps=60"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !cfg.UseGPU || cfg.CaptureTool != "ffmpeg" || cfg.Width != 1920 || cfg.Height != 1080 || cfg.FPS != 60 {
		t.Fatalf("unexpected cfg: gpu=%v tool=%s %dx%d@%d", cfg.UseGPU, cfg.CaptureTool, cfg.Width, cfg.Height, cfg.FPS)
	}
}

func TestControlWebSocketRoute(t *testing.T) {
	srv := NewServer(Config{Token: "test-token"})
	mux := srv.setupRoutes()
	ts := httptest.NewServer(mux)
	defer ts.Close()

	// 1. Dial /ws/v1/connect (the standard DSH Remote WebSocket endpoint)
	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + "/ws/v1/connect"
	config, err := websocket.NewConfig(wsURL, "http://localhost")
	if err != nil {
		t.Fatalf("failed config: %v", err)
	}

	ws, err := websocket.DialConfig(config)
	if err != nil {
		t.Fatalf("failed ws dial to /ws/v1/connect: %v", err)
	}
	defer ws.Close()

	hello := desktop.ControlFrame{
		V:    1,
		Type: "hello",
		Payload: map[string]any{
			"role":          "host",
			"deviceId":      "test-dsh-host",
			"clientVersion": "1.0.0",
		},
	}
	if err := websocket.JSON.Send(ws, hello); err != nil {
		t.Fatalf("failed to send hello: %v", err)
	}

	_ = ws.SetReadDeadline(time.Now().Add(2 * time.Second))
	var ack desktop.ControlFrame
	if err := websocket.JSON.Receive(ws, &ack); err != nil {
		t.Fatalf("failed receive ack: %v", err)
	}
	if ack.Type != "hello.ack" {
		t.Fatalf("expected hello.ack, got %s", ack.Type)
	}
	if ack.ID == "" {
		t.Fatalf("expected non-empty frame ID in hello.ack")
	}
	if ack.Timestamp <= 0 {
		t.Fatalf("expected positive integer timestamp in hello.ack")
	}

	// 2. Test ping -> pong
	ping := desktop.ControlFrame{
		V:    1,
		Type: "ping",
		Payload: map[string]any{
			"nonce": "test-nonce-123",
		},
	}
	if err := websocket.JSON.Send(ws, ping); err != nil {
		t.Fatalf("failed send ping: %v", err)
	}
	var pong desktop.ControlFrame
	if err := websocket.JSON.Receive(ws, &pong); err != nil {
		t.Fatalf("failed receive pong: %v", err)
	}
	if pong.Type != "pong" {
		t.Fatalf("expected pong, got %s", pong.Type)
	}
	if pong.Payload["nonce"] != "test-nonce-123" {
		t.Fatalf("expected nonce in pong, got %v", pong.Payload["nonce"])
	}
	if pong.ID == "" || pong.Timestamp <= 0 {
		t.Fatalf("expected ID and Timestamp in pong")
	}
}

func TestAuthStatusNeverLeaksStaticTokenAndProtectedRoutesRequireAuth(t *testing.T) {
	const secretToken = "super-secret-static-xrd-token-9f8e7d6c"
	srv := NewServer(Config{Token: secretToken})
	mux := srv.setupRoutes()

	for _, path := range []string{"/api/auth/status", "/api/v1/auth/status"} {
		for _, tc := range []struct {
			name string
			auth string
		}{
			{"unauthenticated", ""},
			{"authenticated_bearer", "Bearer " + secretToken},
		} {
			t.Run(path+"_"+tc.name, func(t *testing.T) {
				req := httptest.NewRequest(http.MethodGet, path, nil)
				if tc.auth != "" {
					req.Header.Set("Authorization", tc.auth)
				}
				rr := httptest.NewRecorder()
				mux.ServeHTTP(rr, req)
				if rr.Code != http.StatusOK {
					t.Fatalf("%s (%s): expected 200, got %d", path, tc.name, rr.Code)
				}
				raw := rr.Body.String()
				if strings.Contains(raw, secretToken) {
					t.Fatalf("%s (%s): response body leaked configured static token", path, tc.name)
				}
				var payload map[string]any
				if err := json.Unmarshal(rr.Body.Bytes(), &payload); err != nil {
					t.Fatalf("%s (%s): invalid json: %v", path, tc.name, err)
				}
				if _, exists := payload["token"]; exists {
					t.Fatalf("%s (%s): response must not include \"token\" key", path, tc.name)
				}
			})
		}
	}

	protected := []string{
		"/api/auth/me",
		"/api/v1/auth/me",
		"/api/account/devices",
		"/api/v1/account/devices",
	}
	for _, path := range protected {
		t.Run("protected_"+path, func(t *testing.T) {
			// Unauthenticated -> 401
			req := httptest.NewRequest(http.MethodGet, path, nil)
			rr := httptest.NewRecorder()
			mux.ServeHTTP(rr, req)
			if rr.Code != http.StatusUnauthorized {
				t.Fatalf("%s without auth: expected 401, got %d", path, rr.Code)
			}

			// Invalid token -> 401
			req = httptest.NewRequest(http.MethodGet, path, nil)
			req.Header.Set("Authorization", "Bearer invalid-token")
			rr = httptest.NewRecorder()
			mux.ServeHTTP(rr, req)
			if rr.Code != http.StatusUnauthorized {
				t.Fatalf("%s with invalid token: expected 401, got %d", path, rr.Code)
			}

			// Valid Bearer -> 200
			req = httptest.NewRequest(http.MethodGet, path, nil)
			req.Header.Set("Authorization", "Bearer "+secretToken)
			rr = httptest.NewRecorder()
			mux.ServeHTTP(rr, req)
			if rr.Code != http.StatusOK {
				t.Fatalf("%s with valid bearer: expected 200, got %d", path, rr.Code)
			}

			// Valid xc_session cookie -> 200
			req = httptest.NewRequest(http.MethodGet, path, nil)
			req.AddCookie(&http.Cookie{Name: "xc_session", Value: secretToken})
			rr = httptest.NewRecorder()
			mux.ServeHTTP(rr, req)
			if rr.Code != http.StatusOK {
				t.Fatalf("%s with valid cookie: expected 200, got %d", path, rr.Code)
			}
		})
	}
}

func TestQRLoginProxyAndRedeem(t *testing.T) {
	txID := strings.Repeat("a", 64)
	pollSecret := strings.Repeat("b", 64)
	var redeemState atomic.Int32

	mockAccounts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/api/auth/qr/tx":
			var req struct {
				ClientID     string `json:"clientId"`
				ClientOrigin string `json:"clientOrigin"`
			}
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				t.Errorf("failed to decode create body: %v", err)
			}
			if req.ClientID != "xworkmate-remote-desktop" || req.ClientOrigin != "https://xworkmate-remote-desktop.svc.plus" {
				t.Errorf("unexpected client info: %+v", req)
			}
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"txId":        txID,
				"qrUrl":       "https://accounts.svc.plus/app/qr-auth?tx=" + txID,
				"confirmCode": "482913",
				"pollSecret":  pollSecret,
				"expiresAt":   time.Now().Add(90 * time.Second).UTC().Format(time.RFC3339),
			})
		case r.Method == http.MethodPost && r.URL.Path == "/api/auth/qr/tx/"+txID+"/redeem":
			var req struct {
				PollSecret string `json:"pollSecret"`
				ClientID   string `json:"clientId"`
			}
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				t.Errorf("failed to decode redeem body: %v", err)
			}
			if req.PollSecret != pollSecret || req.ClientID != "xworkmate-remote-desktop" {
				w.WriteHeader(http.StatusForbidden)
				_ = json.NewEncoder(w).Encode(map[string]any{"error": "invalid_poll_secret"})
				return
			}
			state := redeemState.Load()
			if state == 0 {
				w.WriteHeader(http.StatusConflict)
				_ = json.NewEncoder(w).Encode(map[string]any{"error": "qr_tx_not_approved", "status": "pending"})
				return
			}
			if state == 2 {
				w.WriteHeader(http.StatusGone)
				_ = json.NewEncoder(w).Encode(map[string]any{"error": "qr_tx_expired"})
				return
			}
			w.WriteHeader(http.StatusOK)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"token":      "qr-session-token-123",
				"expiresAt":  time.Now().Add(time.Hour).UTC().Format(time.RFC3339),
				"expires_in": 3600,
				"user": map[string]any{
					"id":    "u-qr",
					"email": "operator@svc.plus",
					"role":  "operator",
				},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer mockAccounts.Close()

	srv := NewServer(Config{
		AccountsURL:  mockAccounts.URL,
		AllowedRoles: []string{"operator", "admin"},
	})
	mux := srv.setupRoutes()

	// 1. Create QR transaction: pollSecret must stay in HttpOnly cookie, never JSON body.
	createReq := httptest.NewRequest(http.MethodPost, "https://xworkmate-remote-desktop.svc.plus/api/auth/qr/tx", nil)
	createReq.Header.Set("Origin", "https://xworkmate-remote-desktop.svc.plus")
	createReq.Header.Set("X-Forwarded-Proto", "https")
	createRR := httptest.NewRecorder()
	mux.ServeHTTP(createRR, createReq)
	if createRR.Code != http.StatusCreated {
		t.Fatalf("expected 201, got %d (%s)", createRR.Code, createRR.Body.String())
	}
	var createResp map[string]any
	if err := json.Unmarshal(createRR.Body.Bytes(), &createResp); err != nil {
		t.Fatalf("invalid create JSON: %v", err)
	}
	if _, leaked := createResp["pollSecret"]; leaked {
		t.Fatalf("pollSecret must never be returned to browser JS: %v", createResp)
	}
	var qrCookie *http.Cookie
	for _, c := range createRR.Result().Cookies() {
		if c.Name == qrTxCookieName {
			qrCookie = c
		}
	}
	if qrCookie == nil || !qrCookie.HttpOnly || !qrCookie.Secure || qrCookie.SameSite != http.SameSiteLaxMode {
		t.Fatalf("expected HttpOnly Secure SameSite=Lax xc_qr_tx cookie, got %+v", qrCookie)
	}

	// 2. Pending redeem keeps xc_qr_tx cookie.
	redeemReq := httptest.NewRequest(http.MethodPost, "https://xworkmate-remote-desktop.svc.plus/api/auth/qr/tx/"+txID+"/redeem", nil)
	redeemReq.Header.Set("Origin", "https://xworkmate-remote-desktop.svc.plus")
	redeemReq.Header.Set("X-Forwarded-Proto", "https")
	redeemReq.AddCookie(qrCookie)
	redeemRR := httptest.NewRecorder()
	mux.ServeHTTP(redeemRR, redeemReq)
	if redeemRR.Code != http.StatusConflict {
		t.Fatalf("expected 409 pending, got %d (%s)", redeemRR.Code, redeemRR.Body.String())
	}
	if len(redeemRR.Result().Cookies()) != 0 {
		t.Fatalf("expected pending redeem to keep cookie untouched, got %+v", redeemRR.Result().Cookies())
	}

	// 3. Approved redeem sets xc_session HttpOnly Secure SameSite=Lax, clears xc_qr_tx, does not leak token in JSON.
	redeemState.Store(1)
	okReq := httptest.NewRequest(http.MethodPost, "https://xworkmate-remote-desktop.svc.plus/api/auth/qr/tx/"+txID+"/redeem", nil)
	okReq.Header.Set("Origin", "https://xworkmate-remote-desktop.svc.plus")
	okReq.Header.Set("X-Forwarded-Proto", "https")
	okReq.AddCookie(qrCookie)
	okRR := httptest.NewRecorder()
	mux.ServeHTTP(okRR, okReq)
	if okRR.Code != http.StatusOK {
		t.Fatalf("expected 200 on approved redeem, got %d (%s)", okRR.Code, okRR.Body.String())
	}
	var okBody map[string]any
	if err := json.Unmarshal(okRR.Body.Bytes(), &okBody); err != nil {
		t.Fatalf("invalid redeem JSON: %v", err)
	}
	if _, leaked := okBody["token"]; leaked {
		t.Fatalf("session token must not be echoed in QR redeem JSON")
	}
	var sessCookie, clearedQr *http.Cookie
	for _, c := range okRR.Result().Cookies() {
		switch c.Name {
		case sessionCookieName:
			sessCookie = c
		case qrTxCookieName:
			clearedQr = c
		}
	}
	if sessCookie == nil || sessCookie.Value != "qr-session-token-123" || !sessCookie.HttpOnly || !sessCookie.Secure || sessCookie.SameSite != http.SameSiteLaxMode {
		t.Fatalf("unexpected xc_session cookie: %+v", sessCookie)
	}
	if clearedQr == nil || clearedQr.MaxAge >= 0 {
		t.Fatalf("expected cleared xc_qr_tx cookie, got %+v", clearedQr)
	}

	// 4. Expired redeem clears xc_qr_tx cookie.
	redeemState.Store(2)
	expReq := httptest.NewRequest(http.MethodPost, "https://xworkmate-remote-desktop.svc.plus/api/auth/qr/tx/"+txID+"/redeem", nil)
	expReq.Header.Set("Origin", "https://xworkmate-remote-desktop.svc.plus")
	expReq.Header.Set("X-Forwarded-Proto", "https")
	expReq.AddCookie(qrCookie)
	expRR := httptest.NewRecorder()
	mux.ServeHTTP(expRR, expReq)
	if expRR.Code != http.StatusGone {
		t.Fatalf("expected 410 expired, got %d", expRR.Code)
	}
	var expCleared *http.Cookie
	for _, c := range expRR.Result().Cookies() {
		if c.Name == qrTxCookieName {
			expCleared = c
		}
	}
	if expCleared == nil || expCleared.MaxAge >= 0 {
		t.Fatalf("expected cleared xc_qr_tx cookie on expiration, got %+v", expCleared)
	}
}

func TestAuthHandoffHandler(t *testing.T) {
	validCode := strings.Repeat("c", 64)
	usedCode := strings.Repeat("d", 64)
	evilReturnCode := strings.Repeat("e", 64)
	forbiddenCode := strings.Repeat("f", 64)
	var redeemed atomic.Bool

	mockAccounts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/internal/portal/handoff/redeem" || r.Method != http.MethodPost {
			http.NotFound(w, r)
			return
		}
		if r.Header.Get("X-Service-Token") != "svc-secret" {
			w.WriteHeader(http.StatusUnauthorized)
			_ = json.NewEncoder(w).Encode(map[string]any{"error": "unauthorized"})
			return
		}
		var req struct {
			HandoffCode  string `json:"handoffCode"`
			TargetOrigin string `json:"targetOrigin"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		switch req.HandoffCode {
		case validCode:
			if !redeemed.CompareAndSwap(false, true) {
				w.WriteHeader(http.StatusUnauthorized)
				_ = json.NewEncoder(w).Encode(map[string]any{"error": "invalid_handoff_code"})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"valid":        true,
				"targetOrigin": req.TargetOrigin,
				"returnPath":   "/app/hosts",
				"sessionToken": "handoff-sess-tok",
				"expires_in":   3600,
				"user": map[string]any{
					"id":    "u-1",
					"email": "ops@svc.plus",
					"role":  "operator",
				},
			})
		case usedCode:
			w.WriteHeader(http.StatusUnauthorized)
			_ = json.NewEncoder(w).Encode(map[string]any{"error": "invalid_handoff_code"})
		case evilReturnCode:
			_ = json.NewEncoder(w).Encode(map[string]any{
				"valid":        true,
				"targetOrigin": req.TargetOrigin,
				"returnPath":   "https://evil.example/steal",
				"sessionToken": "handoff-safe-tok",
				"expires_in":   3600,
				"user": map[string]any{
					"id":    "u-2",
					"email": "ops@svc.plus",
					"role":  "operator",
				},
			})
		case forbiddenCode:
			_ = json.NewEncoder(w).Encode(map[string]any{
				"valid":        true,
				"targetOrigin": req.TargetOrigin,
				"returnPath":   "/app/hosts",
				"sessionToken": "handoff-denied-tok",
				"expires_in":   3600,
				"user": map[string]any{
					"id":    "u-3",
					"email": "viewer@svc.plus",
					"role":  "viewer",
				},
			})
		default:
			w.WriteHeader(http.StatusUnauthorized)
		}
	}))
	defer mockAccounts.Close()

	srv := NewServer(Config{
		AccountsURL:          mockAccounts.URL,
		InternalServiceToken: "svc-secret",
		AllowedRoles:         []string{"operator", "admin"},
	})
	mux := srv.setupRoutes()

	// 1. Valid handoff redirects to /app/hosts and sets HttpOnly; Secure; SameSite=Lax xc_session.
	req := httptest.NewRequest(http.MethodGet, "https://xworkmate-remote-desktop.svc.plus/auth/handoff?code="+validCode, nil)
	rr := httptest.NewRecorder()
	mux.ServeHTTP(rr, req)
	if rr.Code != http.StatusFound {
		t.Fatalf("expected 302, got %d (%s)", rr.Code, rr.Body.String())
	}
	if loc := rr.Header().Get("Location"); loc != "/app/hosts" {
		t.Fatalf("expected redirect to /app/hosts, got %q", loc)
	}
	if rr.Header().Get("Cache-Control") != "no-store" || rr.Header().Get("Referrer-Policy") != "no-referrer" {
		t.Fatalf("missing security headers: cache=%q referrer=%q", rr.Header().Get("Cache-Control"), rr.Header().Get("Referrer-Policy"))
	}
	var sessCookie *http.Cookie
	for _, c := range rr.Result().Cookies() {
		if c.Name == sessionCookieName {
			sessCookie = c
		}
	}
	if sessCookie == nil || sessCookie.Value != "handoff-sess-tok" || !sessCookie.HttpOnly || !sessCookie.Secure || sessCookie.SameSite != http.SameSiteLaxMode {
		t.Fatalf("expected HttpOnly Secure SameSite=Lax xc_session cookie, got %+v", sessCookie)
	}

	// 2. Reused code returns 401 and sets no cookie.
	reuseReq := httptest.NewRequest(http.MethodGet, "https://xworkmate-remote-desktop.svc.plus/auth/handoff?code="+validCode, nil)
	reuseRR := httptest.NewRecorder()
	mux.ServeHTTP(reuseRR, reuseReq)
	if reuseRR.Code != http.StatusUnauthorized || len(reuseRR.Result().Cookies()) != 0 {
		t.Fatalf("expected 401 with no cookies on replay, got %d cookies=%+v", reuseRR.Code, reuseRR.Result().Cookies())
	}

	// 3. Invalid code returns 401.
	badReq := httptest.NewRequest(http.MethodGet, "https://xworkmate-remote-desktop.svc.plus/auth/handoff?code="+usedCode, nil)
	badRR := httptest.NewRecorder()
	mux.ServeHTTP(badRR, badReq)
	if badRR.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for invalid code, got %d", badRR.Code)
	}

	// 4. Open redirect returnPath falls back to /app/hosts.
	evilReq := httptest.NewRequest(http.MethodGet, "https://xworkmate-remote-desktop.svc.plus/auth/handoff?code="+evilReturnCode, nil)
	evilRR := httptest.NewRecorder()
	mux.ServeHTTP(evilRR, evilReq)
	if evilRR.Code != http.StatusFound || evilRR.Header().Get("Location") != "/app/hosts" {
		t.Fatalf("expected open redirect sanitized to /app/hosts, got %d loc=%q", evilRR.Code, evilRR.Header().Get("Location"))
	}

	// 5. Disallowed role returns 403 and does not set cookie.
	denyReq := httptest.NewRequest(http.MethodGet, "https://xworkmate-remote-desktop.svc.plus/auth/handoff?code="+forbiddenCode, nil)
	denyRR := httptest.NewRecorder()
	mux.ServeHTTP(denyRR, denyReq)
	if denyRR.Code != http.StatusForbidden || len(denyRR.Result().Cookies()) != 0 {
		t.Fatalf("expected 403 without cookie for disallowed role, got %d cookies=%+v", denyRR.Code, denyRR.Result().Cookies())
	}

	// 6. Missing internal service token fails closed with 503.
	unconfigured := NewServer(Config{AccountsURL: mockAccounts.URL})
	unconfRR := httptest.NewRecorder()
	unconfigured.setupRoutes().ServeHTTP(unconfRR, httptest.NewRequest(http.MethodGet, "/auth/handoff?code="+validCode, nil))
	if unconfRR.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 when internal token missing, got %d", unconfRR.Code)
	}
}

func TestSanitizeRelativeReturnPath(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"/app/hosts", "/app/hosts"},
		{"/app/hosts?view=grid", "/app/hosts?view=grid"},
		{"https://evil.example/phish", "/app/hosts"},
		{"//evil.example/phish", "/app/hosts"},
		{"/\\evil.example", "/app/hosts"},
		{"javascript:alert(1)", "/app/hosts"},
		{"", "/app/hosts"},
	}
	for _, tc := range cases {
		if got := sanitizeRelativeReturnPath(tc.in, "/app/hosts"); got != tc.want {
			t.Errorf("sanitizeRelativeReturnPath(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}
