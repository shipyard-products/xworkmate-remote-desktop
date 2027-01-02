package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
)

const (
	qrTxCookieName           = "xc_qr_tx"
	qrTxCookieMaxAge         = 120
	defaultHandoffReturnPath = "/app/hosts"
)

var allowedQRClientOrigins = map[string]string{
	"xworkmate-remote-desktop": "https://xworkmate-remote-desktop.svc.plus",
	"xworkmate-cloud":          "https://xworkmate-cloud.svc.plus",
}

type storedQRTxCookie struct {
	TxID       string `json:"txId"`
	PollSecret string `json:"pollSecret"`
	ClientID   string `json:"clientId"`
}

func isHex64(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}

func isSixDigits(s string) bool {
	if len(s) != 6 {
		return false
	}
	for i := 0; i < 6; i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func sanitizeRelativeReturnPath(raw, fallback string) string {
	if raw == "" || !strings.HasPrefix(raw, "/") || strings.HasPrefix(raw, "//") {
		return fallback
	}
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if c == '\\' || c <= 0x20 || c == 0x7f {
			return fallback
		}
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "" || u.Host != "" || u.Opaque != "" {
		return fallback
	}
	if !strings.HasPrefix(u.Path, "/") || strings.HasPrefix(u.Path, "//") {
		return fallback
	}
	return u.RequestURI()
}

func (s *Server) resolveQRClient(r *http.Request) (string, string) {
	clientID := strings.TrimSpace(s.cfg.ClientID)
	clientOrigin := strings.TrimRight(strings.TrimSpace(s.cfg.ClientOrigin), "/")
	if clientID == "" {
		host := normalizeRequestHost(r)
		if host == "xworkmate-cloud.svc.plus" || strings.HasPrefix(host, "xworkmate-cloud.") {
			clientID = "xworkmate-cloud"
		} else {
			clientID = "xworkmate-remote-desktop"
		}
	}
	if clientOrigin == "" {
		if allowed, ok := allowedQRClientOrigins[clientID]; ok {
			clientOrigin = allowed
		} else {
			clientID = "xworkmate-remote-desktop"
			clientOrigin = allowedQRClientOrigins[clientID]
		}
	}
	return clientID, clientOrigin
}

func sameOriginRequest(r *http.Request) bool {
	rawOrigin := strings.TrimSpace(r.Header.Get("Origin"))
	if rawOrigin == "" {
		return true
	}
	parsed, err := url.Parse(rawOrigin)
	if err != nil || parsed.Host == "" {
		return false
	}
	return strings.EqualFold(parsed.Hostname(), normalizeRequestHost(r))
}

func qrCookiePath(reqPath string) string {
	if strings.HasPrefix(reqPath, "/api/v1/auth/qr") {
		return "/api/v1/auth/qr"
	}
	return "/api/auth/qr"
}

func setQRTxCookie(w http.ResponseWriter, r *http.Request, payload storedQRTxCookie) {
	raw, err := json.Marshal(payload)
	if err != nil {
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name:     qrTxCookieName,
		Value:    url.QueryEscape(string(raw)),
		Path:     qrCookiePath(r.URL.Path),
		MaxAge:   qrTxCookieMaxAge,
		HttpOnly: true,
		Secure:   isHTTPSRequest(r),
		SameSite: http.SameSiteLaxMode,
	})
}

func clearQRTxCookie(w http.ResponseWriter, r *http.Request) {
	http.SetCookie(w, &http.Cookie{
		Name:     qrTxCookieName,
		Value:    "",
		Path:     qrCookiePath(r.URL.Path),
		Expires:  time.Unix(0, 0),
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   isHTTPSRequest(r),
		SameSite: http.SameSiteLaxMode,
	})
}

func readQRTxCookie(r *http.Request) (*storedQRTxCookie, error) {
	c, err := r.Cookie(qrTxCookieName)
	if err != nil || c.Value == "" {
		return nil, err
	}
	decoded, err := url.QueryUnescape(c.Value)
	if err != nil {
		return nil, err
	}
	var payload storedQRTxCookie
	if err := json.Unmarshal([]byte(decoded), &payload); err != nil {
		return nil, err
	}
	if !isHex64(payload.TxID) || !isHex64(payload.PollSecret) || strings.TrimSpace(payload.ClientID) == "" {
		return nil, fmt.Errorf("invalid qr cookie payload")
	}
	return &payload, nil
}

func (s *Server) handleQRCreate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if s.cfg.AccountsURL == "" {
		writeJSONError(w, http.StatusNotFound, "accounts_not_configured", "Accounts authentication is not configured")
		return
	}
	if !sameOriginRequest(r) {
		writeJSONError(w, http.StatusForbidden, "invalid_origin", "Origin header does not match host")
		return
	}

	clientID, clientOrigin := s.resolveQRClient(r)
	deviceSummary := strings.TrimSpace(r.UserAgent())
	if deviceSummary == "" {
		deviceSummary = "XWorkmate Remote Desktop Web"
	} else if len(deviceSummary) > 128 {
		deviceSummary = deviceSummary[:128]
	}

	reqBody, err := json.Marshal(map[string]string{
		"clientId":      clientID,
		"clientOrigin":  clientOrigin,
		"deviceSummary": deviceSummary,
	})
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "encode_error", "Failed to encode QR transaction request")
		return
	}

	upReq, err := http.NewRequestWithContext(r.Context(), http.MethodPost, s.cfg.AccountsURL+"/api/auth/qr/tx", bytes.NewReader(reqBody))
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "request_error", "Failed to build QR transaction request")
		return
	}
	upReq.Header.Set("Content-Type", "application/json")
	upReq.Header.Set("Accept", "application/json")

	upResp, err := s.httpClient.Do(upReq)
	if err != nil {
		writeJSONError(w, http.StatusServiceUnavailable, "accounts_unreachable", "Unable to reach accounts authentication service")
		return
	}
	defer upResp.Body.Close()

	upRaw, err := io.ReadAll(io.LimitReader(upResp.Body, 1<<20))
	if err != nil {
		writeJSONError(w, http.StatusBadGateway, "upstream_read_failed", "Failed reading accounts response")
		return
	}

	if upResp.StatusCode < 200 || upResp.StatusCode >= 300 {
		var errBody struct {
			Error   string `json:"error"`
			Message string `json:"message"`
		}
		_ = json.Unmarshal(upRaw, &errBody)
		status := upResp.StatusCode
		if status >= 500 {
			status = http.StatusBadGateway
		}
		writeJSONError(w, status, firstNonEmpty(errBody.Error, "qr_tx_create_failed"), firstNonEmpty(errBody.Message, http.StatusText(status)))
		return
	}

	var data struct {
		TxID        string `json:"txId"`
		QRURL       string `json:"qrUrl"`
		ConfirmCode string `json:"confirmCode"`
		PollSecret  string `json:"pollSecret"`
		ExpiresAt   string `json:"expiresAt"`
	}
	if err := json.Unmarshal(upRaw, &data); err != nil {
		writeJSONError(w, http.StatusBadGateway, "invalid_upstream_json", "Invalid JSON returned by accounts service")
		return
	}
	if !isHex64(data.TxID) || !isHex64(data.PollSecret) || !strings.HasPrefix(data.QRURL, "https://") || !isSixDigits(data.ConfirmCode) || strings.TrimSpace(data.ExpiresAt) == "" {
		writeJSONError(w, http.StatusBadGateway, "invalid_qr_tx_response", "Accounts service returned an incomplete QR transaction")
		return
	}

	setQRTxCookie(w, r, storedQRTxCookie{
		TxID:       data.TxID,
		PollSecret: data.PollSecret,
		ClientID:   clientID,
	})

	// Never expose pollSecret to browser JS.
	writeJSON(w, http.StatusCreated, map[string]any{
		"txId":        data.TxID,
		"qrUrl":       data.QRURL,
		"confirmCode": data.ConfirmCode,
		"expiresAt":   data.ExpiresAt,
	})
}

func extractQRTxIDFromRedeemPath(path string) (string, bool) {
	var rest string
	switch {
	case strings.HasPrefix(path, "/api/v1/auth/qr/tx/"):
		rest = strings.TrimPrefix(path, "/api/v1/auth/qr/tx/")
	case strings.HasPrefix(path, "/api/auth/qr/tx/"):
		rest = strings.TrimPrefix(path, "/api/auth/qr/tx/")
	default:
		return "", false
	}
	parts := strings.Split(rest, "/")
	if len(parts) != 2 || parts[1] != "redeem" || !isHex64(parts[0]) {
		return "", false
	}
	return parts[0], true
}

func (s *Server) handleQRRedeem(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	txID, ok := extractQRTxIDFromRedeemPath(r.URL.Path)
	if !ok {
		writeJSONError(w, http.StatusNotFound, "not_found", "QR redeem endpoint not found")
		return
	}
	if s.cfg.AccountsURL == "" {
		writeJSONError(w, http.StatusNotFound, "accounts_not_configured", "Accounts authentication is not configured")
		return
	}
	if !sameOriginRequest(r) {
		writeJSONError(w, http.StatusForbidden, "invalid_origin", "Origin header does not match host")
		return
	}

	stored, err := readQRTxCookie(r)
	if err != nil || stored == nil || !strings.EqualFold(stored.TxID, txID) {
		writeJSONError(w, http.StatusForbidden, "invalid_poll_secret", "Missing or mismatched QR transaction cookie")
		return
	}

	reqBody, err := json.Marshal(map[string]string{
		"pollSecret": stored.PollSecret,
		"clientId":   stored.ClientID,
	})
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "encode_error", "Failed to encode QR redeem request")
		return
	}

	upReq, err := http.NewRequestWithContext(
		r.Context(),
		http.MethodPost,
		s.cfg.AccountsURL+"/api/auth/qr/tx/"+url.PathEscape(txID)+"/redeem",
		bytes.NewReader(reqBody),
	)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "request_error", "Failed to build QR redeem request")
		return
	}
	upReq.Header.Set("Content-Type", "application/json")
	upReq.Header.Set("Accept", "application/json")

	upResp, err := s.httpClient.Do(upReq)
	if err != nil {
		writeJSONError(w, http.StatusServiceUnavailable, "accounts_unreachable", "Unable to reach accounts authentication service")
		return
	}
	defer upResp.Body.Close()

	upRaw, err := io.ReadAll(io.LimitReader(upResp.Body, 1<<20))
	if err != nil {
		writeJSONError(w, http.StatusBadGateway, "upstream_read_failed", "Failed reading accounts response")
		return
	}

	if upResp.StatusCode < 200 || upResp.StatusCode >= 300 {
		var errBody struct {
			Error   string `json:"error"`
			Status  string `json:"status"`
			Message string `json:"message"`
		}
		_ = json.Unmarshal(upRaw, &errBody)
		code := firstNonEmpty(errBody.Error, "qr_tx_redeem_failed")
		keepCookie := upResp.StatusCode == http.StatusConflict && code == "qr_tx_not_approved" && errBody.Status == "pending"
		if !keepCookie {
			clearQRTxCookie(w, r)
		}
		status := upResp.StatusCode
		if status >= 500 {
			status = http.StatusBadGateway
		}
		payload := map[string]any{
			"authenticated": false,
			"error":         code,
			"message":       firstNonEmpty(errBody.Message, http.StatusText(status)),
		}
		if errBody.Status != "" {
			payload["status"] = errBody.Status
		}
		writeJSON(w, status, payload)
		return
	}

	var redeemData struct {
		Token       string               `json:"token"`
		AccessToken string               `json:"access_token"`
		ExpiresAt   string               `json:"expiresAt"`
		ExpiresIn   int64                `json:"expires_in"`
		User        *accountsSessionUser `json:"user"`
	}
	if err := json.Unmarshal(upRaw, &redeemData); err != nil {
		clearQRTxCookie(w, r)
		writeJSONError(w, http.StatusBadGateway, "invalid_upstream_json", "Invalid JSON returned by accounts service")
		return
	}

	tok := firstNonEmpty(redeemData.Token, redeemData.AccessToken)
	if tok == "" {
		clearQRTxCookie(w, r)
		writeJSONError(w, http.StatusBadGateway, "missing_token", "Accounts service did not return a session token")
		return
	}

	var id *AuthIdentity
	var authStatus int
	if redeemData.User != nil {
		id, authStatus, err = identityFromAccountUser(redeemData.User)
		if err == nil {
			authStatus, err = s.authorizeIdentity(id)
		}
	} else {
		id, authStatus, err = s.introspectAccountsSession(r.Context(), tok)
	}
	if err != nil {
		s.revokeAccountsSession(r.Context(), tok)
		clearQRTxCookie(w, r)
		writeJSONError(w, authStatus, "access_denied", err.Error())
		return
	}

	maxAge := 86400
	expTime := time.Now().Add(24 * time.Hour)
	if redeemData.ExpiresAt != "" {
		if parsed, parseErr := time.Parse(time.RFC3339Nano, redeemData.ExpiresAt); parseErr == nil {
			expTime = parsed
			if secs := int(time.Until(parsed).Seconds()); secs > 0 {
				maxAge = secs
			}
		}
	} else if redeemData.ExpiresIn > 0 {
		maxAge = int(redeemData.ExpiresIn)
		expTime = time.Now().Add(time.Duration(redeemData.ExpiresIn) * time.Second)
	}

	s.cacheIdentity(tok, id)
	s.setSessionCookies(w, r, tok, expTime, maxAge)
	clearQRTxCookie(w, r)

	isAdmin := slices.Contains(id.Roles, "admin") || strings.EqualFold(id.Role, "admin")
	writeJSON(w, http.StatusOK, map[string]any{
		"authenticated": true,
		"expiresAt":     expTime.UnixMilli(),
		"expires_in":    maxAge,
		"account":       firstNonEmpty(id.Email, id.Name, id.UserID),
		"isAdmin":       isAdmin,
		"method":        id.Method,
		"user":          id,
	})
}

func (s *Server) handleAuthHandoff(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")

	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	internalToken := strings.TrimSpace(s.cfg.InternalServiceToken)
	if s.cfg.AccountsURL == "" || internalToken == "" {
		writeJSONError(w, http.StatusServiceUnavailable, "handoff_not_configured", "Portal handoff is not configured on this host")
		return
	}

	handoffCode := strings.TrimSpace(r.URL.Query().Get("code"))
	if !isHex64(handoffCode) {
		writeJSONError(w, http.StatusUnauthorized, "invalid_handoff_code", "Invalid or missing handoff code")
		return
	}

	_, targetOrigin := s.resolveQRClient(r)
	reqBody, err := json.Marshal(map[string]string{
		"handoffCode":  handoffCode,
		"targetOrigin": targetOrigin,
	})
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "encode_error", "Failed to encode handoff redeem request")
		return
	}

	upReq, err := http.NewRequestWithContext(
		r.Context(),
		http.MethodPost,
		s.cfg.AccountsURL+"/api/internal/portal/handoff/redeem",
		bytes.NewReader(reqBody),
	)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "request_error", "Failed to build handoff redeem request")
		return
	}
	upReq.Header.Set("Content-Type", "application/json")
	upReq.Header.Set("Accept", "application/json")
	upReq.Header.Set("X-Service-Token", internalToken)

	upResp, err := s.httpClient.Do(upReq)
	if err != nil {
		writeJSONError(w, http.StatusServiceUnavailable, "accounts_unreachable", "Unable to reach accounts authentication service")
		return
	}
	defer upResp.Body.Close()

	upRaw, err := io.ReadAll(io.LimitReader(upResp.Body, 1<<20))
	if err != nil {
		writeJSONError(w, http.StatusBadGateway, "upstream_read_failed", "Failed reading accounts response")
		return
	}

	if upResp.StatusCode < 200 || upResp.StatusCode >= 300 {
		var errBody struct {
			Error   string `json:"error"`
			Message string `json:"message"`
		}
		_ = json.Unmarshal(upRaw, &errBody)
		status := http.StatusUnauthorized
		if upResp.StatusCode == http.StatusForbidden {
			status = http.StatusForbidden
		} else if upResp.StatusCode >= 500 {
			status = http.StatusBadGateway
		}
		writeJSONError(w, status, firstNonEmpty(errBody.Error, "invalid_handoff_code"), firstNonEmpty(errBody.Message, http.StatusText(status)))
		return
	}

	var data struct {
		Valid        bool                 `json:"valid"`
		TargetOrigin string               `json:"targetOrigin"`
		ReturnPath   string               `json:"returnPath"`
		SessionToken string               `json:"sessionToken"`
		ExpiresAt    string               `json:"expiresAt"`
		ExpiresIn    int64                `json:"expires_in"`
		User         *accountsSessionUser `json:"user"`
	}
	if err := json.Unmarshal(upRaw, &data); err != nil {
		writeJSONError(w, http.StatusBadGateway, "invalid_upstream_json", "Invalid JSON returned by accounts service")
		return
	}

	tok := strings.TrimSpace(data.SessionToken)
	if !data.Valid || tok == "" {
		writeJSONError(w, http.StatusUnauthorized, "invalid_handoff_code", "Handoff code could not be redeemed")
		return
	}
	if returnedOrigin := strings.TrimRight(strings.TrimSpace(data.TargetOrigin), "/"); returnedOrigin != "" && returnedOrigin != targetOrigin {
		s.revokeAccountsSession(r.Context(), tok)
		writeJSONError(w, http.StatusForbidden, "target_origin_mismatch", "Handoff target origin does not match this host")
		return
	}

	var id *AuthIdentity
	var authStatus int
	if data.User != nil {
		id, authStatus, err = identityFromAccountUser(data.User)
		if err == nil {
			authStatus, err = s.authorizeIdentity(id)
		}
	} else {
		id, authStatus, err = s.introspectAccountsSession(r.Context(), tok)
	}
	if err != nil {
		s.revokeAccountsSession(r.Context(), tok)
		writeJSONError(w, authStatus, "access_denied", err.Error())
		return
	}

	maxAge := 86400
	expTime := time.Now().Add(24 * time.Hour)
	if data.ExpiresAt != "" {
		if parsed, parseErr := time.Parse(time.RFC3339Nano, data.ExpiresAt); parseErr == nil {
			expTime = parsed
			if secs := int(time.Until(parsed).Seconds()); secs > 0 {
				maxAge = secs
			}
		}
	} else if data.ExpiresIn > 0 {
		maxAge = int(data.ExpiresIn)
		expTime = time.Now().Add(time.Duration(data.ExpiresIn) * time.Second)
	}

	s.cacheIdentity(tok, id)
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    tok,
		Path:     "/",
		Domain:   s.resolveCookieDomain(r),
		Expires:  expTime,
		MaxAge:   maxAge,
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteLaxMode,
	})

	safePath := sanitizeRelativeReturnPath(data.ReturnPath, defaultHandoffReturnPath)
	http.Redirect(w, r, safePath, http.StatusFound)
}
