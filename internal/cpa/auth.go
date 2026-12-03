package cpa

import (
	"bytes"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/baize7815/cpa-plugin-mirasim-oauth/internal/pluginabi"
	"github.com/baize7815/cpa-plugin-mirasim-oauth/internal/pluginapi"
)

const loginFlowTTL = 10 * time.Minute

type loginState struct {
	mu           sync.Mutex
	state        string
	verifier     string
	challenge    string
	callbackPath string
	loginURL     string
	authBaseURL  string
	relayBaseURL string
	autoConfirm  bool
	device       *deviceIdentity
	createdAt    time.Time
	server       *http.Server
	code         string
	errMsg       string
}

func (s *loginState) setResult(code, errMsg string) {
	s.mu.Lock()
	if s.code == "" && s.errMsg == "" {
		s.code = strings.TrimSpace(code)
		s.errMsg = strings.TrimSpace(errMsg)
	}
	srv := s.server
	s.server = nil
	s.mu.Unlock()
	if srv != nil {
		go func() {
			_ = srv.Close()
		}()
	}
}

func (s *loginState) getResult() (code, errMsg string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.code, s.errMsg
}

func (s *loginState) closeServer() {
	s.mu.Lock()
	srv := s.server
	s.server = nil
	s.mu.Unlock()
	if srv != nil {
		_ = srv.Close()
	}
}

var (
	loginMu sync.Mutex
	logins  = map[string]*loginState{}
)

func randomBase64URL(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

func newUUID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	h := hex.EncodeToString(b[:])
	return h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:32]
}

func newPKCE() (verifier, challenge string) {
	verifier = randomBase64URL(48)
	sum := sha256.Sum256([]byte(verifier))
	challenge = base64.RawURLEncoding.EncodeToString(sum[:])
	return
}

func sweepLogins() {
	loginMu.Lock()
	var expired []*loginState
	now := time.Now()
	for k, v := range logins {
		if now.Sub(v.createdAt) > loginFlowTTL {
			expired = append(expired, v)
			delete(logins, k)
		}
	}
	loginMu.Unlock()
	for _, s := range expired {
		s.closeServer()
	}
}

// SubmitCallbackInput lets the management panel submit a callback URL or code directly (useful on cloud servers).
func SubmitCallbackInput(rawInput string) (string, error) {
	rawInput = strings.TrimSpace(rawInput)
	if rawInput == "" {
		return "", errors.New("回调内容为空")
	}
	var state, code, errMsg string
	if strings.HasPrefix(rawInput, "http://") || strings.HasPrefix(rawInput, "https://") {
		u, err := url.Parse(rawInput)
		if err != nil {
			return "", fmt.Errorf("解析回调 URL 失败: %w", err)
		}
		q := u.Query()
		state = strings.TrimSpace(q.Get("state"))
		code = strings.TrimSpace(q.Get("code"))
		errMsg = firstNonEmpty(q.Get("error"), q.Get("error_description"))
	} else {
		return "", errors.New("请粘贴完整的 http://127.0.0.1:... 回调链接")
	}
	if state == "" || (code == "" && errMsg == "") {
		return "", errors.New("回调链接缺少 state 或 code 参数")
	}
	loginMu.Lock()
	st := logins[state]
	loginMu.Unlock()
	if st == nil {
		return "", errors.New("未找到对应的待登录会话（可能已超时），请重新发起登录")
	}
	st.setResult(code, errMsg)
	return state, nil
}

func (p *Plugin) startLoginFlow() (*loginState, error) {
	sweepLogins()
	cfg := p.Config()
	verifier, challenge := newPKCE()
	state := randomBase64URL(24)
	cbPath := "/callback/" + randomBase64URL(24)

	dev, err := generateDeviceIdentity()
	if err != nil {
		return nil, err
	}

	st := &loginState{
		state:        state,
		verifier:     verifier,
		challenge:    challenge,
		callbackPath: cbPath,
		authBaseURL:  cfg.AuthBaseURL,
		relayBaseURL: cfg.RelayBaseURL,
		autoConfirm:  cfg.AutoConfirmDevice,
		device:       dev,
		createdAt:    time.Now(),
	}

	// Best-effort loopback listener: works automatically on local deployments;
	// on remote cloud servers, CPA's built-in /oauth-callback paste (or panel paste) delivers the code.
	port := 49152
	if ln, errLn := net.Listen("tcp", "127.0.0.1:0"); errLn == nil {
		port = ln.Addr().(*net.TCPAddr).Port
		srv := &http.Server{
			ReadHeaderTimeout: 5 * time.Second,
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if subtle.ConstantTimeCompare([]byte(r.URL.Path), []byte(cbPath)) != 1 {
					w.WriteHeader(http.StatusNotFound)
					return
				}
				q := r.URL.Query()
				gotState := strings.TrimSpace(q.Get("state"))
				gotCode := strings.TrimSpace(q.Get("code"))
				gotErr := firstNonEmpty(q.Get("error"), q.Get("error_description"))
				if subtle.ConstantTimeCompare([]byte(gotState), []byte(state)) != 1 || (gotCode == "" && gotErr == "") {
					w.Header().Set("Content-Type", "text/html; charset=utf-8")
					w.WriteHeader(http.StatusBadRequest)
					_, _ = w.Write([]byte(`<!doctype html><meta charset="utf-8"><title>登录失败</title><body style="font-family:system-ui;padding:40px;text-align:center"><h2>登录回调参数不匹配</h2><p>请返回 CLIProxyAPI 重新发起授权。</p></body>`))
					return
				}
				st.setResult(gotCode, gotErr)
				w.Header().Set("Content-Type", "text/html; charset=utf-8")
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`<!doctype html><meta charset="utf-8"><title>Mirasim 已授权</title><body style="font-family:system-ui;background:#0b0f16;color:#e8eefc;padding:48px;text-align:center"><h2>Mirasim 登录成功</h2><p>可以关闭此页面并返回 CLIProxyAPI。</p></body>`))
			}),
		}
		st.server = srv
		go func() {
			_ = srv.Serve(ln)
		}()
	}

	loopback := fmt.Sprintf("http://127.0.0.1:%d%s", port, cbPath)
	q := url.Values{}
	q.Set("client", "cli")
	q.Set("challenge", challenge)
	q.Set("state", state)
	q.Set("loopback", loopback)
	q.Set("lang", "zh")
	st.loginURL = strings.TrimRight(cfg.SiteBaseURL, "/") + "/signin/app?" + q.Encode()

	loginMu.Lock()
	logins[state] = st
	loginMu.Unlock()
	return st, nil
}

func (p *Plugin) handleAuthLoginStart(_ []byte) (any, error) {
	st, err := p.startLoginFlow()
	if err != nil {
		return nil, err
	}
	return pluginapi.AuthLoginStartResponse{
		Provider:  ProviderID,
		URL:       st.loginURL,
		State:     st.state,
		ExpiresAt: st.createdAt.Add(loginFlowTTL),
		Metadata: map[string]any{
			"device_id": st.device.DeviceID,
		},
	}, nil
}

func readCPAOAuthCallbackFile(authDir, state string) (code, errMsg string, found bool) {
	var dirs []string
	if strings.TrimSpace(authDir) != "" {
		dirs = append(dirs, strings.TrimSpace(authDir))
	}
	dirs = append(dirs, resolveOAuthDir())
	fileName := fmt.Sprintf(".oauth-%s-%s.oauth", ProviderID, state)
	for _, dir := range dirs {
		if dir == "" {
			continue
		}
		p := filepath.Join(dir, fileName)
		raw, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		_ = os.Remove(p)
		var payload struct {
			Code  string `json:"code"`
			State string `json:"state"`
			Error string `json:"error"`
		}
		if err := json.Unmarshal(raw, &payload); err != nil {
			continue
		}
		if payload.Code != "" || payload.Error != "" {
			return strings.TrimSpace(payload.Code), strings.TrimSpace(payload.Error), true
		}
	}
	return "", "", false
}

func (p *Plugin) handleAuthLoginPoll(raw []byte) (any, error) {
	var req pluginapi.AuthLoginPollRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		return nil, fmt.Errorf("decode auth.login.poll: %w", err)
	}
	loginMu.Lock()
	st := logins[req.State]
	loginMu.Unlock()
	if st == nil {
		return pluginapi.AuthLoginPollResponse{Status: pluginapi.AuthLoginStatusError, Message: "登录会话不存在或已过期，请重新发起"}, nil
	}
	if time.Since(st.createdAt) > loginFlowTTL {
		loginMu.Lock()
		delete(logins, req.State)
		loginMu.Unlock()
		st.closeServer()
		return pluginapi.AuthLoginPollResponse{Status: pluginapi.AuthLoginStatusError, Message: "登录超时（10 分钟），请重新发起"}, nil
	}

	code, cbErr := st.getResult()
	if code == "" && cbErr == "" {
		if c, e, ok := readCPAOAuthCallbackFile(req.Host.AuthDir, req.State); ok {
			st.setResult(c, e)
			code, cbErr = c, e
		}
	}
	if cbErr != "" {
		loginMu.Lock()
		delete(logins, req.State)
		loginMu.Unlock()
		st.closeServer()
		return pluginapi.AuthLoginPollResponse{Status: pluginapi.AuthLoginStatusError, Message: "授权被拒绝: " + cbErr}, nil
	}
	if code == "" {
		return pluginapi.AuthLoginPollResponse{
			Status:  pluginapi.AuthLoginStatusPending,
			Message: "等待浏览器完成登录（云端部署请在登录跳转后将 127.0.0.1 回调链接粘贴至 CPA 回调框或插件面板）",
		}, nil
	}

	auth, err := completeLoginWithCode(st, code)
	loginMu.Lock()
	delete(logins, req.State)
	loginMu.Unlock()
	st.closeServer()
	if err != nil {
		return pluginapi.AuthLoginPollResponse{Status: pluginapi.AuthLoginStatusError, Message: err.Error()}, nil
	}
	return pluginapi.AuthLoginPollResponse{
		Status:  pluginapi.AuthLoginStatusSuccess,
		Message: "登录成功",
		Auth:    auth,
	}, nil
}

func completeLoginWithCode(st *loginState, code string) (pluginapi.AuthData, error) {
	accessTok, refreshTok, err := redeemAppCode(st.authBaseURL, code, st.verifier, st.device.DeviceID, st.autoConfirm)
	if err != nil {
		return pluginapi.AuthData{}, err
	}
	return buildAuthDataFromTokens(accessTok, refreshTok, st.device, st.authBaseURL, st.relayBaseURL)
}

func redeemAppCode(authBaseURL, code, verifier, deviceID string, autoConfirm bool) (accessToken, refreshToken string, err error) {
	base := strings.TrimRight(authBaseURL, "/")
	reqBody, _ := json.Marshal(map[string]any{
		"code":          code,
		"code_verifier": verifier,
		"device_id":     deviceID,
	})
	req, err := http.NewRequest(http.MethodPost, base+"/auth/app-code/redeem", bytes.NewReader(reqBody))
	if err != nil {
		return "", "", err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	resp, err := httpClient.Do(req)
	if err != nil {
		return "", "", fmt.Errorf("兑换登录码网络错误: %w", err)
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	resp.Body.Close()

	if resp.StatusCode == http.StatusConflict && autoConfirm {
		var conflict struct {
			Ticket string `json:"ticket"`
			Detail struct {
				Ticket string `json:"ticket"`
			} `json:"detail"`
		}
		_ = json.Unmarshal(body, &conflict)
		ticket := firstNonEmpty(conflict.Ticket, conflict.Detail.Ticket)
		if ticket != "" {
			return confirmDeviceSlot(base, ticket)
		}
	}

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", "", fmt.Errorf("兑换登录码失败 HTTP %d: %s", resp.StatusCode, truncate(string(body), 240))
	}

	var out struct {
		AccessToken  string `json:"access_token"`
		RefreshToken string `json:"refresh_token"`
	}
	if err := json.Unmarshal(body, &out); err != nil {
		return "", "", fmt.Errorf("解析登录响应失败: %w", err)
	}
	if strings.TrimSpace(out.AccessToken) == "" {
		return "", "", errors.New("登录服务未返回 access_token")
	}
	return strings.TrimSpace(out.AccessToken), strings.TrimSpace(out.RefreshToken), nil
}

func confirmDeviceSlot(authBaseURL, ticket string) (accessToken, refreshToken string, err error) {
	payload, _ := json.Marshal(map[string]any{
		"ticket": ticket,
		"accept": true,
	})
	req, err := http.NewRequest(http.MethodPost, authBaseURL+"/auth/device-confirm", bytes.NewReader(payload))
	if err != nil {
		return "", "", err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := httpClient.Do(req)
	if err != nil {
		return "", "", err
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", "", fmt.Errorf("设备名额确认失败 HTTP %d: %s", resp.StatusCode, truncate(string(body), 200))
	}
	var out struct {
		AccessToken  string `json:"access_token"`
		RefreshToken string `json:"refresh_token"`
	}
	if err := json.Unmarshal(body, &out); err != nil {
		return "", "", err
	}
	if strings.TrimSpace(out.AccessToken) == "" {
		return "", "", errors.New("设备确认未返回 access_token")
	}
	return strings.TrimSpace(out.AccessToken), strings.TrimSpace(out.RefreshToken), nil
}

type userProfile struct {
	Email string
	Name  string
	Plan  string
}

func fetchUserProfile(authBaseURL, token string) userProfile {
	req, err := http.NewRequest(http.MethodGet, strings.TrimRight(authBaseURL, "/")+"/auth/me", nil)
	if err != nil {
		return userProfile{}
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/json")
	resp, err := httpClient.Do(req)
	if err != nil {
		return userProfile{}
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return userProfile{}
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	var out struct {
		Email string `json:"email"`
		Name  string `json:"name"`
		Plan  string `json:"plan"`
	}
	_ = json.Unmarshal(body, &out)
	return userProfile{
		Email: strings.TrimSpace(out.Email),
		Name:  strings.TrimSpace(out.Name),
		Plan:  strings.TrimSpace(out.Plan),
	}
}

func buildAuthDataFromTokens(accessTok, refreshTok string, dev *deviceIdentity, authBaseURL, relayBaseURL string) (pluginapi.AuthData, error) {
	if dev == nil {
		var err error
		dev, err = generateDeviceIdentity()
		if err != nil {
			return pluginapi.AuthData{}, err
		}
	}
	claims := parseJWTClaims(accessTok)
	prof := fetchUserProfile(authBaseURL, accessTok)

	uid := ""
	email := prof.Email
	plan := prof.Plan
	if claims != nil {
		uid = claims.Sub
		if email == "" {
			email = claims.Email
		}
		if plan == "" {
			plan = claims.Plan
		}
	}
	suffix := tokenSuffix(accessTok)
	if uid != "" {
		suffix = shortHash(uid)
	}
	accountID := ProviderID + "-" + suffix
	displayLabel := firstNonEmpty(prof.Name, email, uid, "Mirasim")
	expiresAt := jwtExpiresAtRFC3339(accessTok)

	cred := credentialFile{
		Type:             ProviderID,
		Provider:         ProviderID,
		OAuthProvider:    ProviderID,
		AuthKind:         "oauth",
		AccountID:        accountID,
		UpdatedAt:        time.Now().UTC().Format(time.RFC3339),
		Token:            accessTok,
		RefreshToken:     refreshTok,
		ExpiresAt:        expiresAt,
		UID:              uid,
		Email:            email,
		Plan:             plan,
		Label:            displayLabel,
		Name:             "Mirasim（" + displayLabel + "）",
		DisplayName:      displayLabel,
		KeySource:        "oauth",
		AuthBaseURL:      authBaseURL,
		RelayBaseURL:     relayBaseURL,
		DeviceID:         dev.DeviceID,
		DevicePrivateKey: dev.PrivateKeyPEM,
	}
	rawStorage, _ := json.Marshal(cred)
	return pluginapi.AuthData{
		Provider:         ProviderID,
		ID:               accountID,
		FileName:         accountID + ".json",
		Label:            displayLabel,
		StorageJSON:      rawStorage,
		Metadata:         map[string]any{"uid": uid, "email": email, "plan": plan, "device_id": dev.DeviceID},
		Attributes:       map[string]string{"auth_provider": ProviderID},
		NextRefreshAfter: nextRefresh(expiresAt),
	}, nil
}

func (p *Plugin) handleAuthParse(raw []byte) (any, error) {
	var req pluginapi.AuthParseRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		return nil, fmt.Errorf("decode auth.parse: %w", err)
	}
	if len(req.RawJSON) == 0 {
		return pluginapi.AuthParseResponse{Handled: false}, nil
	}
	var doc credentialFile
	if err := json.Unmarshal(req.RawJSON, &doc); err != nil {
		return pluginapi.AuthParseResponse{Handled: false}, nil
	}
	fileName := strings.TrimSpace(req.FileName)
	if doc.Type != ProviderID && doc.Provider != ProviderID && !strings.HasPrefix(strings.ToLower(fileName), ProviderID+"-") {
		return pluginapi.AuthParseResponse{Handled: false}, nil
	}
	id := strings.TrimSpace(doc.AccountID)
	if id == "" {
		switch {
		case doc.UID != "":
			id = ProviderID + "-" + shortHash(doc.UID)
		case doc.Token != "":
			id = ProviderID + "-" + tokenSuffix(doc.Token)
		case doc.AuthDir != "":
			id = ProviderID + "-" + shortHash(strings.ToLower(doc.AuthDir))
		default:
			id = ProviderID + "-local"
		}
	}
	label := firstNonEmpty(doc.DisplayName, doc.Label, doc.Email, "Mirasim")
	if fileName == "" || !strings.HasSuffix(strings.ToLower(fileName), ".json") {
		fileName = id + ".json"
	}
	auth := pluginapi.AuthData{
		Provider:    ProviderID,
		ID:          id,
		FileName:    fileName,
		Label:       label,
		Disabled:    doc.Disabled,
		StorageJSON: req.RawJSON,
		Metadata: map[string]any{
			"uid":       doc.UID,
			"email":     doc.Email,
			"plan":      doc.Plan,
			"auth_kind": doc.AuthKind,
			"device_id": doc.DeviceID,
			"note":      doc.Note,
		},
		Attributes:       map[string]string{"auth_provider": ProviderID},
		NextRefreshAfter: nextRefresh(doc.ExpiresAt),
	}
	return pluginapi.AuthParseResponse{Handled: true, Auth: auth}, nil
}

func (p *Plugin) handleAuthRefresh(raw []byte) (any, error) {
	var req pluginapi.AuthRefreshRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		return nil, fmt.Errorf("decode auth.refresh: %w", err)
	}
	cfg := p.Config()
	var doc credentialFile
	_ = json.Unmarshal(req.StorageJSON, &doc)
	if doc.AuthKind == "local" || strings.TrimSpace(doc.RefreshToken) == "" {
		doc.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
		rawStorage, _ := json.Marshal(doc)
		next := time.Now().Add(12 * time.Hour)
		auth := pluginapi.AuthData{
			Provider:         ProviderID,
			ID:               req.AuthID,
			Label:            firstNonEmpty(doc.DisplayName, doc.Label, "Mirasim"),
			StorageJSON:      rawStorage,
			Metadata:         map[string]any{"note": doc.Note},
			Attributes:       map[string]string{"auth_provider": ProviderID},
			NextRefreshAfter: next,
		}
		return pluginapi.AuthRefreshResponse{Auth: auth, NextRefreshAfter: next}, nil
	}

	// Ensure persistent Ed25519 device key is saved if it was missing on an imported credential.
	if strings.TrimSpace(doc.DevicePrivateKey) == "" {
		if dev, err := generateDeviceIdentity(); err == nil {
			doc.DevicePrivateKey = dev.PrivateKeyPEM
			doc.DeviceID = dev.DeviceID
		}
	}

	authBase := sanitizeMirasimURL(firstNonEmpty(doc.AuthBaseURL, cfg.AuthBaseURL), defaultAuthBaseURL)
	newTok, newRef, err := refreshIssuerToken(authBase, doc.RefreshToken)
	if err != nil {
		return nil, pluginabi.NewError("refresh_failed", "Mirasim 令牌刷新失败: "+err.Error(), http.StatusBadGateway)
	}
	doc.Token = newTok
	if newRef != "" {
		doc.RefreshToken = newRef
	}
	doc.ExpiresAt = jwtExpiresAtRFC3339(newTok)
	if claims := parseJWTClaims(newTok); claims != nil {
		if claims.Sub != "" {
			doc.UID = claims.Sub
		}
		if claims.Email != "" && doc.Email == "" {
			doc.Email = claims.Email
		}
		if claims.Plan != "" {
			doc.Plan = claims.Plan
		}
	}
	doc.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
	rawStorage, _ := json.Marshal(doc)
	next := nextRefresh(doc.ExpiresAt)
	auth := pluginapi.AuthData{
		Provider:         ProviderID,
		ID:               req.AuthID,
		Label:            firstNonEmpty(doc.DisplayName, doc.Label, doc.Email, "Mirasim"),
		StorageJSON:      rawStorage,
		Metadata:         map[string]any{"uid": doc.UID, "email": doc.Email, "plan": doc.Plan, "device_id": doc.DeviceID, "note": doc.Note},
		Attributes:       map[string]string{"auth_provider": ProviderID},
		NextRefreshAfter: next,
	}
	return pluginapi.AuthRefreshResponse{Auth: auth, NextRefreshAfter: next}, nil
}

func nextRefresh(expiresAt string) time.Time {
	if t, err := time.Parse(time.RFC3339, expiresAt); err == nil {
		if next := t.Add(-10 * time.Minute); next.After(time.Now()) {
			return next
		}
	}
	return time.Now().Add(45 * time.Minute)
}

func tokenSuffix(token string) string {
	sum := sha1.Sum([]byte(token))
	return hex.EncodeToString(sum[:4])
}

func shortHash(s string) string {
	sum := sha1.Sum([]byte(s))
	return hex.EncodeToString(sum[:4])
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}
