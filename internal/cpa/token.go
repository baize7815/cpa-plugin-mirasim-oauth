package cpa

import (
	"bytes"
	"crypto/sha1"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const (
	deviceSessionPath = "/v1/device/session"
	ticketRenewMargin = 120 * time.Second
)

// credentialFile is persisted inside CPA's oauth/ directory as mirasim-<id>.json.
type credentialFile struct {
	Type             string `json:"type"`
	Provider         string `json:"provider"`
	OAuthProvider    string `json:"oauth_provider"`
	AuthKind         string `json:"auth_kind"`
	AccountID        string `json:"account_id"`
	Disabled         bool   `json:"disabled"`
	UpdatedAt        string `json:"updated_at"`
	Token            string `json:"token"`
	RefreshToken     string `json:"refresh_token"`
	ExpiresAt        string `json:"expires_at"`
	UID              string `json:"uid"`
	Email            string `json:"email,omitempty"`
	Plan             string `json:"plan,omitempty"`
	Label            string `json:"label"`
	Name             string `json:"name"`
	DisplayName      string `json:"display_name"`
	KeySource        string `json:"key_source"`
	Note             string `json:"note,omitempty"`
	AuthDir          string `json:"auth_dir,omitempty"`
	AuthBaseURL      string `json:"auth_base_url,omitempty"`
	RelayBaseURL     string `json:"relay_base_url,omitempty"`
	DeviceID         string `json:"device_id,omitempty"`
	DevicePrivateKey string `json:"device_private_key,omitempty"`
}

type credential struct {
	accountID    string
	token        string
	refreshToken string
	authDir      string
	authBaseURL  string
	relayBaseURL string
	device       *deviceIdentity
	oauth        bool
}

type localMirasimConfig struct {
	Auth *struct {
		Token        string `json:"token"`
		RefreshToken string `json:"refreshToken"`
		UserID       string `json:"userId"`
		Exp          int64  `json:"exp"`
		Name         string `json:"name"`
	} `json:"auth"`
	Device *struct {
		PrivateKey string `json:"privateKey"`
	} `json:"device"`
}

func readLocalMirasimConfig(authDir string) (*localMirasimConfig, error) {
	if strings.TrimSpace(authDir) == "" {
		authDir = DefaultAuthDir()
	}
	cfgPath := filepath.Join(authDir, "config.json")
	raw, err := os.ReadFile(cfgPath)
	if err != nil {
		return nil, fmt.Errorf("读取本机 Mirasim 配置 (%s) 失败: %w", cfgPath, err)
	}
	var parsed localMirasimConfig
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return nil, fmt.Errorf("解析本机 Mirasim 配置失败: %w", err)
	}
	if parsed.Auth == nil || strings.TrimSpace(parsed.Auth.Token) == "" {
		return nil, errors.New("本机 Mirasim 未登录（config.json 缺少 auth.token）")
	}
	return &parsed, nil
}

// fallbackDevices keeps a stable generated Ed25519 key in memory when a credential
// was imported with only a bare token/refreshToken and no persisted private key yet.
var (
	fallbackDevMu sync.Mutex
	fallbackDevs  = map[string]*deviceIdentity{}
)

func getOrCreateFallbackDevice(key string) (*deviceIdentity, error) {
	fallbackDevMu.Lock()
	defer fallbackDevMu.Unlock()
	if d, ok := fallbackDevs[key]; ok {
		return d, nil
	}
	d, err := generateDeviceIdentity()
	if err != nil {
		return nil, err
	}
	fallbackDevs[key] = d
	return d, nil
}

func sanitizeMirasimURL(raw, fallback string) string {
	raw = strings.TrimRight(strings.TrimSpace(raw), "/")
	if raw == "" {
		return fallback
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" {
		return fallback
	}
	host := strings.ToLower(u.Hostname())
	if host == "mirasim.ai" || strings.HasSuffix(host, ".mirasim.ai") {
		return raw
	}
	return fallback
}

func credentialFromStorage(raw []byte, cfg PluginConfig) (*credential, error) {
	var f credentialFile
	if len(raw) > 0 {
		_ = json.Unmarshal(raw, &f)
	}
	cred := &credential{
		accountID:    strings.TrimSpace(f.AccountID),
		token:        strings.TrimSpace(f.Token),
		refreshToken: strings.TrimSpace(f.RefreshToken),
		authDir:      strings.TrimSpace(f.AuthDir),
		authBaseURL:  sanitizeMirasimURL(firstNonEmpty(f.AuthBaseURL, cfg.AuthBaseURL), defaultAuthBaseURL),
		relayBaseURL: sanitizeMirasimURL(firstNonEmpty(f.RelayBaseURL, cfg.RelayBaseURL), defaultRelayBaseURL),
		oauth:        f.AuthKind != "local",
	}
	if cred.authDir == "" {
		cred.authDir = cfg.AuthDir
	}

	if strings.TrimSpace(f.DevicePrivateKey) != "" {
		dev, err := parseDeviceIdentity(f.DevicePrivateKey)
		if err != nil {
			return nil, fmt.Errorf("解析设备私钥失败: %w", err)
		}
		cred.device = dev
	}

	if cred.token == "" && cred.refreshToken == "" {
		localCfg, err := readLocalMirasimConfig(cred.authDir)
		if err != nil {
			return nil, err
		}
		cred.token = strings.TrimSpace(localCfg.Auth.Token)
		cred.refreshToken = strings.TrimSpace(localCfg.Auth.RefreshToken)
		cred.oauth = false
		if cred.device == nil && localCfg.Device != nil && strings.TrimSpace(localCfg.Device.PrivateKey) != "" {
			if dev, err := parseDeviceIdentity(localCfg.Device.PrivateKey); err == nil {
				cred.device = dev
			}
		}
	}

	// If token is missing or expired and we have a refresh token, refresh on demand.
	if (cred.token == "" || isJWTExpired(cred.token, 30*time.Second)) && cred.refreshToken != "" {
		if newTok, newRef, err := refreshIssuerToken(cred.authBaseURL, cred.refreshToken); err == nil && newTok != "" {
			cred.token = newTok
			if newRef != "" {
				cred.refreshToken = newRef
			}
		} else if cred.token == "" {
			return nil, fmt.Errorf("刷新 Mirasim 登录态失败: %w", err)
		}
	}

	if cred.token == "" {
		return nil, errors.New("Mirasim 凭据缺少有效 token")
	}

	if cred.device == nil {
		seedKey := firstNonEmpty(cred.accountID, f.UID, tokenSuffix(cred.token))
		dev, err := getOrCreateFallbackDevice(seedKey)
		if err != nil {
			return nil, err
		}
		cred.device = dev
	}
	return cred, nil
}

func (c *credential) cacheKey() string {
	devID := ""
	if c.device != nil {
		devID = c.device.DeviceID
	}
	sum := sha1.Sum([]byte(c.token + "|" + devID))
	return hex.EncodeToString(sum[:8])
}

type relayTicket struct {
	Token       string
	Device      *deviceIdentity
	SessionID   string
	ExpiresAt   time.Time
	Unsupported bool
}

var (
	ticketMu    sync.Mutex
	ticketCache = map[string]*relayTicket{}
	httpClient  = &http.Client{Timeout: 30 * time.Second}
)

func ensureRelayTicket(cred *credential, clientVersion string) (*relayTicket, error) {
	key := cred.cacheKey()
	ticketMu.Lock()
	if t := ticketCache[key]; t != nil && time.Now().Before(t.ExpiresAt.Add(-ticketRenewMargin)) {
		ticketMu.Unlock()
		return t, nil
	}
	ticketMu.Unlock()

	t, err := mintRelayTicket(cred, clientVersion)
	if err != nil {
		return nil, err
	}
	ticketMu.Lock()
	ticketCache[cred.cacheKey()] = t
	ticketMu.Unlock()
	return t, nil
}

func invalidateRelayTicket(cred *credential) {
	ticketMu.Lock()
	delete(ticketCache, cred.cacheKey())
	ticketMu.Unlock()
}

func mintRelayTicket(cred *credential, clientVersion string) (*relayTicket, error) {
	if isJWTExpired(cred.token, 30*time.Second) && cred.refreshToken != "" {
		if newTok, newRef, err := refreshIssuerToken(cred.authBaseURL, cred.refreshToken); err == nil && newTok != "" {
			cred.token = newTok
			if newRef != "" {
				cred.refreshToken = newRef
			}
		}
	}

	for attempt := 0; attempt < 2; attempt++ {
		payload, _ := json.Marshal(map[string]string{
			"publicKey": cred.device.PublicKeyB64,
			"deviceId":  cred.device.DeviceID,
		})
		sigHeaders, err := signRelayHeaders(cred.device, http.MethodPost, deviceSessionPath, cred.token, clientVersion, nil, payload)
		if err != nil {
			return nil, err
		}
		req, err := http.NewRequest(http.MethodPost, cred.relayBaseURL+deviceSessionPath, bytes.NewReader(payload))
		if err != nil {
			return nil, err
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+cred.token)
		req.Header.Set("User-Agent", hostUserAgent(clientVersion))
		for k, v := range sigHeaders {
			req.Header.Set(k, v)
		}

		resp, err := httpClient.Do(req)
		if err != nil {
			return nil, fmt.Errorf("请求 device/session 失败: %w", err)
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		resp.Body.Close()

		if resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusNotImplemented {
			return &relayTicket{
				Token:       cred.token,
				Device:      cred.device,
				SessionID:   newUUID(),
				ExpiresAt:   time.Now().Add(3 * time.Minute),
				Unsupported: true,
			}, nil
		}
		if resp.StatusCode == http.StatusUnauthorized && attempt == 0 && cred.refreshToken != "" {
			if newTok, newRef, err := refreshIssuerToken(cred.authBaseURL, cred.refreshToken); err == nil && newTok != "" {
				cred.token = newTok
				if newRef != "" {
					cred.refreshToken = newRef
				}
				continue
			}
		}
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			return nil, fmt.Errorf("device/session HTTP %d: %s", resp.StatusCode, truncate(string(body), 240))
		}

		var out struct {
			Ticket    string `json:"ticket"`
			ExpiresIn int64  `json:"expiresIn"`
			ExpiresAt int64  `json:"expiresAt"`
		}
		if err := json.Unmarshal(body, &out); err != nil {
			return nil, fmt.Errorf("解析 device/session 响应失败: %w", err)
		}
		if strings.TrimSpace(out.Ticket) == "" {
			return nil, errors.New("device/session 返回空 ticket")
		}
		exp := time.Now().Add(10 * time.Minute)
		if out.ExpiresIn > 0 {
			exp = time.Now().Add(time.Duration(out.ExpiresIn) * time.Second)
		} else if out.ExpiresAt > 0 {
			exp = time.Unix(out.ExpiresAt, 0)
		}
		return &relayTicket{
			Token:     out.Ticket,
			Device:    cred.device,
			SessionID: newUUID(),
			ExpiresAt: exp,
		}, nil
	}
	return nil, errors.New("Mirasim 设备会话鉴权失败")
}

func refreshIssuerToken(authBaseURL, refreshToken string) (accessToken, newRefresh string, err error) {
	body, _ := json.Marshal(map[string]string{"refresh_token": refreshToken})
	req, err := http.NewRequest(http.MethodPost, strings.TrimRight(authBaseURL, "/")+"/auth/refresh", bytes.NewReader(body))
	if err != nil {
		return "", "", err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", hostUserAgent(defaultClientVer))
	resp, err := httpClient.Do(req)
	if err != nil {
		return "", "", err
	}
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", "", fmt.Errorf("HTTP %d: %s", resp.StatusCode, truncate(string(raw), 200))
	}
	var out struct {
		AccessToken  string `json:"access_token"`
		RefreshToken string `json:"refresh_token"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return "", "", err
	}
	if strings.TrimSpace(out.AccessToken) == "" {
		return "", "", errors.New("refresh 响应缺少 access_token")
	}
	return strings.TrimSpace(out.AccessToken), strings.TrimSpace(out.RefreshToken), nil
}

type jwtClaims struct {
	Sub     string `json:"sub"`
	Email   string `json:"email"`
	Plan    string `json:"plan"`
	Tenant  string `json:"tenant"`
	Exp     int64  `json:"exp"`
	PlanExp int64  `json:"plan_exp"`
}

func parseJWTClaims(token string) *jwtClaims {
	parts := strings.Split(strings.TrimSpace(token), ".")
	if len(parts) != 3 {
		return nil
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil
	}
	var c jwtClaims
	if err := json.Unmarshal(payload, &c); err != nil {
		return nil
	}
	return &c
}

func isJWTExpired(token string, skew time.Duration) bool {
	c := parseJWTClaims(token)
	if c == nil || c.Exp <= 0 {
		return false
	}
	return time.Now().Add(skew).Unix() >= c.Exp
}

func jwtExpiresAtRFC3339(token string) string {
	c := parseJWTClaims(token)
	if c == nil || c.Exp <= 0 {
		return time.Now().Add(1 * time.Hour).UTC().Format(time.RFC3339)
	}
	return time.Unix(c.Exp, 0).UTC().Format(time.RFC3339)
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}
