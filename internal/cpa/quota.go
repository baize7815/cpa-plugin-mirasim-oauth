package cpa

import (
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/baize7815/cpa-plugin-mirasim-oauth/internal/pluginapi"
)

// flexTimeStr unmarshals either Unix timestamp numbers (seconds/ms) or strings into RFC3339.
type flexTimeStr string

func (t *flexTimeStr) UnmarshalJSON(data []byte) error {
	raw := strings.TrimSpace(string(data))
	if raw == "" || raw == "null" {
		*t = ""
		return nil
	}
	if strings.HasPrefix(raw, `"`) {
		var s string
		if err := json.Unmarshal(data, &s); err != nil {
			return err
		}
		s = strings.TrimSpace(s)
		if n, err := strconv.ParseFloat(s, 64); err == nil {
			*t = flexTimeStr(unixToRFC3339(n))
			return nil
		}
		*t = flexTimeStr(s)
		return nil
	}
	n, err := strconv.ParseFloat(raw, 64)
	if err != nil {
		*t = flexTimeStr(raw)
		return nil
	}
	*t = flexTimeStr(unixToRFC3339(n))
	return nil
}

func unixToRFC3339(n float64) string {
	if n <= 0 || math.IsNaN(n) || math.IsInf(n, 0) {
		return ""
	}
	if n >= 1e11 {
		return time.UnixMilli(int64(n)).UTC().Format(time.RFC3339)
	}
	return time.Unix(int64(n), 0).UTC().Format(time.RFC3339)
}

type limitWindow struct {
	Name        string      `json:"name"`
	Budget      float64     `json:"budget"`
	Used        float64     `json:"used"`
	ResetAt     flexTimeStr `json:"reset_at"`
	ModelScoped bool        `json:"model_scoped"`
}

type limitsResponse struct {
	Paid     *bool         `json:"paid"`
	Degraded bool          `json:"degraded"`
	Windows  []limitWindow `json:"windows"`
}

func fetchCreditsRemaining(cred *credential) (float64, bool) {
	req, err := http.NewRequest(http.MethodGet, cred.relayBaseURL+"/v1/credits/activity?limit=1", nil)
	if err != nil {
		return 0, false
	}
	req.Header.Set("Authorization", "Bearer "+cred.token)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", hostUserAgent(defaultClientVer))
	resp, err := httpClient.Do(req)
	if err != nil {
		return 0, false
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return 0, false
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 256*1024))
	var out struct {
		Balance *struct {
			Remaining *float64 `json:"remaining"`
		} `json:"balance"`
	}
	if json.Unmarshal(body, &out) != nil || out.Balance == nil || out.Balance.Remaining == nil {
		return 0, false
	}
	return round2(*out.Balance.Remaining), true
}

func fetchLimits(cred *credential, clientVersion string) (*limitsResponse, error) {
	for attempt := 0; attempt < 2; attempt++ {
		ticket, err := ensureRelayTicket(cred, clientVersion)
		if err != nil {
			return nil, err
		}
		const path = "/v1/limits"
		sigHeaders, err := signRelayHeaders(ticket.Device, http.MethodGet, path, ticket.Token, clientVersion, nil, nil)
		if err != nil {
			return nil, err
		}
		req, err := http.NewRequest(http.MethodGet, cred.relayBaseURL+path, nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("Authorization", "Bearer "+ticket.Token)
		req.Header.Set("x-mirasim-probe", "usage")
		req.Header.Set("Accept", "application/json")
		req.Header.Set("User-Agent", hostUserAgent(clientVersion))
		for k, v := range sigHeaders {
			req.Header.Set(k, v)
		}

		resp, err := httpClient.Do(req)
		if err != nil {
			return nil, err
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		resp.Body.Close()

		if resp.StatusCode == http.StatusUnauthorized && attempt == 0 {
			invalidateRelayTicket(cred)
			if cred.refreshToken != "" {
				if newTok, newRef, errRef := refreshIssuerToken(cred.authBaseURL, cred.refreshToken); errRef == nil && newTok != "" {
					cred.token = newTok
					if newRef != "" {
						cred.refreshToken = newRef
					}
				}
			}
			continue
		}
		if resp.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("查询额度失败 HTTP %d: %s", resp.StatusCode, truncate(string(body), 200))
		}
		var out limitsResponse
		if err := json.Unmarshal(body, &out); err != nil {
			return nil, fmt.Errorf("解析额度响应失败: %w", err)
		}
		return &out, nil
	}
	return nil, fmt.Errorf("查询额度鉴权失败")
}

func (p *Plugin) handleQuotaIdentifier() (any, error) {
	return rpcIdentifierResponse{
		Identifier:          ProviderID,
		Identifiers:         []string{ProviderID},
		CredentialProviders: []string{ProviderID},
	}, nil
}

func (p *Plugin) handleQuotaDescribe() (any, error) {
	return pluginapi.QuotaDescribeResponse{
		SupportedProviders: []string{ProviderID},
		DisplayName:        "Mirasim 个人额度",
		SupportsReset:      false,
	}, nil
}

func round4(v float64) float64 {
	if v < 0 {
		return 0
	}
	if v > 1 {
		return 1
	}
	return math.Round(v*10000) / 10000
}

func round2(v float64) float64 {
	return math.Round(v*100) / 100
}

func (p *Plugin) handleQuotaFetch(raw []byte) (any, error) {
	var req pluginapi.QuotaFetchRequest
	if len(raw) > 0 {
		_ = json.Unmarshal(raw, &req)
	}
	cfg := p.Config()
	cred, err := credentialFromStorage(req.StorageJSON, cfg)
	if err != nil {
		return nil, fmt.Errorf("凭据不可用: %w", err)
	}

	var doc credentialFile
	_ = json.Unmarshal(req.StorageJSON, &doc)
	planName := firstNonEmpty(doc.Plan)
	if planName == "" {
		if claims := parseJWTClaims(cred.token); claims != nil && claims.Plan != "" && claims.Plan != "none" {
			planName = claims.Plan
		}
	}

	limits, err := fetchLimits(cred, cfg.ClientVersion)
	if err != nil {
		return nil, err
	}
	if planName == "" {
		if limits.Paid != nil && *limits.Paid {
			planName = "Paid"
		} else {
			planName = "Free"
		}
	}

	var primaryBuckets []pluginapi.QuotaBucket
	var modelBuckets []pluginapi.QuotaBucket
	var summary []pluginapi.QuotaMetric

	if credits, ok := fetchCreditsRemaining(cred); ok {
		summary = append(summary, pluginapi.QuotaMetric{
			Key:    "credits_remaining",
			Label:  "剩余积分",
			Value:  credits,
			Format: "number",
		})
	}

	for _, w := range limits.Windows {
		name := strings.TrimSpace(w.Name)
		if name == "" || w.Budget < 0 {
			continue
		}
		remFrac := 1.0
		usedPct := 0.0
		if w.Budget > 0 {
			usedPct = (w.Used / w.Budget) * 100
			remFrac = round4(1 - (w.Used / w.Budget))
		}
		desc := fmt.Sprintf("已用 %.2f / %.2f (%.1f%%)", w.Used, w.Budget, usedPct)
		bucket := pluginapi.QuotaBucket{
			Window:            name,
			RemainingFraction: remFrac,
			ResetTime:         strings.TrimSpace(string(w.ResetAt)),
			Description:       desc,
		}
		if w.ModelScoped {
			modelBuckets = append(modelBuckets, bucket)
		} else {
			primaryBuckets = append(primaryBuckets, bucket)
			summary = append(summary, pluginapi.QuotaMetric{
				Key:    "rem_" + strings.ToLower(name),
				Label:  name + " 剩余%",
				Value:  round2(remFrac * 100),
				Unit:   "%",
				Format: "number",
			})
		}
	}

	var groups []pluginapi.QuotaGroup
	if len(primaryBuckets) > 0 {
		groups = append(groups, pluginapi.QuotaGroup{
			DisplayName: "账户额度窗口",
			Buckets:     primaryBuckets,
		})
	}
	if len(modelBuckets) > 0 {
		groups = append(groups, pluginapi.QuotaGroup{
			DisplayName: "分模型额度窗口",
			Buckets:     modelBuckets,
		})
	}
	if len(groups) == 0 {
		groups = append(groups, pluginapi.QuotaGroup{
			DisplayName: "账户状态",
			Buckets: []pluginapi.QuotaBucket{{
				Window:            "总额度",
				RemainingFraction: 1,
				Description:       "正常可用",
			}},
		})
	}

	return pluginapi.QuotaFetchResponse{
		Subscription: &pluginapi.QuotaSubscription{Plan: planName, TierName: planName},
		Summary:      summary,
		Groups:       groups,
	}, nil
}
