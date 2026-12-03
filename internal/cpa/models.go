package cpa

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/baize7815/cpa-plugin-mirasim-oauth/internal/pluginapi"
)

type modelDef struct {
	ID          string
	Name        string
	Desc        string
	Context     int64
	MaxOutput   int64
	Vision      bool
	Reasoning   bool
	Efforts     []string
}

// Built-in fallback floor used only when both /v1/models and /v1/model-roster are unreachable.
var defaultModelDefs = []modelDef{
	{"claude-opus-5-5", "Claude Opus 5.5", "Anthropic 旗舰自适应推理模型", 1000000, 128000, true, true, []string{"low", "medium", "high", "max"}},
	{"claude-sonnet-5-5", "Claude Sonnet 5.5", "Anthropic 高性能主力模型", 1000000, 128000, true, true, []string{"low", "medium", "high", "max"}},
	{"claude-haiku-4-5", "Claude Haiku 4.5", "轻量极速多模态模型", 200000, 64000, true, true, []string{"low", "medium", "high"}},
	{"claude-opus-5", "Claude Opus 5", "Anthropic 深度推理模型", 1000000, 128000, true, true, nil},
	{"claude-fable-5-1", "Claude Fable 5.1", "Mirasim Claude Fable 5.1", 1000000, 128000, true, true, nil},
	{"claude-opus-4-8", "Claude Opus 4.8", "Anthropic Opus 4.8 百万上下文", 1000000, 128000, true, true, nil},
	{"gpt-6-astra", "GPT-6 Astra", "OpenAI Responses 旗舰编程与推理", 1050000, 128000, true, true, []string{"low", "medium", "high"}},
	{"gpt-6-sol", "GPT-6 Sol", "OpenAI Responses 均衡推理", 872000, 128000, true, true, []string{"low", "medium", "high"}},
	{"gpt-6-luna", "GPT-6 Luna", "OpenAI Responses 极速模型", 872000, 128000, true, true, []string{"low", "medium", "high"}},
	{"gpt-5.6-sol", "GPT-5.6 Sol", "OpenAI GPT-5.6 Sol", 872000, 128000, true, true, []string{"low", "medium", "high", "xhigh"}},
	{"gpt-5.6-terra", "GPT-5.6 Terra", "OpenAI GPT-5.6 Terra", 872000, 128000, true, true, []string{"low", "medium", "high", "xhigh"}},
	{"gpt-5.6-luna", "GPT-5.6 Luna", "OpenAI GPT-5.6 Luna", 872000, 128000, true, true, []string{"low", "medium", "high", "xhigh"}},
	{"deepseek-flash", "DeepSeek V4.1 Flash", "高速推理与代码模型", 1000000, 384000, true, true, []string{"low", "high", "max"}},
	{"glm-5.3-flash", "GLM-5.3 Flash", "轻量多模态视觉与编程", 1000000, 32768, true, true, []string{"low", "high", "max"}},
	{"kimi-code/k3", "Kimi K3", "百万长上下文与前端深研", 1048576, 32768, true, true, []string{"low", "high", "max"}},
	{"gemini-3.1-pro-preview", "Gemini 3.1 Pro", "Google Gemini 3.1 Pro 预览版", 1048576, 65536, true, true, []string{"low", "medium", "high"}},
}

type cachedModelEntry struct {
	defs      []modelDef
	fetchedAt time.Time
}

var (
	rosterMu        sync.RWMutex
	accountModelMap = map[string]cachedModelEntry{}
)

const rosterCacheTTL = 5 * time.Minute

type remoteCatalogItem struct {
	ID             string `json:"id"`
	MaxInputTokens int64  `json:"max_input_tokens"`
}

type rosterSpecJSON struct {
	ID              string   `json:"id"`
	Label           string   `json:"label"`
	ContextWindow   int64    `json:"contextWindow"`
	MaxOutput       int64    `json:"maxOutput"`
	Adaptive        bool     `json:"adaptive"`
	Effort          []string `json:"effort"`
	InputModalities []string `json:"inputModalities"`
}

type rosterResponse struct {
	Version   string                      `json:"version"`
	Served    []string                    `json:"served"`
	Withdrawn []string                    `json:"withdrawn"`
	Agents    map[string][]rosterSpecJSON `json:"agents"`
	Models    map[string]rosterSpecJSON   `json:"models"`
}

func isExposedRelayModel(id string) bool {
	low := strings.ToLower(strings.TrimSpace(id))
	if low == "" || low == "*" || strings.HasSuffix(low, "-paid") || strings.HasPrefix(low, "gpt-4o-mini") {
		return false
	}
	return strings.HasPrefix(low, "claude-") ||
		strings.HasPrefix(low, "gpt-") ||
		strings.HasPrefix(low, "deepseek-") ||
		strings.HasPrefix(low, "glm-") ||
		strings.HasPrefix(low, "kimi-") ||
		strings.HasPrefix(low, "gemini-")
}

func doSignedControlGET(cred *credential, ticket *relayTicket, path, clientVersion string) ([]byte, int) {
	sigHeaders, err := signRelayHeaders(ticket.Device, http.MethodGet, path, ticket.Token, clientVersion, nil, nil)
	if err != nil {
		return nil, 0
	}
	req, err := http.NewRequest(http.MethodGet, cred.relayBaseURL+path, nil)
	if err != nil {
		return nil, 0
	}
	req.Header.Set("Authorization", "Bearer "+ticket.Token)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", hostUserAgent(clientVersion))
	for k, v := range sigHeaders {
		req.Header.Set(k, v)
	}
	resp, err := httpClient.Do(req)
	if err != nil {
		return nil, 0
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	resp.Body.Close()
	if resp.StatusCode == http.StatusUnauthorized {
		invalidateRelayTicket(cred)
	}
	return body, resp.StatusCode
}

func parseCatalogBody(body []byte) []remoteCatalogItem {
	var wrap struct {
		Data   []remoteCatalogItem `json:"data"`
		Models []remoteCatalogItem `json:"models"`
	}
	if json.Unmarshal(body, &wrap) != nil {
		return nil
	}
	if len(wrap.Data) > 0 {
		return wrap.Data
	}
	return wrap.Models
}

func mergeCatalogAndRoster(catalog []remoteCatalogItem, roster *rosterResponse) []modelDef {
	fallbackMap := make(map[string]modelDef, len(defaultModelDefs))
	for _, d := range defaultModelDefs {
		fallbackMap[strings.ToLower(d.ID)] = d
	}

	withdrawn := map[string]bool{}
	specOverlay := map[string]rosterSpecJSON{}
	if roster != nil {
		for _, w := range roster.Withdrawn {
			if clean := strings.ToLower(UpstreamModelID(w)); clean != "" {
				withdrawn[clean] = true
			}
		}
		for k, v := range roster.Models {
			specOverlay[strings.ToLower(strings.TrimSpace(k))] = v
		}
		for _, list := range roster.Agents {
			for _, item := range list {
				id := strings.ToLower(strings.TrimSpace(item.ID))
				if id == "" {
					continue
				}
				cur := specOverlay[id]
				if item.Label != "" {
					cur.Label = item.Label
				}
				if item.ContextWindow > 0 {
					cur.ContextWindow = item.ContextWindow
				}
				if item.MaxOutput > 0 {
					cur.MaxOutput = item.MaxOutput
				}
				if len(item.Effort) > 0 {
					cur.Effort = item.Effort
				}
				if len(item.InputModalities) > 0 {
					cur.InputModalities = item.InputModalities
				}
				specOverlay[id] = cur
			}
		}
	}

	var candidates []remoteCatalogItem
	if len(catalog) > 0 {
		candidates = catalog
	} else if roster != nil && len(roster.Served) > 0 {
		for _, id := range roster.Served {
			candidates = append(candidates, remoteCatalogItem{ID: id})
		}
	} else if roster != nil && len(roster.Agents) > 0 {
		for _, fam := range []string{"claude", "codex", "dsh", "zcode", "kimi", "gemini"} {
			for _, item := range roster.Agents[fam] {
				candidates = append(candidates, remoteCatalogItem{ID: item.ID, MaxInputTokens: item.ContextWindow})
			}
		}
	} else {
		for _, d := range defaultModelDefs {
			candidates = append(candidates, remoteCatalogItem{ID: d.ID})
		}
	}

	seen := map[string]bool{}
	defs := make([]modelDef, 0, len(candidates))
	for _, item := range candidates {
		id := strings.ToLower(UpstreamModelID(item.ID))
		if !isExposedRelayModel(id) || withdrawn[id] || seen[id] {
			continue
		}
		seen[id] = true
		base, hasBase := fallbackMap[id]
		if !hasBase {
			base = modelDef{
				ID:        id,
				Name:      id,
				Desc:      "Mirasim Relay 模型",
				Context:   200000,
				MaxOutput: 64000,
				Vision:    true,
				Reasoning: true,
			}
		}
		if meta, ok := specOverlay[id]; ok {
			if strings.TrimSpace(meta.Label) != "" && !hasBase {
				base.Name = strings.TrimSpace(meta.Label)
			}
			if meta.ContextWindow > 0 {
				base.Context = meta.ContextWindow
			}
			if meta.MaxOutput > 0 {
				base.MaxOutput = meta.MaxOutput
			}
			if len(meta.Effort) > 0 {
				base.Efforts = meta.Effort
			}
			if len(meta.InputModalities) > 0 {
				hasImg := false
				for _, m := range meta.InputModalities {
					if m == "image" {
						hasImg = true
					}
				}
				base.Vision = hasImg
			}
		}
		if item.MaxInputTokens > 0 {
			base.Context = item.MaxInputTokens
		}
		defs = append(defs, base)
	}
	return defs
}

func fetchDynamicModelDefs(cred *credential, clientVersion string) []modelDef {
	if cred == nil {
		return defaultModelDefs
	}
	cacheKey := cred.cacheKey()
	rosterMu.RLock()
	if entry, ok := accountModelMap[cacheKey]; ok && len(entry.defs) > 0 && time.Since(entry.fetchedAt) < rosterCacheTTL {
		out := append([]modelDef(nil), entry.defs...)
		rosterMu.RUnlock()
		return out
	}
	rosterMu.RUnlock()

	ticket, err := ensureRelayTicket(cred, clientVersion)
	if err != nil {
		return defaultModelDefs
	}

	var catalog []remoteCatalogItem
	if rawModels, status := doSignedControlGET(cred, ticket, "/v1/models", clientVersion); status == http.StatusOK {
		catalog = parseCatalogBody(rawModels)
	}

	var roster *rosterResponse
	if rawRoster, status := doSignedControlGET(cred, ticket, "/v1/model-roster", clientVersion); status == http.StatusOK {
		var parsed rosterResponse
		if json.Unmarshal(rawRoster, &parsed) == nil {
			roster = &parsed
		}
	}

	defs := mergeCatalogAndRoster(catalog, roster)
	if len(defs) == 0 {
		return defaultModelDefs
	}

	rosterMu.Lock()
	accountModelMap[cacheKey] = cachedModelEntry{defs: defs, fetchedAt: time.Now()}
	rosterMu.Unlock()
	return defs
}

func buildModelInfos(defs []modelDef, prefix string) []pluginapi.ModelInfo {
	prefix = strings.Trim(strings.TrimSpace(prefix), "/")
	out := make([]pluginapi.ModelInfo, 0, len(defs))
	for _, m := range defs {
		id := m.ID
		if prefix != "" {
			id = prefix + "/" + m.ID
		}
		mods := []string{"text"}
		if m.Vision {
			mods = append(mods, "image")
		}
		ctxLen := m.Context
		if ctxLen <= 0 {
			ctxLen = 200000
		}
		maxOut := m.MaxOutput
		if maxOut <= 0 {
			maxOut = 32768
		}
		var thinking *pluginapi.ThinkingSupport
		if m.Reasoning {
			thinking = &pluginapi.ThinkingSupport{
				Min:            1024,
				Max:            32768,
				ZeroAllowed:    true,
				DynamicAllowed: true,
				Levels:         m.Efforts,
			}
		}
		out = append(out, pluginapi.ModelInfo{
			ID:                         id,
			Object:                     "model",
			OwnedBy:                    ProviderID,
			Type:                       "chat",
			DisplayName:                m.Name,
			Name:                       m.ID,
			Description:                m.Desc,
			InputTokenLimit:            ctxLen,
			OutputTokenLimit:           maxOut,
			ContextLength:              ctxLen,
			MaxCompletionTokens:        maxOut,
			SupportedGenerationMethods: []string{"chat"},
			SupportedParameters:        []string{"temperature", "top_p", "max_tokens", "stream", "tools", "tool_choice", "reasoning_effort"},
			SupportedInputModalities:   mods,
			SupportedOutputModalities:  []string{"text"},
			Thinking:                   thinking,
		})
	}
	return out
}

func StaticModels(prefix string) []pluginapi.ModelInfo {
	return buildModelInfos(defaultModelDefs, prefix)
}

func UpstreamModelID(model string) string {
	trimmed := strings.TrimSpace(model)
	if strings.EqualFold(trimmed, "kimi-k3") {
		return "kimi-code/k3"
	}
	return trimmed
}

func CleanModelName(id string, prefix string) string {
	id = strings.TrimSpace(id)
	prefix = strings.Trim(strings.TrimSpace(prefix), "/")
	if prefix != "" && len(id) > len(prefix)+1 && strings.EqualFold(id[:len(prefix)+1], prefix+"/") {
		id = strings.TrimSpace(id[len(prefix)+1:])
	}
	for strings.HasPrefix(strings.ToLower(id), ProviderID+"/") {
		id = strings.TrimSpace(id[len(ProviderID)+1:])
	}
	if open := strings.LastIndex(id, "("); open > 0 && strings.HasSuffix(id, ")") {
		id = strings.TrimSpace(id[:open])
	}
	if strings.HasSuffix(strings.ToLower(id), "[1m]") {
		id = strings.TrimSpace(id[:len(id)-4])
	}
	return UpstreamModelID(id)
}

func agentForModel(cleanModel string) string {
	low := strings.ToLower(strings.TrimSpace(cleanModel))
	switch {
	case strings.HasPrefix(low, "gpt-"):
		return "codex"
	case strings.HasPrefix(low, "deepseek-"):
		return "dsh"
	case strings.HasPrefix(low, "glm-"):
		return "zcode"
	case strings.HasPrefix(low, "kimi-"):
		return "kimi"
	case strings.HasPrefix(low, "gemini-"):
		return "gemini"
	default:
		return "claude"
	}
}

// wireProtocolForModel mirrors Mirasim's wvn(): gpt-* uses /v1/responses; all others use /v1/messages.
func wireProtocolForModel(cleanModel string) string {
	low := strings.ToLower(strings.TrimSpace(cleanModel))
	if strings.HasPrefix(low, "gpt-") {
		return "responses"
	}
	return "anthropic"
}
