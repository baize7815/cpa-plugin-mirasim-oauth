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

// Built-in fallback floor matching Mirasim's compiled-in Q6 catalog.
var defaultModelDefs = []modelDef{
	{"claude-opus-5-5", "Claude Opus 5.5", "Anthropic 旗舰自适应推理模型", 1000000, 64000, true, true, []string{"low", "medium", "high", "max"}},
	{"claude-sonnet-5", "Claude Sonnet 5", "Anthropic 高性能主力模型", 1000000, 64000, true, true, []string{"low", "medium", "high", "max"}},
	{"claude-haiku-4-5", "Claude Haiku 4.5", "轻量极速多模态模型", 200000, 32768, true, true, []string{"low", "medium", "high"}},
	{"claude-opus-5", "Claude Opus 5", "Anthropic 深度推理模型", 1000000, 64000, true, true, nil},
	{"claude-fable-5-2", "Claude Fable 5.2", "Mirasim Claude Fable 5.2", 1000000, 64000, true, true, nil},
	{"claude-fable-5-1", "Claude Fable 5.1", "Mirasim Claude Fable 5.1", 1000000, 64000, true, true, nil},
	{"claude-fable-5", "Claude Fable 5", "Mirasim Claude Fable 5", 1000000, 64000, true, true, nil},
	{"claude-opus-4-8", "Claude Opus 4.8", "Anthropic Opus 4.8 百万上下文", 1000000, 64000, true, true, nil},
	{"gpt-6-astra", "GPT-6 Astra", "OpenAI Responses 旗舰编程与推理", 872000, 32768, true, true, []string{"low", "medium", "high"}},
	{"gpt-6-sol", "GPT-6 Sol", "OpenAI Responses 均衡推理", 872000, 32768, true, true, []string{"low", "medium", "high"}},
	{"gpt-6-luna", "GPT-6 Luna", "OpenAI Responses 极速模型", 872000, 32768, true, true, []string{"low", "medium", "high"}},
	{"gpt-5.6-sol", "GPT-5.6 Sol", "OpenAI GPT-5.6 Sol", 372000, 32768, true, true, []string{"low", "medium", "high", "xhigh"}},
	{"gpt-5.6-terra", "GPT-5.6 Terra", "OpenAI GPT-5.6 Terra", 372000, 32768, true, true, []string{"low", "medium", "high", "xhigh"}},
	{"gpt-5.6-luna", "GPT-5.6 Luna", "OpenAI GPT-5.6 Luna", 372000, 32768, true, true, []string{"low", "medium", "high", "xhigh"}},
	{"deepseek-flash", "DeepSeek V4.1 Flash", "高速推理与代码模型", 1000000, 32768, true, true, []string{"low", "high", "max"}},
	{"glm-5.3-flash", "GLM-5.3 Flash", "轻量多模态视觉与编程", 1000000, 32768, true, true, []string{"low", "high", "max"}},
	{"kimi-k3", "Kimi K3", "百万长上下文与前端深研", 1048576, 32768, true, true, []string{"low", "high", "max"}},
	{"gemini-4-argon", "Gemini 4 Argon", "Google Gemini 4 Argon 多模态", 1048576, 65536, true, true, nil},
	{"gemini-4-carbon", "Gemini 4 Carbon", "Google Gemini 4 Carbon 旗舰推理", 1048576, 65536, true, true, nil},
	{"gemini-3.1-pro-preview", "Gemini 3.1 Pro", "Google Gemini 3.1 Pro 预览版", 1048576, 65536, true, true, nil},
}

var (
	rosterMu      sync.RWMutex
	cachedDefs    []modelDef
	rosterFetched time.Time
)

const rosterCacheTTL = 10 * time.Minute

type rosterResponse struct {
	Served []string `json:"served"`
	Models map[string]struct {
		Label           string   `json:"label"`
		ContextWindow   int64    `json:"contextWindow"`
		MaxOutput       int64    `json:"maxOutput"`
		Adaptive        bool     `json:"adaptive"`
		Effort          []string `json:"effort"`
		InputModalities []string `json:"inputModalities"`
	} `json:"models"`
}

func fetchDynamicModelDefs(cred *credential, clientVersion string) []modelDef {
	rosterMu.RLock()
	if len(cachedDefs) > 0 && time.Since(rosterFetched) < rosterCacheTTL {
		out := append([]modelDef(nil), cachedDefs...)
		rosterMu.RUnlock()
		return out
	}
	rosterMu.RUnlock()

	if cred == nil {
		return defaultModelDefs
	}
	ticket, err := ensureRelayTicket(cred, clientVersion)
	if err != nil {
		return defaultModelDefs
	}
	const path = "/v1/model-roster"
	sigHeaders, err := signRelayHeaders(ticket.Device, http.MethodGet, path, ticket.Token, clientVersion, nil, nil)
	if err != nil {
		return defaultModelDefs
	}
	req, err := http.NewRequest(http.MethodGet, cred.relayBaseURL+path, nil)
	if err != nil {
		return defaultModelDefs
	}
	req.Header.Set("Authorization", "Bearer "+ticket.Token)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", hostUserAgent(clientVersion))
	for k, v := range sigHeaders {
		req.Header.Set(k, v)
	}
	resp, err := httpClient.Do(req)
	if err != nil {
		return defaultModelDefs
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	resp.Body.Close()
	if resp.StatusCode == http.StatusUnauthorized {
		invalidateRelayTicket(cred)
		return defaultModelDefs
	}
	if resp.StatusCode != http.StatusOK {
		return defaultModelDefs
	}

	var parsed rosterResponse
	if err := json.Unmarshal(body, &parsed); err != nil || len(parsed.Served) == 0 {
		return defaultModelDefs
	}

	fallbackMap := make(map[string]modelDef, len(defaultModelDefs))
	for _, d := range defaultModelDefs {
		fallbackMap[d.ID] = d
	}

	seen := map[string]bool{}
	defs := make([]modelDef, 0, len(parsed.Served))
	for _, rawID := range parsed.Served {
		id := strings.ToLower(strings.TrimSpace(rawID))
		if id == "" || id == "*" || strings.Contains(id, "/") || seen[id] {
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
				MaxOutput: 32768,
				Vision:    true,
				Reasoning: true,
			}
		}
		if meta, ok := parsed.Models[id]; ok {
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
		defs = append(defs, base)
	}
	if len(defs) == 0 {
		return defaultModelDefs
	}

	rosterMu.Lock()
	cachedDefs = defs
	rosterFetched = time.Now()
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
	rosterMu.RLock()
	defs := cachedDefs
	rosterMu.RUnlock()
	if len(defs) == 0 {
		defs = defaultModelDefs
	}
	return buildModelInfos(defs, prefix)
}

func CleanModelName(id string, prefix string) string {
	id = strings.TrimSpace(id)
	prefix = strings.Trim(strings.TrimSpace(prefix), "/")
	if prefix != "" && len(id) > len(prefix)+1 && strings.EqualFold(id[:len(prefix)+1], prefix+"/") {
		return id[len(prefix)+1:]
	}
	if strings.HasPrefix(strings.ToLower(id), ProviderID+"/") {
		return id[len(ProviderID)+1:]
	}
	return id
}

// wireProtocolForModel mirrors Mirasim's wvn(): gpt-* uses /v1/responses; all others use /v1/messages.
func wireProtocolForModel(cleanModel string) string {
	low := strings.ToLower(strings.TrimSpace(cleanModel))
	if strings.HasPrefix(low, "gpt-") {
		return "responses"
	}
	return "anthropic"
}
