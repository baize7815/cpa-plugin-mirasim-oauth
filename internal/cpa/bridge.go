package cpa

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"unicode/utf16"
)

const (
	claudeSDKVersion      = "2.1.292"
	claudeSDKIdentity     = "You are a Claude agent, built on Anthropic's Claude Agent SDK."
	claudeFingerprintSalt = "59cf53e54c78"
	claudeDefaultBetas    = "interleaved-thinking-2025-05-14,thinking-token-count-2026-05-13,context-management-2025-06-27,prompt-caching-scope-2026-01-05,effort-2025-11-24,claude-code-20250219"
)

func computeClaudeBillingFingerprint(messageText, version string) string {
	units := utf16.Encode([]rune(messageText))
	var sampled [3]uint16
	for i, idx := range [...]int{4, 7, 20} {
		sampled[i] = '0'
		if idx < len(units) {
			sampled[i] = units[idx]
		}
	}
	input := claudeFingerprintSalt + string(utf16.Decode(sampled[:])) + version
	sum := sha256.Sum256([]byte(input))
	return hex.EncodeToString(sum[:])[:3]
}

type sseChunkTranslator interface {
	Push(ev map[string]any) []map[string]any
	End() []map[string]any
}

// -------------------- Chat Completions -> Anthropic /v1/messages --------------------

func buildAnthropicRequest(cleanModel string, rawPayload []byte, stream bool, deviceHex, sessionUUID string) ([]byte, error) {
	var in map[string]any
	if err := json.Unmarshal(rawPayload, &in); err != nil {
		return nil, err
	}

	var sysBlocks []map[string]any
	type roleMsg struct {
		Role    string           `json:"role"`
		Content []map[string]any `json:"content"`
	}
	var outMsgs []roleMsg
	appendMsg := func(role string, blocks []map[string]any) {
		if len(blocks) == 0 {
			return
		}
		if n := len(outMsgs); n > 0 && outMsgs[n-1].Role == role {
			outMsgs[n-1].Content = append(outMsgs[n-1].Content, blocks...)
			return
		}
		outMsgs = append(outMsgs, roleMsg{Role: role, Content: blocks})
	}

	rawMsgs, _ := in["messages"].([]any)
	for _, item := range rawMsgs {
		m, ok := item.(map[string]any)
		if !ok {
			continue
		}
		role, _ := m["role"].(string)
		switch role {
		case "system", "developer":
			if txt := extractPlainText(m["content"]); txt != "" {
				sysBlocks = append(sysBlocks, map[string]any{"type": "text", "text": txt})
			}
		case "tool":
			callID, _ := m["tool_call_id"].(string)
			appendMsg("user", []map[string]any{{
				"type":        "tool_result",
				"tool_use_id": callID,
				"content":     extractPlainText(m["content"]),
			}})
		case "assistant":
			blocks := toAnthropicContentBlocks(m["content"])
			if tcs, ok := m["tool_calls"].([]any); ok {
				for idx, tcRaw := range tcs {
					tc, ok := tcRaw.(map[string]any)
					if !ok {
						continue
					}
					fn, _ := tc["function"].(map[string]any)
					id, _ := tc["id"].(string)
					if id == "" {
						id = fmt.Sprintf("toolu_%d", idx)
					}
					name, _ := fn["name"].(string)
					argsStr, _ := fn["arguments"].(string)
					var inputObj any = map[string]any{}
					if strings.TrimSpace(argsStr) != "" {
						if json.Unmarshal([]byte(argsStr), &inputObj) != nil {
							inputObj = map[string]any{"raw": argsStr}
						}
					}
					blocks = append(blocks, map[string]any{
						"type":  "tool_use",
						"id":    id,
						"name":  name,
						"input": inputObj,
					})
				}
			}
			appendMsg("assistant", blocks)
		default:
			appendMsg("user", toAnthropicContentBlocks(m["content"]))
		}
	}

	maxTokens := 32000
	if v, ok := asInt(in["max_tokens"]); ok && v > 0 {
		maxTokens = v
	} else if v, ok := asInt(in["max_completion_tokens"]); ok && v > 0 {
		maxTokens = v
	}

	isClaudeFamily := strings.HasPrefix(strings.ToLower(strings.TrimSpace(cleanModel)), "claude-")

	if isClaudeFamily {
		hasBilling := len(sysBlocks) > 0 && strings.HasPrefix(fmt.Sprint(sysBlocks[0]["text"]), "x-anthropic-billing-header:")
		if !hasBilling {
			firstUserText := ""
			for _, msg := range outMsgs {
				if msg.Role != "user" {
					continue
				}
				for _, blk := range msg.Content {
					if blk["type"] == "text" {
						if t, _ := blk["text"].(string); t != "" && !strings.Contains(t, "<system-reminder>") {
							firstUserText = t
							break
						}
					}
				}
				if firstUserText != "" {
					break
				}
			}
			fp := computeClaudeBillingFingerprint(firstUserText, claudeSDKVersion)
			billingBlock := map[string]any{
				"type": "text",
				"text": "x-anthropic-billing-header: cc_version=" + claudeSDKVersion + "." + fp + "; cc_entrypoint=sdk-cli;",
			}
			identityBlock := map[string]any{
				"type":          "text",
				"text":          claudeSDKIdentity,
				"cache_control": map[string]string{"type": "ephemeral"},
			}
			sysBlocks = append([]map[string]any{billingBlock, identityBlock}, sysBlocks...)
		}
	}

	out := map[string]any{
		"model":      cleanModel,
		"max_tokens": maxTokens,
		"messages":   outMsgs,
		"stream":     stream,
	}
	if len(sysBlocks) > 0 {
		out["system"] = sysBlocks
	}
	tools := toAnthropicTools(in["tools"])
	if len(tools) > 0 {
		out["tools"] = tools
		if tc := toAnthropicToolChoice(in["tool_choice"]); tc != nil {
			out["tool_choice"] = tc
		}
	} else if isClaudeFamily {
		out["tools"] = []any{}
	}
	if isClaudeFamily && deviceHex != "" && sessionUUID != "" {
		uidBytes, _ := json.Marshal(map[string]string{
			"device_id":    deviceHex,
			"account_uuid": "",
			"session_id":   sessionUUID,
		})
		out["metadata"] = map[string]any{"user_id": string(uidBytes)}
	}
	if effort, _ := in["reasoning_effort"].(string); strings.TrimSpace(effort) != "" {
		eff := strings.ToLower(strings.TrimSpace(effort))
		if eff == "ultra" {
			eff = "max"
		}
		lowModel := strings.ToLower(cleanModel)
		if eff == "none" || eff == "off" {
			out["thinking"] = map[string]any{"type": "disabled"}
		} else if !strings.HasPrefix(lowModel, "gemini-") && (eff == "low" || eff == "medium" || eff == "high" || eff == "xhigh" || eff == "max") {
			out["thinking"] = map[string]any{"type": "adaptive"}
			out["output_config"] = map[string]any{"effort": eff}
		}
	} else if isClaudeFamily {
		if maxTokens <= 1024 {
			out["thinking"] = map[string]any{"type": "disabled"}
		}
		// Claude 4.6+ / 5.x models on Mirasim reject temperature; omit temperature/top_p for Claude family.
	} else {
		if temp, ok := asFloat(in["temperature"]); ok {
			out["temperature"] = temp
		}
		if topP, ok := asFloat(in["top_p"]); ok {
			out["top_p"] = topP
		}
	}
	if stops := extractStopSlice(in["stop"]); len(stops) > 0 {
		out["stop_sequences"] = stops
	}
	return json.Marshal(out)
}

func toAnthropicContentBlocks(content any) []map[string]any {
	switch v := content.(type) {
	case string:
		if v == "" {
			return nil
		}
		return []map[string]any{{"type": "text", "text": v}}
	case []any:
		var out []map[string]any
		for _, pRaw := range v {
			p, ok := pRaw.(map[string]any)
			if !ok {
				continue
			}
			typ, _ := p["type"].(string)
			switch typ {
			case "text", "input_text", "output_text":
				if txt, _ := p["text"].(string); txt != "" {
					out = append(out, map[string]any{"type": "text", "text": txt})
				}
			case "image_url":
				u := extractImageURL(p["image_url"])
				if blk := dataOrURLToAnthropicImage(u); blk != nil {
					out = append(out, blk)
				}
			}
		}
		return out
	}
	return nil
}

func dataOrURLToAnthropicImage(rawURL string) map[string]any {
	rawURL = strings.TrimSpace(rawURL)
	if rawURL == "" {
		return nil
	}
	if strings.HasPrefix(rawURL, "data:") {
		meta, b64, ok := strings.Cut(rawURL[5:], ",")
		if !ok || b64 == "" {
			return nil
		}
		mediaType := strings.TrimSuffix(meta, ";base64")
		if mediaType == "" {
			mediaType = "image/png"
		}
		return map[string]any{
			"type": "image",
			"source": map[string]any{
				"type":       "base64",
				"media_type": mediaType,
				"data":       b64,
			},
		}
	}
	return map[string]any{
		"type": "image",
		"source": map[string]any{
			"type": "url",
			"url":  rawURL,
		},
	}
}

func toAnthropicTools(raw any) []map[string]any {
	arr, ok := raw.([]any)
	if !ok || len(arr) == 0 {
		return nil
	}
	var out []map[string]any
	for _, item := range arr {
		m, ok := item.(map[string]any)
		if !ok {
			continue
		}
		fn, _ := m["function"].(map[string]any)
		if fn == nil {
			continue
		}
		name, _ := fn["name"].(string)
		if name == "" {
			continue
		}
		desc, _ := fn["description"].(string)
		schema := fn["parameters"]
		if schema == nil {
			schema = map[string]any{"type": "object", "properties": map[string]any{}}
		}
		t := map[string]any{
			"name":         name,
			"input_schema": schema,
		}
		if desc != "" {
			t["description"] = desc
		}
		out = append(out, t)
	}
	return out
}

func toAnthropicToolChoice(raw any) map[string]any {
	switch v := raw.(type) {
	case string:
		switch v {
		case "auto":
			return map[string]any{"type": "auto"}
		case "required", "any":
			return map[string]any{"type": "any"}
		case "none":
			return map[string]any{"type": "none"}
		}
	case map[string]any:
		if fn, ok := v["function"].(map[string]any); ok {
			if name, _ := fn["name"].(string); name != "" {
				return map[string]any{"type": "tool", "name": name}
			}
		}
	}
	return nil
}

func anthropicStopToOpenAI(reason string) string {
	switch reason {
	case "tool_use":
		return "tool_calls"
	case "max_tokens":
		return "length"
	case "refusal":
		return "content_filter"
	default:
		return "stop"
	}
}

func anthropicUsageToOpenAI(u map[string]any) map[string]any {
	if len(u) == 0 {
		return nil
	}
	inTok, _ := asInt(u["input_tokens"])
	outTok, _ := asInt(u["output_tokens"])
	cacheRead, _ := asInt(u["cache_read_input_tokens"])
	cacheCreate, _ := asInt(u["cache_creation_input_tokens"])
	prompt := inTok + cacheRead + cacheCreate
	if prompt == 0 && outTok == 0 {
		return nil
	}
	res := map[string]any{
		"prompt_tokens":     prompt,
		"completion_tokens": outTok,
		"total_tokens":      prompt + outTok,
	}
	if cacheRead > 0 {
		res["prompt_tokens_details"] = map[string]any{"cached_tokens": cacheRead}
	}
	return res
}

func convertAnthropicNonStream(raw []byte, chatID, model string, created int64) ([]byte, error) {
	var msg map[string]any
	if err := json.Unmarshal(raw, &msg); err != nil {
		return nil, err
	}
	var textBuf, thinkBuf strings.Builder
	var toolCalls []map[string]any
	if blocks, ok := msg["content"].([]any); ok {
		for _, bRaw := range blocks {
			b, ok := bRaw.(map[string]any)
			if !ok {
				continue
			}
			switch b["type"] {
			case "text":
				if t, _ := b["text"].(string); t != "" {
					textBuf.WriteString(t)
				}
			case "thinking":
				if t, _ := b["thinking"].(string); t != "" {
					thinkBuf.WriteString(t)
				}
			case "tool_use":
				id, _ := b["id"].(string)
				if id == "" {
					id = fmt.Sprintf("call_%d", len(toolCalls))
				}
				name, _ := b["name"].(string)
				argsBytes, _ := json.Marshal(b["input"])
				if len(argsBytes) == 0 || string(argsBytes) == "null" {
					argsBytes = []byte("{}")
				}
				toolCalls = append(toolCalls, map[string]any{
					"index": len(toolCalls),
					"id":    id,
					"type":  "function",
					"function": map[string]any{
						"name":      name,
						"arguments": string(argsBytes),
					},
				})
			}
		}
	}
	stopReason, _ := msg["stop_reason"].(string)
	finish := anthropicStopToOpenAI(stopReason)
	if len(toolCalls) > 0 {
		finish = "tool_calls"
	}
	outMsg := map[string]any{
		"role":    "assistant",
		"content": nilIfEmpty(textBuf.String()),
	}
	if thinkBuf.Len() > 0 {
		outMsg["reasoning_content"] = thinkBuf.String()
	}
	if len(toolCalls) > 0 {
		outMsg["tool_calls"] = toolCalls
	}
	resp := map[string]any{
		"id":      chatID,
		"object":  "chat.completion",
		"created": created,
		"model":   model,
		"choices": []map[string]any{{
			"index":         0,
			"message":       outMsg,
			"finish_reason": finish,
		}},
	}
	if uMap, ok := msg["usage"].(map[string]any); ok {
		if usage := anthropicUsageToOpenAI(uMap); usage != nil {
			resp["usage"] = usage
		}
	}
	return json.Marshal(resp)
}

type anthropicStreamTranslator struct {
	id            string
	model         string
	created       int64
	roleSent      bool
	toolIndex     map[int]int
	nextToolIndex int
	finish        string
	usage         map[string]any
}

func newAnthropicStreamTranslator(id, model string, created int64) *anthropicStreamTranslator {
	return &anthropicStreamTranslator{
		id:        id,
		model:     model,
		created:   created,
		toolIndex: map[int]int{},
		usage:     map[string]any{},
	}
}

func (t *anthropicStreamTranslator) makeChunk(delta map[string]any, finish any) map[string]any {
	return map[string]any{
		"id":      t.id,
		"object":  "chat.completion.chunk",
		"created": t.created,
		"model":   t.model,
		"choices": []map[string]any{{
			"index":         0,
			"delta":         delta,
			"finish_reason": finish,
		}},
	}
}

func (t *anthropicStreamTranslator) ensureRole(out *[]map[string]any) {
	if !t.roleSent {
		t.roleSent = true
		*out = append(*out, t.makeChunk(map[string]any{"role": "assistant", "content": ""}, nil))
	}
}

func (t *anthropicStreamTranslator) Push(ev map[string]any) []map[string]any {
	var out []map[string]any
	typ, _ := ev["type"].(string)
	switch typ {
	case "message_start":
		t.ensureRole(&out)
		if m, ok := ev["message"].(map[string]any); ok {
			if u, ok := m["usage"].(map[string]any); ok {
				for k, v := range u {
					t.usage[k] = v
				}
			}
		}
	case "content_block_start":
		cb, _ := ev["content_block"].(map[string]any)
		if cb != nil && cb["type"] == "tool_use" {
			t.ensureRole(&out)
			blkIdx, _ := asInt(ev["index"])
			slot := t.nextToolIndex
			t.nextToolIndex++
			t.toolIndex[blkIdx] = slot
			id, _ := cb["id"].(string)
			if id == "" {
				id = fmt.Sprintf("call_%d", slot)
			}
			name, _ := cb["name"].(string)
			out = append(out, t.makeChunk(map[string]any{
				"tool_calls": []map[string]any{{
					"index": slot,
					"id":    id,
					"type":  "function",
					"function": map[string]any{
						"name":      name,
						"arguments": "",
					},
				}},
			}, nil))
		}
	case "content_block_delta":
		delta, _ := ev["delta"].(map[string]any)
		if delta == nil {
			break
		}
		dType, _ := delta["type"].(string)
		switch dType {
		case "text_delta":
			if txt, _ := delta["text"].(string); txt != "" {
				t.ensureRole(&out)
				out = append(out, t.makeChunk(map[string]any{"content": txt}, nil))
			}
		case "thinking_delta":
			if txt, _ := delta["thinking"].(string); txt != "" {
				t.ensureRole(&out)
				out = append(out, t.makeChunk(map[string]any{"reasoning_content": txt}, nil))
			}
		case "input_json_delta":
			part, _ := delta["partial_json"].(string)
			blkIdx, _ := asInt(ev["index"])
			if slot, ok := t.toolIndex[blkIdx]; ok && part != "" {
				out = append(out, t.makeChunk(map[string]any{
					"tool_calls": []map[string]any{{
						"index":    slot,
						"function": map[string]any{"arguments": part},
					}},
				}, nil))
			}
		}
	case "message_delta":
		if d, ok := ev["delta"].(map[string]any); ok {
			if sr, _ := d["stop_reason"].(string); sr != "" {
				t.finish = anthropicStopToOpenAI(sr)
			}
		}
		if u, ok := ev["usage"].(map[string]any); ok {
			for k, v := range u {
				t.usage[k] = v
			}
		}
	}
	return out
}

func (t *anthropicStreamTranslator) End() []map[string]any {
	fin := t.finish
	if fin == "" {
		if t.nextToolIndex > 0 {
			fin = "tool_calls"
		} else {
			fin = "stop"
		}
	}
	chunk := t.makeChunk(map[string]any{}, fin)
	if u := anthropicUsageToOpenAI(t.usage); u != nil {
		chunk["usage"] = u
	}
	return []map[string]any{chunk}
}

// -------------------- Chat Completions -> OpenAI /v1/responses --------------------

func buildResponsesRequest(cleanModel string, rawPayload []byte, stream bool) ([]byte, error) {
	var in map[string]any
	if err := json.Unmarshal(rawPayload, &in); err != nil {
		return nil, err
	}

	var instructions []string
	var inputItems []map[string]any

	rawMsgs, _ := in["messages"].([]any)
	for _, item := range rawMsgs {
		m, ok := item.(map[string]any)
		if !ok {
			continue
		}
		role, _ := m["role"].(string)
		switch role {
		case "system", "developer":
			if txt := extractPlainText(m["content"]); txt != "" {
				instructions = append(instructions, txt)
			}
		case "tool":
			callID, _ := m["tool_call_id"].(string)
			inputItems = append(inputItems, map[string]any{
				"type":    "function_call_output",
				"call_id": callID,
				"output":  extractPlainText(m["content"]),
			})
		case "assistant":
			if parts := toResponsesContentParts(m["content"], true); len(parts) > 0 {
				inputItems = append(inputItems, map[string]any{
					"type":    "message",
					"role":    "assistant",
					"content": parts,
				})
			}
			if tcs, ok := m["tool_calls"].([]any); ok {
				for idx, tcRaw := range tcs {
					tc, ok := tcRaw.(map[string]any)
					if !ok {
						continue
					}
					fn, _ := tc["function"].(map[string]any)
					callID, _ := tc["id"].(string)
					if callID == "" {
						callID = fmt.Sprintf("call_%d", idx)
					}
					name, _ := fn["name"].(string)
					args, _ := fn["arguments"].(string)
					if args == "" {
						args = "{}"
					}
					inputItems = append(inputItems, map[string]any{
						"type":      "function_call",
						"call_id":   callID,
						"name":      name,
						"arguments": args,
					})
				}
			}
		default:
			if parts := toResponsesContentParts(m["content"], false); len(parts) > 0 {
				inputItems = append(inputItems, map[string]any{
					"type":    "message",
					"role":    "user",
					"content": parts,
				})
			}
		}
	}

	out := map[string]any{
		"model":        cleanModel,
		"instructions": strings.Join(instructions, "\n\n"),
		"input":        inputItems,
		"store":        false,
		"stream":       stream,
	}
	if tools := toResponsesTools(in["tools"]); len(tools) > 0 {
		out["tools"] = tools
		if tc := toResponsesToolChoice(in["tool_choice"]); tc != nil {
			out["tool_choice"] = tc
		}
	}
	if effort, _ := in["reasoning_effort"].(string); strings.TrimSpace(effort) != "" {
		eff := strings.ToLower(strings.TrimSpace(effort))
		if eff == "ultra" {
			eff = "max"
		}
		out["reasoning"] = map[string]any{
			"effort":  eff,
			"summary": "auto",
		}
	}
	// Mirasim's Codex Responses endpoint omits max_output_tokens/temperature/top_p for gpt-* models.
	if !strings.HasPrefix(strings.ToLower(cleanModel), "gpt-") {
		if maxTok, ok := asInt(in["max_tokens"]); ok && maxTok > 0 {
			out["max_output_tokens"] = maxTok
		}
		if temp, ok := asFloat(in["temperature"]); ok {
			out["temperature"] = temp
		}
		if topP, ok := asFloat(in["top_p"]); ok {
			out["top_p"] = topP
		}
	}
	return json.Marshal(out)
}

func toResponsesContentParts(content any, isOutput bool) []map[string]any {
	textType := "input_text"
	if isOutput {
		textType = "output_text"
	}
	switch v := content.(type) {
	case string:
		if v == "" {
			return nil
		}
		return []map[string]any{{"type": textType, "text": v}}
	case []any:
		var out []map[string]any
		for _, pRaw := range v {
			p, ok := pRaw.(map[string]any)
			if !ok {
				continue
			}
			typ, _ := p["type"].(string)
			switch typ {
			case "text", "input_text", "output_text":
				if txt, _ := p["text"].(string); txt != "" {
					out = append(out, map[string]any{"type": textType, "text": txt})
				}
			case "image_url":
				if !isOutput {
					if u := extractImageURL(p["image_url"]); u != "" {
						out = append(out, map[string]any{"type": "input_image", "image_url": u})
					}
				}
			}
		}
		return out
	}
	return nil
}

func toResponsesTools(raw any) []map[string]any {
	arr, ok := raw.([]any)
	if !ok || len(arr) == 0 {
		return nil
	}
	var out []map[string]any
	for _, item := range arr {
		m, ok := item.(map[string]any)
		if !ok {
			continue
		}
		fn, _ := m["function"].(map[string]any)
		if fn == nil {
			continue
		}
		name, _ := fn["name"].(string)
		if name == "" {
			continue
		}
		desc, _ := fn["description"].(string)
		params := fn["parameters"]
		if params == nil {
			params = map[string]any{"type": "object", "properties": map[string]any{}}
		}
		t := map[string]any{
			"type":       "function",
			"name":       name,
			"parameters": params,
		}
		if desc != "" {
			t["description"] = desc
		}
		out = append(out, t)
	}
	return out
}

func toResponsesToolChoice(raw any) any {
	switch v := raw.(type) {
	case string:
		if v == "auto" || v == "none" || v == "required" {
			return v
		}
	case map[string]any:
		if fn, ok := v["function"].(map[string]any); ok {
			if name, _ := fn["name"].(string); name != "" {
				return map[string]any{"type": "function", "name": name}
			}
		}
	}
	return nil
}

type respToolSlot struct {
	slot      int
	id        string
	name      string
	args      string
	sent      int
	announced bool
}

type responsesStreamTranslator struct {
	id            string
	model         string
	created       int64
	roleSent      bool
	sawToolCall   bool
	nextToolIndex int
	tools         map[string]*respToolSlot
	streamed      map[string]bool
	finish        string
	usage         map[string]any
}

func newResponsesStreamTranslator(id, model string, created int64) *responsesStreamTranslator {
	return &responsesStreamTranslator{
		id:       id,
		model:    model,
		created:  created,
		tools:    map[string]*respToolSlot{},
		streamed: map[string]bool{},
	}
}

func (t *responsesStreamTranslator) makeChunk(delta map[string]any, finish any) map[string]any {
	return map[string]any{
		"id":      t.id,
		"object":  "chat.completion.chunk",
		"created": t.created,
		"model":   t.model,
		"choices": []map[string]any{{
			"index":         0,
			"delta":         delta,
			"finish_reason": finish,
		}},
	}
}

func (t *responsesStreamTranslator) ensureRole(out *[]map[string]any) {
	if !t.roleSent {
		t.roleSent = true
		*out = append(*out, t.makeChunk(map[string]any{"role": "assistant", "content": ""}, nil))
	}
}

func (t *responsesStreamTranslator) slotFor(itemID string, item map[string]any, out *[]map[string]any) *respToolSlot {
	if itemID == "" {
		return nil
	}
	s := t.tools[itemID]
	if s == nil {
		callID, _ := item["call_id"].(string)
		if callID == "" {
			callID = itemID
		}
		name, _ := item["name"].(string)
		s = &respToolSlot{slot: t.nextToolIndex, id: callID, name: name}
		t.nextToolIndex++
		t.tools[itemID] = s
	}
	if s.name == "" && item != nil {
		s.name, _ = item["name"].(string)
	}
	if item != nil {
		if cid, _ := item["call_id"].(string); cid != "" {
			s.id = cid
		}
	}
	if !s.announced && s.name != "" {
		s.announced = true
		t.sawToolCall = true
		t.ensureRole(out)
		*out = append(*out, t.makeChunk(map[string]any{
			"tool_calls": []map[string]any{{
				"index": s.slot,
				"id":    s.id,
				"type":  "function",
				"function": map[string]any{
					"name":      s.name,
					"arguments": "",
				},
			}},
		}, nil))
	}
	return s
}

func (t *responsesStreamTranslator) pushArgs(s *respToolSlot, appendPart string, whole string, out *[]map[string]any) {
	if appendPart != "" {
		s.args += appendPart
	} else if len(whole) >= len(s.args) && whole != "" {
		s.args = whole
	}
	if !s.announced || len(s.args) <= s.sent {
		return
	}
	diff := s.args[s.sent:]
	s.sent = len(s.args)
	*out = append(*out, t.makeChunk(map[string]any{
		"tool_calls": []map[string]any{{
			"index":    s.slot,
			"function": map[string]any{"arguments": diff},
		}},
	}, nil))
}

func (t *responsesStreamTranslator) Push(ev map[string]any) []map[string]any {
	var out []map[string]any
	typ, _ := ev["type"].(string)
	item, _ := ev["item"].(map[string]any)
	itemID, _ := ev["item_id"].(string)
	if itemID == "" && item != nil {
		itemID, _ = item["id"].(string)
	}

	switch typ {
	case "response.output_item.added":
		if item != nil {
			iType, _ := item["type"].(string)
			if iType == "function_call" || iType == "custom_tool_call" {
				t.slotFor(itemID, item, &out)
			}
		}
	case "response.output_text.delta":
		if d, _ := ev["delta"].(string); d != "" {
			t.ensureRole(&out)
			t.streamed[itemID] = true
			out = append(out, t.makeChunk(map[string]any{"content": d}, nil))
		}
	case "response.reasoning_summary_text.delta", "response.reasoning_text.delta":
		if d, _ := ev["delta"].(string); d != "" {
			t.ensureRole(&out)
			t.streamed[itemID] = true
			out = append(out, t.makeChunk(map[string]any{"reasoning_content": d}, nil))
		}
	case "response.function_call_arguments.delta":
		s := t.slotFor(itemID, item, &out)
		if d, _ := ev["delta"].(string); s != nil && d != "" {
			t.streamed[itemID] = true
			t.pushArgs(s, d, "", &out)
		}
	case "response.function_call_arguments.done":
		s := t.slotFor(itemID, item, &out)
		if args, _ := ev["arguments"].(string); s != nil {
			t.pushArgs(s, "", args, &out)
		}
	case "response.output_item.done":
		if item != nil {
			iType, _ := item["type"].(string)
			if iType == "function_call" || iType == "custom_tool_call" {
				if s := t.slotFor(itemID, item, &out); s != nil {
					args, _ := item["arguments"].(string)
					if args == "" {
						args = "{}"
					}
					t.pushArgs(s, "", args, &out)
				}
			} else if !t.streamed[itemID] && iType == "message" {
				if txt := extractPlainText(item["content"]); txt != "" {
					t.ensureRole(&out)
					out = append(out, t.makeChunk(map[string]any{"content": txt}, nil))
				}
			}
		}
	case "response.completed", "response.incomplete":
		if rObj, ok := ev["response"].(map[string]any); ok {
			if u, ok := rObj["usage"].(map[string]any); ok {
				t.usage = u
			}
			status, _ := rObj["status"].(string)
			if status == "incomplete" {
				t.finish = "length"
			} else {
				t.finish = "stop"
			}
		}
	}
	return out
}

func responsesUsageToOpenAI(u map[string]any) map[string]any {
	if len(u) == 0 {
		return nil
	}
	inTok, _ := asInt(u["input_tokens"])
	outTok, _ := asInt(u["output_tokens"])
	totTok, _ := asInt(u["total_tokens"])
	if totTok == 0 {
		totTok = inTok + outTok
	}
	if inTok == 0 && outTok == 0 {
		return nil
	}
	res := map[string]any{
		"prompt_tokens":     inTok,
		"completion_tokens": outTok,
		"total_tokens":      totTok,
	}
	if details, ok := u["input_tokens_details"].(map[string]any); ok {
		if cached, _ := asInt(details["cached_tokens"]); cached > 0 {
			res["prompt_tokens_details"] = map[string]any{"cached_tokens": cached}
		}
	}
	return res
}

func (t *responsesStreamTranslator) End() []map[string]any {
	fin := t.finish
	if t.sawToolCall {
		fin = "tool_calls"
	} else if fin == "" {
		fin = "stop"
	}
	chunk := t.makeChunk(map[string]any{}, fin)
	if u := responsesUsageToOpenAI(t.usage); u != nil {
		chunk["usage"] = u
	}
	return []map[string]any{chunk}
}

func collectResponsesStreamToCompletion(body io.Reader, chatID, model string, created int64) ([]byte, error) {
	tr := newResponsesStreamTranslator(chatID, model, created)
	var contentBuf, reasonBuf strings.Builder
	scanner := bufio.NewScanner(body)
	scanner.Buffer(make([]byte, 64*1024), 16*1024*1024)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if !strings.HasPrefix(line, "data:") {
			continue
		}
		data := strings.TrimSpace(line[5:])
		if data == "" || data == "[DONE]" {
			continue
		}
		var ev map[string]any
		if json.Unmarshal([]byte(data), &ev) != nil {
			continue
		}
		for _, ch := range tr.Push(ev) {
			choices, _ := ch["choices"].([]map[string]any)
			if len(choices) == 0 {
				continue
			}
			delta, _ := choices[0]["delta"].(map[string]any)
			if c, _ := delta["content"].(string); c != "" {
				contentBuf.WriteString(c)
			}
			if r, _ := delta["reasoning_content"].(string); r != "" {
				reasonBuf.WriteString(r)
			}
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	endChunks := tr.End()
	finish := "stop"
	var usage any
	if len(endChunks) > 0 {
		if choices, ok := endChunks[0]["choices"].([]map[string]any); ok && len(choices) > 0 {
			if f, _ := choices[0]["finish_reason"].(string); f != "" {
				finish = f
			}
		}
		usage = endChunks[0]["usage"]
	}

	var toolCalls []map[string]any
	if len(tr.tools) > 0 {
		slots := make([]*respToolSlot, tr.nextToolIndex)
		for _, s := range tr.tools {
			if s.slot >= 0 && s.slot < len(slots) {
				slots[s.slot] = s
			}
		}
		for _, s := range slots {
			if s == nil || s.name == "" {
				continue
			}
			args := s.args
			if args == "" {
				args = "{}"
			}
			toolCalls = append(toolCalls, map[string]any{
				"index": len(toolCalls),
				"id":    s.id,
				"type":  "function",
				"function": map[string]any{
					"name":      s.name,
					"arguments": args,
				},
			})
		}
	}

	msg := map[string]any{
		"role":    "assistant",
		"content": nilIfEmpty(contentBuf.String()),
	}
	if reasonBuf.Len() > 0 {
		msg["reasoning_content"] = reasonBuf.String()
	}
	if len(toolCalls) > 0 {
		msg["tool_calls"] = toolCalls
		finish = "tool_calls"
	}
	out := map[string]any{
		"id":      chatID,
		"object":  "chat.completion",
		"created": created,
		"model":   model,
		"choices": []map[string]any{{
			"index":         0,
			"message":       msg,
			"finish_reason": finish,
		}},
	}
	if usage != nil {
		out["usage"] = usage
	}
	return json.Marshal(out)
}

// -------------------- Small JSON Helpers --------------------

func extractPlainText(content any) string {
	switch v := content.(type) {
	case string:
		return v
	case []any:
		var sb strings.Builder
		for _, item := range v {
			switch p := item.(type) {
			case string:
				sb.WriteString(p)
			case map[string]any:
				if txt, _ := p["text"].(string); txt != "" {
					sb.WriteString(txt)
				}
			}
		}
		return sb.String()
	}
	return ""
}

func extractImageURL(raw any) string {
	switch v := raw.(type) {
	case string:
		return strings.TrimSpace(v)
	case map[string]any:
		u, _ := v["url"].(string)
		return strings.TrimSpace(u)
	}
	return ""
}

func extractStopSlice(raw any) []string {
	switch v := raw.(type) {
	case string:
		if v != "" {
			return []string{v}
		}
	case []any:
		var out []string
		for _, item := range v {
			if s, ok := item.(string); ok && s != "" {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}

func asInt(v any) (int, bool) {
	switch n := v.(type) {
	case float64:
		return int(n), true
	case int:
		return n, true
	case int64:
		return int(n), true
	case json.Number:
		if i, err := n.Int64(); err == nil {
			return int(i), true
		}
	}
	return 0, false
}

func asFloat(v any) (float64, bool) {
	switch n := v.(type) {
	case float64:
		return n, true
	case int:
		return float64(n), true
	case json.Number:
		if f, err := n.Float64(); err == nil {
			return f, true
		}
	}
	return 0, false
}

func nilIfEmpty(s string) any {
	if s == "" {
		return nil
	}
	return s
}
