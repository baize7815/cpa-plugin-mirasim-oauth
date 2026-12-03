package cpa

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/baize7815/cpa-plugin-mirasim-oauth/internal/pluginabi"
	"github.com/baize7815/cpa-plugin-mirasim-oauth/internal/pluginapi"
)

var (
	streamClient = &http.Client{}
	execClient   = &http.Client{Timeout: 10 * time.Minute}
)

type rpcExecutorRequest struct {
	pluginapi.ExecutorRequest
	StreamID       string `json:"stream_id,omitempty"`
	HostCallbackID string `json:"host_callback_id,omitempty"`
}

type rpcExecutorStreamResponse struct {
	Headers http.Header `json:"headers,omitempty"`
}

func parseRetryAfterSeconds(h http.Header) int {
	raw := strings.TrimSpace(h.Get("Retry-After"))
	if raw == "" {
		return 0
	}
	if sec, err := strconv.Atoi(raw); err == nil && sec > 0 {
		return sec
	}
	if t, err := http.ParseTime(raw); err == nil {
		if d := int(time.Until(t).Seconds()); d > 0 {
			return d
		}
	}
	return 0
}

func newUpstreamABIError(status int, hdr http.Header, body []byte) *pluginabi.Error {
	msg := strings.TrimSpace(truncate(string(body), 600))
	if msg == "" {
		msg = fmt.Sprintf("Mirasim upstream HTTP %d", status)
	}
	code := "upstream_error"
	retryable := status >= 500
	if status == http.StatusTooManyRequests {
		code = "rate_limited"
		retryable = true
	} else if status == http.StatusUnauthorized || status == http.StatusForbidden {
		code = "auth_error"
	}
	return &pluginabi.Error{
		Code:              code,
		Message:           msg,
		Retryable:         retryable,
		HTTPStatus:        status,
		RetryAfterSeconds: parseRetryAfterSeconds(hdr),
	}
}

func (p *Plugin) doRelayCall(rawModel, cleanModel string, chatPayload []byte, wantStream bool, storageJSON []byte) (wire string, resp *http.Response, err error) {
	cfg := p.Config()
	if cleanModel == "" {
		return "", nil, pluginabi.NewError("invalid_request", "missing model name", http.StatusBadRequest)
	}
	if len(chatPayload) == 0 {
		return "", nil, pluginabi.NewError("invalid_request", "empty request payload", http.StatusBadRequest)
	}

	cred, err := credentialFromStorage(storageJSON, cfg)
	if err != nil {
		return "", nil, pluginabi.NewError("auth_error", "Mirasim 凭据不可用: "+err.Error(), http.StatusUnauthorized)
	}

	wire = wireProtocolForModel(cleanModel)
	isClaudeFamily := strings.HasPrefix(strings.ToLower(cleanModel), "claude-")
	longContext := isClaudeFamily && strings.Contains(strings.ToLower(rawModel), "[1m]")

	for attempt := 0; attempt < 2; attempt++ {
		ticket, errTicket := ensureRelayTicket(cred, cfg.ClientVersion)
		if errTicket != nil {
			return "", nil, pluginabi.NewError("auth_error", "Mirasim 设备票据获取失败: "+errTicket.Error(), http.StatusUnauthorized)
		}

		sessionUUID := strings.TrimPrefix(ticket.SessionID, "mirasim_")
		if sessionUUID == "" {
			sessionUUID = newUUID()
		}
		deviceHex := sha256Hex([]byte(ticket.Device.DeviceID))

		var (
			upstreamPath  string
			upstreamQuery string
			upstreamBody  []byte
			upstreamSSE   bool
		)
		if wire == "responses" {
			// Mirasim relay always streams /v1/responses even when caller wants non-stream.
			upstreamPath = "/v1/responses"
			upstreamSSE = true
			upstreamBody, err = buildResponsesRequest(cleanModel, chatPayload, true)
		} else {
			upstreamPath = "/v1/messages"
			if isClaudeFamily {
				upstreamQuery = "?beta=true"
			}
			upstreamSSE = wantStream
			upstreamBody, err = buildAnthropicRequest(cleanModel, chatPayload, wantStream, deviceHex, sessionUUID)
		}
		if err != nil {
			return "", nil, pluginabi.NewError("invalid_request", "转换请求载荷失败: "+err.Error(), http.StatusBadRequest)
		}

		agent := agentForModel(cleanModel)
		sigHeaders, errSig := signAndSealModelHeaders(ticket.Device, http.MethodPost, upstreamPath, ticket.Token, cfg.ClientVersion, "mirasim_"+sessionUUID, agent, upstreamBody)
		if errSig != nil {
			return "", nil, pluginabi.NewError("sign_error", "Mirasim 请求签名失败: "+errSig.Error(), http.StatusInternalServerError)
		}

		client := execClient
		if upstreamSSE {
			client = streamClient
		}
		req, errReq := http.NewRequestWithContext(p.ctx, http.MethodPost, cred.relayBaseURL+upstreamPath+upstreamQuery, bytes.NewReader(upstreamBody))
		if errReq != nil {
			return "", nil, errReq
		}
		req.Header.Set("Authorization", "Bearer "+ticket.Token)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept-Encoding", "identity")
		if wire == "responses" {
			req.Header.Set("User-Agent", "codex_cli_rs/0.114.0")
		} else if isClaudeFamily {
			betas := claudeDefaultBetas
			if longContext {
				betas += ",context-1m-2025-08-07"
			}
			req.Header.Set("User-Agent", "claude-cli/"+claudeSDKVersion+" (external, sdk-cli)")
			req.Header.Set("X-App", "cli")
			req.Header.Set("X-Claude-Code-Session-Id", sessionUUID)
			req.Header.Set("Anthropic-Version", "2023-06-01")
			req.Header.Set("Anthropic-Beta", betas)
			req.Header.Set("Anthropic-Dangerous-Direct-Browser-Access", "true")
			req.Header.Set("X-Stainless-Lang", "js")
			req.Header.Set("X-Stainless-Package-Version", "0.128.0")
			req.Header.Set("X-Stainless-Retry-Count", "0")
			req.Header.Set("X-Stainless-Runtime", "node")
			req.Header.Set("X-Stainless-Runtime-Version", "v26.3.0")
			req.Header.Set("X-Stainless-OS", "MacOS")
			req.Header.Set("X-Stainless-Arch", "arm64")
		} else {
			req.Header.Set("User-Agent", hostUserAgent(cfg.ClientVersion))
			req.Header.Set("Anthropic-Version", "2023-06-01")
		}
		if upstreamSSE {
			req.Header.Set("Accept", "text/event-stream")
		} else {
			req.Header.Set("Accept", "application/json")
		}
		for k, v := range sigHeaders {
			req.Header.Set(k, v)
		}

		httpResp, errDo := client.Do(req)
		if errDo != nil {
			return "", nil, errDo
		}
		if (httpResp.StatusCode == http.StatusUnauthorized || httpResp.StatusCode == http.StatusForbidden) && attempt == 0 {
			httpResp.Body.Close()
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
		return wire, httpResp, nil
	}
	return "", nil, pluginabi.NewError("auth_error", "Mirasim 上游鉴权失败", http.StatusUnauthorized)
}

func (p *Plugin) handleExecute(raw []byte) (any, error) {
	var req pluginapi.ExecutorRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		return nil, fmt.Errorf("decode executor.execute: %w", err)
	}
	payload := req.Payload
	if len(payload) == 0 {
		payload = req.OriginalRequest
	}
	cleanModel := CleanModelName(req.Model, p.Config().ModelPrefix)
	wire, resp, err := p.doRelayCall(req.Model, cleanModel, payload, false, req.StorageJSON)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		errBody, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		return nil, newUpstreamABIError(resp.StatusCode, resp.Header, errBody)
	}

	chatID := "chatcmpl_" + randomBase64URL(12)
	created := time.Now().Unix()

	var outBytes []byte
	if wire == "responses" {
		outBytes, err = collectResponsesStreamToCompletion(resp.Body, chatID, cleanModel, created)
	} else {
		body, readErr := io.ReadAll(io.LimitReader(resp.Body, 64<<20))
		if readErr != nil {
			return nil, readErr
		}
		outBytes, err = convertAnthropicNonStream(body, chatID, cleanModel, created)
	}
	if err != nil {
		return nil, err
	}
	headers := http.Header{}
	headers.Set("Content-Type", "application/json")
	return pluginapi.ExecutorResponse{Payload: outBytes, Headers: headers}, nil
}

func (p *Plugin) handleExecuteStream(raw []byte) (any, error) {
	var req rpcExecutorRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		return nil, fmt.Errorf("decode executor.execute_stream: %w", err)
	}
	payload := req.Payload
	if len(payload) == 0 {
		payload = req.OriginalRequest
	}
	cleanModel := CleanModelName(req.Model, p.Config().ModelPrefix)
	wire, resp, err := p.doRelayCall(req.Model, cleanModel, payload, true, req.StorageJSON)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		errBody, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		resp.Body.Close()
		return nil, newUpstreamABIError(resp.StatusCode, resp.Header, errBody)
	}

	headers := http.Header{}
	headers.Set("Content-Type", "text/event-stream")
	headers.Set("Cache-Control", "no-cache")
	headers.Set("Connection", "keep-alive")
	streamID := strings.TrimSpace(req.StreamID)
	if streamID == "" {
		streamID = newUUID()
	}

	go func() {
		defer resp.Body.Close()
		chatID := "chatcmpl_" + randomBase64URL(12)
		created := time.Now().Unix()

		var tr sseChunkTranslator
		if wire == "responses" {
			tr = newResponsesStreamTranslator(chatID, cleanModel, created)
		} else {
			tr = newAnthropicStreamTranslator(chatID, cleanModel, created)
		}

		emitChunk := func(chunk map[string]any) error {
			b, errMarshal := json.Marshal(chunk)
			if errMarshal != nil {
				return errMarshal
			}
			frame := append([]byte("data: "), b...)
			frame = append(frame, '\n', '\n')
			return p.emitStreamChunk(streamID, frame)
		}

		scanner := bufio.NewScanner(resp.Body)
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
			for _, chunk := range tr.Push(ev) {
				if emitErr := emitChunk(chunk); emitErr != nil {
					_ = p.closeStream(streamID, emitErr)
					return
				}
			}
		}
		if scanErr := scanner.Err(); scanErr != nil {
			_ = p.closeStream(streamID, scanErr)
			return
		}
		for _, chunk := range tr.End() {
			if emitErr := emitChunk(chunk); emitErr != nil {
				_ = p.closeStream(streamID, emitErr)
				return
			}
		}
		_ = p.emitStreamChunk(streamID, []byte("data: [DONE]\n\n"))
		_ = p.closeStream(streamID, nil)
	}()

	return rpcExecutorStreamResponse{Headers: headers}, nil
}
