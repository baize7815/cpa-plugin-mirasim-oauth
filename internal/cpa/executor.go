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

func (p *Plugin) doRelayCall(cleanModel string, chatPayload []byte, wantStream bool, storageJSON []byte) (wire string, resp *http.Response, err error) {
	cfg := p.Config()
	if cleanModel == "" {
		return "", nil, pluginabi.NewError("invalid_request", "missing model name", http.StatusBadRequest)
	}
	if len(chatPayload) == 0 {
		return "", nil, pluginabi.NewError("invalid_request", "empty request payload", http.StatusBadRequest)
	}

	wire = wireProtocolForModel(cleanModel)
	var (
		upstreamPath string
		upstreamBody []byte
		upstreamSSE  bool
	)
	if wire == "responses" {
		// Mirasim relay always streams /v1/responses even when caller wants non-stream.
		upstreamPath = "/v1/responses"
		upstreamSSE = true
		upstreamBody, err = buildResponsesRequest(cleanModel, chatPayload, true)
	} else {
		upstreamPath = "/v1/messages"
		upstreamSSE = wantStream
		upstreamBody, err = buildAnthropicRequest(cleanModel, chatPayload, wantStream)
	}
	if err != nil {
		return "", nil, pluginabi.NewError("invalid_request", "转换请求载荷失败: "+err.Error(), http.StatusBadRequest)
	}

	cred, err := credentialFromStorage(storageJSON, cfg)
	if err != nil {
		return "", nil, pluginabi.NewError("auth_error", "Mirasim 凭据不可用: "+err.Error(), http.StatusUnauthorized)
	}

	for attempt := 0; attempt < 2; attempt++ {
		ticket, errTicket := ensureRelayTicket(cred, cfg.ClientVersion)
		if errTicket != nil {
			return "", nil, pluginabi.NewError("auth_error", "Mirasim 设备票据获取失败: "+errTicket.Error(), http.StatusUnauthorized)
		}
		agent := "claude"
		ua := "claude-cli/2.1.76 (external, cli)"
		if wire == "responses" {
			agent = "codex"
			ua = "codex_cli_rs/0.114.0"
		}
		sigHeaders, errSig := signAndSealModelHeaders(ticket.Device, http.MethodPost, upstreamPath, ticket.Token, cfg.ClientVersion, ticket.SessionID, agent, upstreamBody)
		if errSig != nil {
			return "", nil, pluginabi.NewError("sign_error", "Mirasim 请求签名失败: "+errSig.Error(), http.StatusInternalServerError)
		}

		client := execClient
		if upstreamSSE {
			client = streamClient
		}
		req, errReq := http.NewRequestWithContext(p.ctx, http.MethodPost, cred.relayBaseURL+upstreamPath, bytes.NewReader(upstreamBody))
		if errReq != nil {
			return "", nil, errReq
		}
		req.Header.Set("Authorization", "Bearer "+ticket.Token)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept-Encoding", "identity")
		req.Header.Set("User-Agent", ua)
		if wire == "anthropic" {
			req.Header.Set("anthropic-version", "2023-06-01")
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
	wire, resp, err := p.doRelayCall(cleanModel, payload, false, req.StorageJSON)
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
	wire, resp, err := p.doRelayCall(cleanModel, payload, true, req.StorageJSON)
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
