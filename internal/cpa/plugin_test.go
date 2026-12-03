package cpa

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/baize7815/cpa-plugin-mirasim-oauth/internal/pluginabi"
	"github.com/baize7815/cpa-plugin-mirasim-oauth/internal/pluginapi"
)

func TestMirasimSignatureGoldenVector(t *testing.T) {
	seed := bytes.Repeat([]byte{7}, 32)
	meta := map[string]string{"x-mirasim-probe": "usage"}
	body := []byte(`{"hello":"world"}`)

	sig, err := signCanonicalMirasim(
		seed,
		"POST",
		"/v1/device/session",
		"1700000000000",
		"nonce1234567",
		"dev_abc123456789012345",
		"0.0.857",
		"tok_test",
		meta,
		body,
	)
	if err != nil {
		t.Fatalf("signCanonicalMirasim failed: %v", err)
	}
	gotSig := base64.RawURLEncoding.EncodeToString(sig)
	const wantSig = "i6ug_tJAHfpPfiK8oLnfLunfHOUEqPjE_1KkxjdIexIpngfeItmC1A5rWOSkfjI9bNkLBDKdKcocw-5ZdIAJDg"
	if gotSig != wantSig {
		t.Fatalf("signature mismatch:\ngot:  %s\nwant: %s", gotSig, wantSig)
	}
}

func TestDeviceIdentityRoundTrip(t *testing.T) {
	dev, err := generateDeviceIdentity()
	if err != nil {
		t.Fatalf("generateDeviceIdentity: %v", err)
	}
	if len(dev.DeviceID) != 22 {
		t.Fatalf("DeviceID len = %d, want 22 (%q)", len(dev.DeviceID), dev.DeviceID)
	}
	parsed, err := parseDeviceIdentity(dev.PrivateKeyPEM)
	if err != nil {
		t.Fatalf("parseDeviceIdentity: %v", err)
	}
	if parsed.DeviceID != dev.DeviceID || parsed.PublicKeyB64 != dev.PublicKeyB64 || !bytes.Equal(parsed.Seed, dev.Seed) {
		t.Fatalf("round-trip identity mismatch: %+v vs %+v", parsed, dev)
	}
}

func TestAnthropicAndResponsesBridge(t *testing.T) {
	chatReq := []byte(`{
		"model":"claude-sonnet-5",
		"messages":[
			{"role":"system","content":"be concise"},
			{"role":"user","content":"hello"},
			{"role":"assistant","content":null,"tool_calls":[{"id":"call_1","type":"function","function":{"name":"lookup","arguments":"{\"q\":\"go\"}"}}]},
			{"role":"tool","tool_call_id":"call_1","content":"ok"}
		],
		"max_tokens":1024,
		"tools":[{"type":"function","function":{"name":"lookup","description":"search","parameters":{"type":"object"}}}]
	}`)

	anthBytes, err := buildAnthropicRequest("claude-sonnet-5-5", chatReq, true, strings.Repeat("a", 64), "11111111-2222-4333-8444-555555555555")
	if err != nil {
		t.Fatalf("buildAnthropicRequest: %v", err)
	}
	var anthDoc map[string]any
	if err := json.Unmarshal(anthBytes, &anthDoc); err != nil {
		t.Fatalf("unmarshal anthropic req: %v", err)
	}
	if anthDoc["model"] != "claude-sonnet-5-5" || anthDoc["stream"] != true {
		t.Fatalf("unexpected anthropic doc: %s", string(anthBytes))
	}
	if _, hasTemp := anthDoc["temperature"]; hasTemp {
		t.Fatalf("claude family must omit temperature: %s", string(anthBytes))
	}
	if gotFP := computeClaudeBillingFingerprint("Reply with OK.", "2.1.292"); gotFP != "61d" {
		t.Fatalf("computeClaudeBillingFingerprint = %q, want 61d", gotFP)
	}

	respBytes, err := buildResponsesRequest("gpt-6-astra", chatReq, true)
	if err != nil {
		t.Fatalf("buildResponsesRequest: %v", err)
	}
	var respDoc map[string]any
	if err := json.Unmarshal(respBytes, &respDoc); err != nil {
		t.Fatalf("unmarshal responses req: %v", err)
	}
	if _, hasMax := respDoc["max_output_tokens"]; hasMax {
		t.Fatalf("gpt-* responses payload must omit max_output_tokens: %s", string(respBytes))
	}
	if respDoc["store"] != false || respDoc["stream"] != true {
		t.Fatalf("unexpected store/stream in responses payload: %s", string(respBytes))
	}

	sse := strings.Join([]string{
		`data: {"type":"response.reasoning_summary_text.delta","item_id":"rs_1","delta":"thinking..."}`,
		`data: {"type":"response.output_text.delta","item_id":"msg_1","delta":"Hello world"}`,
		`data: {"type":"response.completed","response":{"status":"completed","usage":{"input_tokens":12,"output_tokens":5,"total_tokens":17}}}`,
		`data: [DONE]`,
	}, "\n")
	compBytes, err := collectResponsesStreamToCompletion(strings.NewReader(sse), "chatcmpl_test", "gpt-6-astra", 1700000000)
	if err != nil {
		t.Fatalf("collectResponsesStreamToCompletion: %v", err)
	}
	var comp struct {
		Choices []struct {
			Message struct {
				Content          string `json:"content"`
				ReasoningContent string `json:"reasoning_content"`
			} `json:"message"`
		} `json:"choices"`
	}
	if err := json.Unmarshal(compBytes, &comp); err != nil {
		t.Fatalf("unmarshal completion: %v", err)
	}
	if len(comp.Choices) != 1 || comp.Choices[0].Message.Content != "Hello world" || comp.Choices[0].Message.ReasoningContent != "thinking..." {
		t.Fatalf("unexpected completion output: %s", string(compBytes))
	}
}

func TestCloudOAuthCallbackFileAndParse(t *testing.T) {
	dir := t.TempDir()
	state := "state_cloud_test_12345"
	cbFile := filepath.Join(dir, ".oauth-mirasim-"+state+".oauth")
	if err := os.WriteFile(cbFile, []byte(`{"code":"code_abc","state":"`+state+`"}`), 0o600); err != nil {
		t.Fatalf("write oauth file: %v", err)
	}
	code, errMsg, ok := readCPAOAuthCallbackFile(dir, state)
	if !ok || code != "code_abc" || errMsg != "" {
		t.Fatalf("readCPAOAuthCallbackFile = (%q, %q, %v), want code_abc", code, errMsg, ok)
	}
	if _, err := os.Stat(cbFile); !os.IsNotExist(err) {
		t.Fatalf("expected temp callback file to be removed after read")
	}

	p := NewPlugin(nil)
	parseReq, _ := json.Marshal(pluginapi.AuthParseRequest{
		FileName: "mirasim-demo.json",
		RawJSON:  []byte(`{"type":"mirasim","account_id":"mirasim-demo","display_name":"Account 1","token":"tok1"}`),
	})
	rawOut, err := p.handleAuthParse(parseReq)
	if err != nil {
		t.Fatalf("handleAuthParse: %v", err)
	}
	out := rawOut.(pluginapi.AuthParseResponse)
	if !out.Handled || out.Auth.ID != "mirasim-demo" || out.Auth.Provider != ProviderID {
		t.Fatalf("unexpected parse response: %+v", out)
	}
}

func TestMirasimSealGoldenVector(t *testing.T) {
	pubBytes, err := base64.StdEncoding.DecodeString(defaultRelaySealPubKeyB64)
	if err != nil {
		t.Fatalf("decode pubkey: %v", err)
	}
	ephPriv := bytes.Repeat([]byte{7}, 32)
	nonce := bytes.Repeat([]byte{3}, 12)
	plaintext := []byte(`{"test":"hello"}`)
	aad := []byte("mrs-seal-v1\nPOST\n/v1/messages")

	sealed, err := sealMirasimWithKeys(pubBytes, ephPriv, nonce, plaintext, aad)
	if err != nil {
		t.Fatalf("sealMirasimWithKeys: %v", err)
	}
	gotHex := hex.EncodeToString(sealed)
	const wantHex = "13be4feaeaf204c7fd3358fc9c00721881d174278128227ec674f37f7fe97b6d03030303030303030303030366dd76516151bcdb7e349ac5177c51617f8cfc174006b146380c6a6ca1d078d8"
	if gotHex != wantHex {
		t.Fatalf("mrs-seal-v1 golden mismatch:\ngot:  %s\nwant: %s", gotHex, wantHex)
	}

	dev, err := generateDeviceIdentity()
	if err != nil {
		t.Fatalf("generateDeviceIdentity: %v", err)
	}
	hdrs, err := signAndSealModelHeaders(dev, "POST", "/v1/messages", "ticket_123", "0.0.857", "sess_1", "claude", []byte(`{}`))
	if err != nil {
		t.Fatalf("signAndSealModelHeaders: %v", err)
	}
	if hdrs[hdrMirasimEnc] == "" || hdrs[hdrMirasimClient] != "0.0.857" {
		t.Fatalf("expected x-mirasim-enc and x-mirasim-client, got: %+v", hdrs)
	}
	if _, leaked := hdrs[hdrMirasimSig]; leaked {
		t.Fatalf("unsealed x-mirasim-sig must not remain in headers: %+v", hdrs)
	}
}

func TestLimitsNumericResetAtAndHostAuthList(t *testing.T) {
	rawLimits := []byte(`{"paid":true,"degraded":false,"windows":[{"name":"5h","budget":100,"used":12.5,"reset_at":1764800000,"model_scoped":false},{"name":"30d","budget":500,"used":50,"reset_at":"2026-12-31T00:00:00Z","model_scoped":false}]}`)
	var parsed limitsResponse
	if err := json.Unmarshal(rawLimits, &parsed); err != nil {
		t.Fatalf("unmarshal limitsResponse with numeric reset_at failed: %v", err)
	}
	if len(parsed.Windows) != 2 || parsed.Windows[0].ResetAt != "2025-12-03T22:13:20Z" || parsed.Windows[1].ResetAt != "2026-12-31T00:00:00Z" {
		t.Fatalf("unexpected parsed windows: %+v", parsed.Windows)
	}

	p := NewPlugin(func(method string, payload []byte) ([]byte, error) {
		switch method {
		case pluginabi.MethodHostAuthList:
			return []byte(`{"ok":true,"result":{"files":[{"auth_index":"idx_1","name":"mirasim-6ebca3d2.json","provider":"mirasim","type":"mirasim","disabled":false}]}}`), nil
		case pluginabi.MethodHostAuthGet:
			var req map[string]any
			_ = json.Unmarshal(payload, &req)
			if req["auth_index"] != "idx_1" {
				t.Fatalf("expected auth_index=idx_1, got %+v", req)
			}
			return []byte(`{"ok":true,"result":{"auth_index":"idx_1","name":"mirasim-6ebca3d2.json","json":{"type":"mirasim","account_id":"mirasim-6ebca3d2","display_name":"Test User","token":"tok_abc"}}}`), nil
		default:
			return []byte(`{"ok":false}`), nil
		}
	})
	docs := p.listStoredCredentials("cb_1")
	if len(docs) != 1 || docs[0].AccountID != "mirasim-6ebca3d2" || docs[0].DisplayName != "Test User" {
		t.Fatalf("unexpected listStoredCredentials result: %+v", docs)
	}
}

func TestLiveCatalogMergeAndCleanModelName(t *testing.T) {
	catalog := []remoteCatalogItem{
		{ID: "claude-sonnet-5-5", MaxInputTokens: 1000000},
		{ID: "claude-sonnet-5", MaxInputTokens: 1000000},
		{ID: "gpt-6-sol", MaxInputTokens: 872000},
		{ID: "gpt-6-sol-paid", MaxInputTokens: 872000},
		{ID: "kimi-code/k3", MaxInputTokens: 1048576},
	}
	roster := &rosterResponse{
		Version:   "1",
		Withdrawn: []string{"claude-sonnet-5"},
		Models: map[string]rosterSpecJSON{
			"claude-sonnet-5-5": {Label: "Claude Sonnet 5.5", MaxOutput: 128000, Effort: []string{"low", "medium", "high", "max"}},
		},
	}
	defs := mergeCatalogAndRoster(catalog, roster)
	if len(defs) != 3 {
		t.Fatalf("expected 3 active models (withdrawn claude-sonnet-5 & -paid excluded), got %d: %+v", len(defs), defs)
	}
	if defs[0].ID != "claude-sonnet-5-5" || defs[1].ID != "gpt-6-sol" || defs[2].ID != "kimi-code/k3" {
		t.Fatalf("unexpected merged model IDs: %+v", defs)
	}

	if got := CleanModelName("mirasim/kimi-code/k3", "mirasim"); got != "kimi-code/k3" {
		t.Fatalf("CleanModelName(mirasim/kimi-code/k3) = %q, want kimi-code/k3", got)
	}
	if got := CleanModelName("mirasim/kimi-k3", "mirasim"); got != "kimi-code/k3" {
		t.Fatalf("CleanModelName(mirasim/kimi-k3) = %q, want kimi-code/k3", got)
	}
	if got := CleanModelName("mirasim/claude-opus-5-5[1m](high)", "mirasim"); got != "claude-opus-5-5" {
		t.Fatalf("CleanModelName(claude-opus-5-5[1m](high)) = %q, want claude-opus-5-5", got)
	}

	// Ensure PascalCase StorageJSON in pluginapi.AuthModelRequest is properly decoded without network calls.
	authReqBytes, _ := json.Marshal(pluginapi.AuthModelRequest{
		AuthID:      "mirasim-demo",
		StorageJSON: []byte(`{"type":"mirasim","account_id":"mirasim-demo","token":"tok_offline"}`),
	})
	var decodedReq pluginapi.AuthModelRequest
	if err := json.Unmarshal(authReqBytes, &decodedReq); err != nil || len(decodedReq.StorageJSON) == 0 {
		t.Fatalf("AuthModelRequest StorageJSON failed to decode: %v", err)
	}
	for _, m := range StaticModels("mirasim") {
		if strings.HasSuffix(m.ID, "/claude-sonnet-5") {
			t.Fatalf("withdrawn claude-sonnet-5 must not appear in fallback models: %+v", m)
		}
	}
}
