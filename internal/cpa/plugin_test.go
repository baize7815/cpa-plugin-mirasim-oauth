package cpa

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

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

	anthBytes, err := buildAnthropicRequest("claude-sonnet-5", chatReq, true)
	if err != nil {
		t.Fatalf("buildAnthropicRequest: %v", err)
	}
	var anthDoc map[string]any
	if err := json.Unmarshal(anthBytes, &anthDoc); err != nil {
		t.Fatalf("unmarshal anthropic req: %v", err)
	}
	if anthDoc["model"] != "claude-sonnet-5" || anthDoc["stream"] != true {
		t.Fatalf("unexpected anthropic doc: %s", string(anthBytes))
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
