package cpa

import (
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"github.com/baize7815/cpa-plugin-mirasim-oauth/internal/pluginabi"
	"github.com/baize7815/cpa-plugin-mirasim-oauth/internal/pluginapi"
)

func resolveOAuthDir() string {
	for _, c := range []string{"../oauth", "../../oauth", "oauth", "auths", "../auths"} {
		if st, err := os.Stat(c); err == nil && st.IsDir() {
			return c
		}
	}
	return "../oauth"
}

func (p *Plugin) handleManagementRegister(_ []byte) (any, error) {
	return pluginapi.ManagementRegistrationResponse{
		Routes: []pluginapi.ManagementRoute{
			{Method: http.MethodGet, Path: "/v0/management/mirasim/api/state", Description: "Mirasim multi-account quota and model state"},
			{Method: http.MethodPost, Path: "/v0/management/mirasim/api/login-start", Description: "Start Mirasim web OAuth login flow"},
			{Method: http.MethodPost, Path: "/v0/management/mirasim/api/callback", Description: "Submit cloud OAuth callback URL"},
			{Method: http.MethodPost, Path: "/v0/management/mirasim/api/import", Description: "Import Mirasim config.json or refresh_token"},
		},
		Resources: []pluginapi.ResourceRoute{
			{Path: "/panel", Menu: "Mirasim", Description: "Mirasim 多账号轮询、云端网页登录与额度面板"},
			{Path: "/icon.png", Description: "Mirasim icon"},
		},
	}, nil
}

func (p *Plugin) handleManagementHandle(raw []byte) (any, error) {
	var req struct {
		pluginapi.ManagementRequest
		HostCallbackID string `json:"host_callback_id,omitempty"`
	}
	_ = json.Unmarshal(raw, &req)
	path := strings.ToLower(req.Path)
	if i := strings.IndexByte(path, '?'); i >= 0 {
		path = path[:i]
	}
	// Strict CPA route boundary: /v0/resource/plugins/... serves static assets ONLY.
	// All dynamic/credential-backed handlers require the authenticated /v0/management/ prefix.
	if strings.HasPrefix(path, "/v0/management/mirasim/api/") {
		switch {
		case strings.HasSuffix(path, "/api/state") && req.Method == http.MethodGet:
			return p.handlePanelState(req.HostCallbackID)
		case strings.HasSuffix(path, "/api/login-start") && req.Method == http.MethodPost:
			return p.handlePanelLoginStart()
		case strings.HasSuffix(path, "/api/callback") && req.Method == http.MethodPost:
			return p.handlePanelCallback(req.Body, req.HostCallbackID)
		case strings.HasSuffix(path, "/api/import") && req.Method == http.MethodPost:
			return p.handlePanelImport(req.Body, req.HostCallbackID)
		default:
			return jsonResponse(http.StatusNotFound, map[string]any{"error": "not found"}), nil
		}
	}
	if strings.HasSuffix(path, "/icon.png") {
		h := http.Header{}
		h.Set("Content-Type", "image/png")
		h.Set("Cache-Control", "public, max-age=3600")
		return pluginapi.ManagementResponse{StatusCode: http.StatusOK, Headers: h, Body: iconBytes()}, nil
	}
	h := http.Header{}
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	return pluginapi.ManagementResponse{StatusCode: http.StatusOK, Headers: h, Body: []byte(panelHTML)}, nil
}

func jsonResponse(status int, v any) pluginapi.ManagementResponse {
	b, _ := json.Marshal(v)
	h := http.Header{}
	h.Set("Content-Type", "application/json; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	return pluginapi.ManagementResponse{StatusCode: status, Headers: h, Body: b}
}

func (p *Plugin) saveCredentialViaHostOrDisk(hostCallbackID string, auth pluginapi.AuthData) error {
	saveReq := map[string]any{
		"name": auth.FileName,
		"json": json.RawMessage(auth.StorageJSON),
	}
	if hostCallbackID != "" {
		saveReq["host_callback_id"] = hostCallbackID
	}
	if respBytes, err := p.callHost(pluginabi.MethodHostAuthSave, saveReq); err == nil {
		var env pluginabi.Envelope
		if json.Unmarshal(respBytes, &env) == nil && env.OK {
			return nil
		}
	}
	dir := resolveOAuthDir()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, auth.FileName), auth.StorageJSON, 0o600)
}

func (p *Plugin) listStoredCredentials(hostCallbackID string) []credentialFile {
	var out []credentialFile
	seen := map[string]bool{}

	listReq := map[string]any{}
	if hostCallbackID != "" {
		listReq["host_callback_id"] = hostCallbackID
	}
	if rawResp, err := p.callHost(pluginabi.MethodHostAuthList, listReq); err == nil {
		type hostAuthEntry struct {
			AuthIndex string `json:"auth_index"`
			ID        string `json:"id"`
			Name      string `json:"name"`
			FileName  string `json:"file_name"`
			Path      string `json:"path"`
			Provider  string `json:"provider"`
			Type      string `json:"type"`
			Disabled  bool   `json:"disabled"`
		}
		var env struct {
			OK     bool `json:"ok"`
			Result struct {
				Files []hostAuthEntry `json:"files"`
				Auths []hostAuthEntry `json:"auths"`
			} `json:"result"`
		}
		if json.Unmarshal(rawResp, &env) == nil && env.OK {
			entries := append(env.Result.Files, env.Result.Auths...)
			for _, item := range entries {
				fileName := firstNonEmpty(item.Name, item.FileName, filepath.Base(item.Path))
				if !strings.EqualFold(item.Provider, ProviderID) &&
					!strings.EqualFold(item.Type, ProviderID) &&
					!strings.HasPrefix(strings.ToLower(fileName), ProviderID+"-") {
					continue
				}
				var rawDoc json.RawMessage
				if strings.TrimSpace(item.AuthIndex) != "" {
					getReq := map[string]any{"auth_index": strings.TrimSpace(item.AuthIndex)}
					if hostCallbackID != "" {
						getReq["host_callback_id"] = hostCallbackID
					}
					if rawGet, errGet := p.callHost(pluginabi.MethodHostAuthGet, getReq); errGet == nil {
						var getEnv struct {
							OK     bool `json:"ok"`
							Result struct {
								JSON json.RawMessage `json:"json"`
							} `json:"result"`
						}
						if json.Unmarshal(rawGet, &getEnv) == nil && getEnv.OK {
							rawDoc = getEnv.Result.JSON
						}
					}
				}
				if len(rawDoc) == 0 && strings.TrimSpace(item.Path) != "" {
					if b, errRead := os.ReadFile(item.Path); errRead == nil {
						rawDoc = b
					}
				}
				if len(rawDoc) > 0 {
					var doc credentialFile
					if json.Unmarshal(rawDoc, &doc) == nil {
						doc.Disabled = doc.Disabled || item.Disabled
						if doc.AccountID == "" && fileName != "" {
							doc.AccountID = strings.TrimSuffix(fileName, ".json")
						}
						key := firstNonEmpty(doc.AccountID, fileName, item.AuthIndex, item.ID)
						if !seen[key] {
							seen[key] = true
							out = append(out, doc)
						}
					}
				}
			}
		}
	}

	files, _ := filepath.Glob(filepath.Join(resolveOAuthDir(), ProviderID+"-*.json"))
	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		var doc credentialFile
		if json.Unmarshal(raw, &doc) != nil {
			continue
		}
		key := firstNonEmpty(doc.AccountID, filepath.Base(f))
		if !seen[key] {
			seen[key] = true
			out = append(out, doc)
		}
	}
	return out
}

type accountPanelItem struct {
	ID       string        `json:"id"`
	Name     string        `json:"name"`
	Email    string        `json:"email,omitempty"`
	Plan     string        `json:"plan"`
	Credits  *float64      `json:"credits,omitempty"`
	DeviceID string        `json:"deviceId,omitempty"`
	Kind     string        `json:"kind"`
	Disabled bool          `json:"disabled"`
	Windows  []limitWindow `json:"windows,omitempty"`
	Error    string        `json:"error,omitempty"`
}

func (p *Plugin) handlePanelState(hostCallbackID string) (any, error) {
	cfg := p.Config()
	docs := p.listStoredCredentials(hostCallbackID)
	accounts := make([]accountPanelItem, 0, len(docs))
	var firstActiveCred *credential

	for _, doc := range docs {
		rawDoc, _ := json.Marshal(doc)
		item := accountPanelItem{
			ID:       doc.AccountID,
			Name:     firstNonEmpty(doc.DisplayName, doc.Label, doc.Email, doc.AccountID),
			Email:    doc.Email,
			Plan:     firstNonEmpty(doc.Plan, "—"),
			DeviceID: doc.DeviceID,
			Kind:     firstNonEmpty(doc.AuthKind, "oauth"),
			Disabled: doc.Disabled,
		}
		if doc.Disabled {
			accounts = append(accounts, item)
			continue
		}
		cred, err := credentialFromStorage(rawDoc, cfg)
		if err != nil {
			item.Error = err.Error()
			accounts = append(accounts, item)
			continue
		}
		if firstActiveCred == nil {
			firstActiveCred = cred
		}
		if item.DeviceID == "" && cred.device != nil {
			item.DeviceID = cred.device.DeviceID
		}
		if cVal, ok := fetchCreditsRemaining(cred); ok {
			item.Credits = &cVal
		}
		limits, errLim := fetchLimits(cred, cfg.ClientVersion)
		if errLim != nil {
			item.Error = errLim.Error()
		} else {
			item.Windows = limits.Windows
			if item.Plan == "—" && limits.Paid != nil {
				if *limits.Paid {
					item.Plan = "Paid"
				} else {
					item.Plan = "Free"
				}
			}
		}
		accounts = append(accounts, item)
	}

	prefix := strings.Trim(strings.TrimSpace(cfg.ModelPrefix), "/")
	defs := defaultModelDefs
	if firstActiveCred != nil {
		defs = fetchDynamicModelDefs(firstActiveCred, cfg.ClientVersion)
	}
	models := buildModelInfos(defs, prefix)
	modelIDs := make([]string, 0, len(models))
	for _, m := range models {
		modelIDs = append(modelIDs, m.ID)
	}

	return jsonResponse(http.StatusOK, map[string]any{
		"accounts":      accounts,
		"modelCount":    len(models),
		"models":        modelIDs,
		"clientVersion": cfg.ClientVersion,
	}), nil
}

func (p *Plugin) handlePanelLoginStart() (any, error) {
	st, err := p.startLoginFlow()
	if err != nil {
		return jsonResponse(http.StatusInternalServerError, map[string]any{"error": err.Error()}), nil
	}
	return jsonResponse(http.StatusOK, map[string]any{
		"url":      st.loginURL,
		"state":    st.state,
		"deviceId": st.device.DeviceID,
	}), nil
}

func (p *Plugin) handlePanelCallback(body []byte, hostCallbackID string) (any, error) {
	var in struct {
		CallbackURL string `json:"callback_url"`
	}
	if err := json.Unmarshal(body, &in); err != nil {
		return jsonResponse(http.StatusBadRequest, map[string]any{"error": "无效的 JSON 请求"}), nil
	}
	state, err := SubmitCallbackInput(in.CallbackURL)
	if err != nil {
		return jsonResponse(http.StatusBadRequest, map[string]any{"error": err.Error()}), nil
	}
	loginMu.Lock()
	st := logins[state]
	loginMu.Unlock()
	if st == nil {
		return jsonResponse(http.StatusOK, map[string]any{"ok": true, "message": "回调已提交，正在由 CPA 轮询完成保存"}), nil
	}
	code, cbErr := st.getResult()
	if cbErr != "" {
		return jsonResponse(http.StatusBadRequest, map[string]any{"error": cbErr}), nil
	}
	auth, err := completeLoginWithCode(st, code)
	loginMu.Lock()
	delete(logins, state)
	loginMu.Unlock()
	st.closeServer()
	if err != nil {
		return jsonResponse(http.StatusBadGateway, map[string]any{"error": err.Error()}), nil
	}
	if errSave := p.saveCredentialViaHostOrDisk(hostCallbackID, auth); errSave != nil {
		return jsonResponse(http.StatusInternalServerError, map[string]any{"error": "保存凭据失败: " + errSave.Error()}), nil
	}
	return jsonResponse(http.StatusOK, map[string]any{
		"ok":       true,
		"account":  auth.Label,
		"fileName": auth.FileName,
	}), nil
}

func (p *Plugin) handlePanelImport(body []byte, hostCallbackID string) (any, error) {
	var in struct {
		Raw string `json:"raw"`
	}
	if err := json.Unmarshal(body, &in); err != nil || strings.TrimSpace(in.Raw) == "" {
		return jsonResponse(http.StatusBadRequest, map[string]any{"error": "请粘贴 config.json 内容或 refresh_token"}), nil
	}
	cfg := p.Config()
	rawText := strings.TrimSpace(in.Raw)

	var (
		accessTok  string
		refreshTok string
		dev        *deviceIdentity
	)

	if strings.HasPrefix(rawText, "{") {
		var parsed localMirasimConfig
		if json.Unmarshal([]byte(rawText), &parsed) == nil && parsed.Auth != nil {
			accessTok = strings.TrimSpace(parsed.Auth.Token)
			refreshTok = strings.TrimSpace(parsed.Auth.RefreshToken)
			if parsed.Device != nil && strings.TrimSpace(parsed.Device.PrivateKey) != "" {
				dev, _ = parseDeviceIdentity(parsed.Device.PrivateKey)
			}
		} else {
			var generic map[string]any
			if json.Unmarshal([]byte(rawText), &generic) == nil {
				accessTok, _ = generic["token"].(string)
				if accessTok == "" {
					accessTok, _ = generic["access_token"].(string)
				}
				refreshTok, _ = generic["refresh_token"].(string)
				if refreshTok == "" {
					refreshTok, _ = generic["refreshToken"].(string)
				}
				if pk, _ := generic["device_private_key"].(string); pk != "" {
					dev, _ = parseDeviceIdentity(pk)
				}
			}
		}
	} else if strings.Count(rawText, ".") == 2 && strings.HasPrefix(rawText, "eyJ") {
		accessTok = rawText
	} else {
		refreshTok = rawText
	}

	if (accessTok == "" || isJWTExpired(accessTok, 0)) && refreshTok != "" {
		newAcc, newRef, err := refreshIssuerToken(cfg.AuthBaseURL, refreshTok)
		if err != nil && accessTok == "" {
			return jsonResponse(http.StatusBadGateway, map[string]any{"error": "通过 refresh_token 换取令牌失败: " + err.Error()}), nil
		}
		if newAcc != "" {
			accessTok = newAcc
		}
		if newRef != "" {
			refreshTok = newRef
		}
	}
	if accessTok == "" {
		return jsonResponse(http.StatusBadRequest, map[string]any{"error": errors.New("未识别到有效的 token 或 refresh_token").Error()}), nil
	}

	auth, err := buildAuthDataFromTokens(accessTok, refreshTok, dev, cfg.AuthBaseURL, cfg.RelayBaseURL)
	if err != nil {
		return jsonResponse(http.StatusInternalServerError, map[string]any{"error": err.Error()}), nil
	}
	if errSave := p.saveCredentialViaHostOrDisk(hostCallbackID, auth); errSave != nil {
		return jsonResponse(http.StatusInternalServerError, map[string]any{"error": "保存凭据失败: " + errSave.Error()}), nil
	}
	return jsonResponse(http.StatusOK, map[string]any{
		"ok":       true,
		"account":  auth.Label,
		"fileName": auth.FileName,
	}), nil
}

const panelHTML = `<!doctype html>
<html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Mirasim OAuth 多账号面板</title>
<style>
:root{--bg:#0b0f16;--card:#121826;--line:#243047;--text:#e8eefc;--muted:#8b96ab;--accent:#60a5fa;--ok:#34d399;--warn:#fbbf24;--err:#f87171}
*{box-sizing:border-box}body{margin:0;background:radial-gradient(900px 420px at 20% -10%,rgba(96,165,250,.15),transparent 60%),var(--bg);color:var(--text);font:14px/1.55 "Segoe UI","Microsoft YaHei",system-ui}
.wrap{max-width:880px;margin:0 auto;padding:26px 18px 60px}
h1{font-size:21px;margin:0 0 6px;display:flex;align-items:center;gap:10px}
h2{font-size:15px;margin:0 0 10px}
.sub{color:var(--muted);font-size:13px;margin-bottom:18px}
.card{background:linear-gradient(180deg,#141b2b,#0f1420);border:1px solid var(--line);border-radius:14px;padding:16px 18px;margin-bottom:14px}
.row{display:flex;gap:8px;align-items:center;flex-wrap:wrap}
input,textarea{background:#0d121b;border:1px solid var(--line);color:var(--text);border-radius:9px;padding:8px 11px;width:100%;font:inherit}
textarea{min-height:74px;font-family:ui-monospace,Consolas,monospace;font-size:12px}
button{background:#1e293b;color:var(--text);border:1px solid #334155;border-radius:9px;padding:8px 14px;cursor:pointer;white-space:nowrap}
button.primary{background:#2563eb;border-color:#3b82f6}
.badge{display:inline-block;padding:2px 8px;border-radius:99px;font-size:11px;background:#1e293b;color:var(--muted)}
.bar{height:7px;background:#1e293b;border-radius:99px;overflow:hidden;margin-top:5px}
.bar>i{display:block;height:100%;background:var(--ok)}
.acct{border-top:1px solid var(--line);padding-top:12px;margin-top:12px}
.acct:first-child{border-top:none;padding-top:0;margin-top:0}
.muted{color:var(--muted);font-size:12px}
.chips{display:flex;flex-wrap:wrap;gap:6px;margin-top:8px}
.chip{background:#0d121b;border:1px solid var(--line);border-radius:7px;padding:3px 8px;font-size:12px;font-family:ui-monospace,Consolas,monospace}
</style></head><body><div class="wrap">
<h1>Mirasim OAuth 多账号与额度面板</h1>
<div class="sub">每个账号独立分配持久化 Ed25519 设备身份，由 CLIProxyAPI 自动多号负载均衡轮询。</div>

<div id="authBox" class="card" style="display:none">
  <h2>输入 CPA 管理密钥</h2>
  <div class="row"><input id="mgmtKey" type="password" autocomplete="current-password" style="flex:1" placeholder="输入 CLIProxyAPI management-key"><button type="button" onclick="toggleKeyVis(this)">显示</button><button class="primary" onclick="saveKey()">连接</button></div>
</div>

<div class="card">
  <h2>添加账号（适配云端服务器部署）</h2>
  <div class="row" style="margin-bottom:10px">
    <button class="primary" onclick="startWebLogin()">1. 生成网页登录链接</button>
    <button onclick="loadState()">刷新列表</button>
    <span id="loginMsg" class="muted"></span>
  </div>
  <div id="cbBox" style="display:none;margin-bottom:10px">
    <div class="muted" style="margin-bottom:6px">浏览器完成登录后会跳转至 <code>http://127.0.0.1:...</code>（云端部署本地打不开属正常现象），复制浏览器地址栏完整链接粘贴到下方：</div>
    <div class="row"><input id="cbUrl" style="flex:1" placeholder="http://127.0.0.1:xxxxx/callback/...?code=...&state=..."><button class="primary" onclick="submitCallback()">2. 完成绑定</button></div>
  </div>
  <details style="margin-top:8px">
    <summary class="muted" style="cursor:pointer">或者：直接粘贴本机 ~/.mirasim/config.json 或 refresh_token 导入账号</summary>
    <div style="margin-top:8px">
      <textarea id="importRaw" placeholder='粘贴 ~/.mirasim/config.json 全文（自动复用本机 device.privateKey 不占新槽位），或直接粘贴 refresh_token'></textarea>
      <div class="row" style="margin-top:8px"><button onclick="importAccount()">导入保存</button></div>
    </div>
  </details>
</div>

<div class="card">
  <h2>已接入账号池 (<span id="acctCount">0</span>)</h2>
  <div id="acctList" class="muted">加载中…</div>
</div>

<div class="card">
  <h2>可用模型 (<span id="modelCount">0</span>)</h2>
  <div id="modelList" class="chips"></div>
</div>
</div>
<script>
const KEY_NAMES=['cli-proxy-auth','cpa-auth','cpa-management-key','managementKey','management_key','management-key','secret-key','apiKey'];
function extractFromObj(o){
  if(!o||typeof o!=='object') return '';
  for(const k of ['managementKey','management_key','secretKey','secret_key','key','token','secret']){
    if(typeof o[k]==='string'&&o[k].trim()) return o[k].trim();
  }
  if(o.state&&typeof o.state==='object') return extractFromObj(o.state);
  return '';
}
function getKey(){
  for(const n of KEY_NAMES){
    const v=localStorage.getItem(n)||sessionStorage.getItem(n);
    if(!v) continue;
    try{const hit=extractFromObj(JSON.parse(v));if(hit) return hit;}catch(e){}
    if(v.length<200&&!v.startsWith('{')) return v;
  }
  for(const st of [localStorage,sessionStorage]){
    for(let i=0;i<st.length;i++){
      const k=st.key(i)||'';
      if(!/auth|key|cpa|proxy/i.test(k)) continue;
      const v=st.getItem(k);
      if(!v) continue;
      try{const hit=extractFromObj(JSON.parse(v));if(hit) return hit;}catch(e){}
    }
  }
  return '';
}
function toggleKeyVis(btn){const el=document.getElementById('mgmtKey');const show=el.type==='password';el.type=show?'text':'password';btn.textContent=show?'隐藏':'显示';}
function fmtTime(s){if(!s) return '';const d=new Date(s);return isNaN(d.getTime())?String(s):d.toLocaleString();}
function saveKey(){const v=document.getElementById('mgmtKey').value.trim();if(v){sessionStorage.setItem('managementKey',v);document.getElementById('authBox').style.display='none';loadState();}}
async function api(path,opts={}){
  const key=getKey();
  if(!key){document.getElementById('authBox').style.display='block';throw new Error('需要管理密钥');}
  const headers=Object.assign({'Authorization':'Bearer '+key,'Content-Type':'application/json'},opts.headers||{});
  const r=await fetch('/v0/management/mirasim/api/'+path,Object.assign({},opts,{headers}));
  if(r.status===401){document.getElementById('authBox').style.display='block';throw new Error('管理密钥无效');}
  return r.json();
}
function esc(s){return String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));}
async function startWebLogin(){
  const msg=document.getElementById('loginMsg');
  try{
    const d=await api('login-start',{method:'POST',body:'{}'});
    if(d.error){msg.textContent='失败：'+d.error;return;}
    document.getElementById('cbBox').style.display='block';
    msg.innerHTML='已生成授权链接（设备ID: <code>'+esc(d.deviceId)+'</code>）：<a href="'+esc(d.url)+'" target="_blank" style="color:#60a5fa">点击打开 Mirasim 登录页</a>';
    window.open(d.url,'_blank');
  }catch(e){msg.textContent=e.message;}
}
async function submitCallback(){
  const url=document.getElementById('cbUrl').value.trim();
  const msg=document.getElementById('loginMsg');
  if(!url) return;
  try{
    const d=await api('callback',{method:'POST',body:JSON.stringify({callback_url:url})});
    if(d.error){msg.textContent='绑定失败：'+d.error;return;}
    msg.textContent='绑定成功：'+(d.account||d.fileName||'');
    document.getElementById('cbUrl').value='';
    loadState();
  }catch(e){msg.textContent=e.message;}
}
async function importAccount(){
  const raw=document.getElementById('importRaw').value.trim();
  const msg=document.getElementById('loginMsg');
  if(!raw) return;
  try{
    const d=await api('import',{method:'POST',body:JSON.stringify({raw})});
    if(d.error){msg.textContent='导入失败：'+d.error;return;}
    msg.textContent='导入成功：'+(d.account||d.fileName||'');
    document.getElementById('importRaw').value='';
    loadState();
  }catch(e){msg.textContent=e.message;}
}
async function loadState(){
  try{
    const d=await api('state');
    const accts=d.accounts||[];
    document.getElementById('acctCount').textContent=accts.length;
    const box=document.getElementById('acctList');
    if(!accts.length){box.innerHTML='暂无账号，请在上方点击「生成网页登录链接」或在 CPA 账号授权页添加。';}
    else{
      box.innerHTML=accts.map(a=>{
        const wins=(a.windows||[]).map(w=>{
          const pct=w.budget>0?Math.max(0,Math.min(100,100-(w.used/w.budget)*100)):100;
          return '<div style="margin-top:8px"><div class="row" style="justify-content:space-between"><span class="muted">'+esc(w.name)+' · 已用 '+Number(w.used||0).toFixed(2)+' / '+Number(w.budget||0).toFixed(2)+(w.reset_at?' · 重置 '+esc(fmtTime(w.reset_at)):'')+'</span><span class="muted">剩余 '+pct.toFixed(1)+'%</span></div><div class="bar"><i style="width:'+pct+'%"></i></div></div>';
        }).join('');
        const credTag=a.credits!=null?' <span class="badge" style="color:#34d399">积分: '+esc(a.credits)+'</span>':'';
        return '<div class="acct"><div class="row" style="justify-content:space-between"><div><b>'+esc(a.name)+'</b> <span class="badge">'+esc(a.plan)+'</span>'+credTag+' <span class="badge">device: '+esc(a.deviceId||'—')+'</span>'+(a.disabled?' <span class="badge" style="color:#f87171">已停用</span>':'')+'</div><span class="muted">'+esc(a.id)+'</span></div>'+(a.error?'<div class="muted" style="color:#f87171;margin-top:6px">错误：'+esc(a.error)+'</div>':wins)+'</div>';
      }).join('');
    }
    const models=d.models||[];
    document.getElementById('modelCount').textContent=models.length;
    document.getElementById('modelList').innerHTML=models.map(m=>'<span class="chip">'+esc(m)+'</span>').join('');
  }catch(e){document.getElementById('acctList').textContent=e.message;}
}
loadState();
</script></body></html>`
