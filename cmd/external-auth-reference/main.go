// The reference provider is an independently deployed acceptance service.
package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"html/template"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/bcrypt"
)

type acceptedAccount struct {
	Name         string `json:"name"`
	Subject      string `json:"subject"`
	PasswordHash string `json:"password_hash"`
}

type settings struct {
	ListenAddr       string            `json:"listen_addr"`
	CoreURL          string            `json:"core_url"`
	AuthorizationURL string            `json:"authorization_url"`
	ReturnURL        string            `json:"return_url"`
	ProviderID       string            `json:"provider_id"`
	ClientID         string            `json:"client_id"`
	ClientSecret     string            `json:"client_secret"`
	Accounts         []acceptedAccount `json:"accounts"`
}

type provider struct {
	config   settings
	authPath string
	client   *http.Client
	mu       sync.Mutex
	flows    map[string]*browserFlow
}

type browserFlow struct {
	mu        sync.Mutex
	challenge string
	csrf      string
	deadline  time.Time
	attempts  int
	result    string
	subject   string
	receipt   string
}

const flowLifetime = 10 * time.Minute

var componentID = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)

var form = template.Must(template.New("login").Parse(`<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Armorial reference sign-in</title>
<style>body{font:1rem system-ui,sans-serif;margin:3rem auto;max-width:28rem;padding:1rem}form,label{display:grid;gap:.5rem}form{gap:1rem}input,button{font:inherit;padding:.65rem}button{cursor:pointer}</style>
</head><body><main><h1>Armorial reference sign-in</h1>
{{if .Error}}<p role="alert">{{.Error}}</p>{{end}}
<form method="post" action="{{.Path}}">
<input type="hidden" name="flow_id" value="{{.FlowID}}">
<input type="hidden" name="csrf" value="{{.CSRF}}">
<label>Acceptance account <input name="account" autocomplete="username"></label>
<label>Reference service password <input type="password" name="password" autocomplete="current-password"></label>
<button type="submit" name="action" value="verify">Continue</button>
<button type="submit" name="action" value="cancel">Cancel</button>
</form></main></body></html>`))

func main() {
	configFile := os.Getenv("ARMORIAL_EXTERNAL_REFERENCE_CONFIG")
	f, err := os.Open(configFile)
	if err != nil {
		log.Fatal("reference configuration is required")
	}
	defer f.Close()
	var cfg settings
	decoder := json.NewDecoder(io.LimitReader(f, 64<<10))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&cfg) != nil || !cfg.valid() {
		log.Fatal("invalid reference provider configuration")
	}
	authorization, _ := url.Parse(cfg.AuthorizationURL)
	p := &provider{
		config: cfg, authPath: authorization.EscapedPath(), flows: make(map[string]*browserFlow),
		client: &http.Client{Timeout: 8 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		}},
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /health", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
	mux.HandleFunc("GET "+p.authPath, p.enter)
	mux.HandleFunc("POST "+p.authPath, p.submit)
	server := &http.Server{
		Addr: cfg.ListenAddr, Handler: mux, ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout: 10 * time.Second, WriteTimeout: 20 * time.Second,
	}
	go p.advertise(context.Background())
	log.Fatal(server.ListenAndServe())
}

func (cfg settings) valid() bool {
	ip, _, err := net.SplitHostPort(cfg.ListenAddr)
	if err != nil || !net.ParseIP(ip).IsLoopback() || cfg.ClientID == "" || cfg.ClientSecret == "" ||
		len(cfg.Accounts) == 0 || !componentID.MatchString(cfg.ProviderID) {
		return false
	}
	for _, value := range []string{cfg.CoreURL, cfg.AuthorizationURL, cfg.ReturnURL} {
		target, err := url.Parse(value)
		if err != nil || target.Scheme != "https" || target.Hostname() == "" || target.User != nil ||
			target.RawQuery != "" || target.Fragment != "" {
			return false
		}
	}
	authorization, _ := url.Parse(cfg.AuthorizationURL)
	callback, _ := url.Parse(cfg.ReturnURL)
	if authorization.Path == "" || callback.Path != "/external-auth/return" {
		return false
	}
	subjects := map[string]bool{}
	names := map[string]bool{}
	for _, account := range cfg.Accounts {
		if account.Name == "" || account.Subject == "" || names[account.Name] || subjects[account.Subject] {
			return false
		}
		if _, err := bcrypt.Cost([]byte(account.PasswordHash)); err != nil {
			return false
		}
		names[account.Name] = true
		subjects[account.Subject] = true
	}
	return true
}

func randomProof() string {
	buf := make([]byte, 32)
	rand.Read(buf)
	return base64.RawURLEncoding.EncodeToString(buf)
}

func privateHeaders(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
}

func cookieName(flowID string) string { return "__Host-armorial-reference-" + flowID }

func (p *provider) enter(w http.ResponseWriter, r *http.Request) {
	privateHeaders(w)
	id, challenge := r.URL.Query().Get("flow_id"), r.URL.Query().Get("challenge")
	if len(id) != 22 || len(challenge) != 43 || !componentID.MatchString(id) || !componentID.MatchString(challenge) {
		http.Error(w, "Start sign-in from Armorial.", http.StatusBadRequest)
		return
	}
	now := time.Now()
	p.mu.Lock()
	for saved, flow := range p.flows {
		if !now.Before(flow.deadline) {
			delete(p.flows, saved)
		}
	}
	if existing, ok := p.flows[id]; ok {
		cookie, err := r.Cookie(cookieName(id))
		p.mu.Unlock()
		if err != nil || !equalProof(cookie.Value, existing.csrf) || !equalProof(challenge, existing.challenge) {
			http.Error(w, "This attempt belongs to another browser. Start again in Armorial.", http.StatusForbidden)
			return
		}
		p.render(w, id, existing.csrf, "")
		return
	}
	if len(p.flows) >= 128 {
		p.mu.Unlock()
		http.Error(w, "Try again later.", http.StatusTooManyRequests)
		return
	}
	flow := &browserFlow{challenge: challenge, csrf: randomProof(), deadline: now.Add(flowLifetime)}
	p.flows[id] = flow
	p.mu.Unlock()
	http.SetCookie(w, &http.Cookie{
		Name: cookieName(id), Value: flow.csrf, Path: "/", Secure: true, HttpOnly: true,
		SameSite: http.SameSiteLaxMode, MaxAge: int(flowLifetime / time.Second),
	})
	p.render(w, id, flow.csrf, "")
}

func (p *provider) render(w http.ResponseWriter, id, csrf, message string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_ = form.Execute(w, struct{ Path, FlowID, CSRF, Error string }{p.authPath, id, csrf, message})
}

func equalProof(a, b string) bool {
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

func (p *provider) submit(w http.ResponseWriter, r *http.Request) {
	privateHeaders(w)
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	if r.ParseForm() != nil {
		http.Error(w, "Invalid sign-in request.", http.StatusBadRequest)
		return
	}
	id := r.PostForm.Get("flow_id")
	p.mu.Lock()
	flow := p.flows[id]
	p.mu.Unlock()
	if flow == nil {
		http.Error(w, "Sign-in expired. Start again in Armorial.", http.StatusGone)
		return
	}
	flow.mu.Lock()
	defer flow.mu.Unlock()
	cookie, err := r.Cookie(cookieName(id))
	if err != nil || !equalProof(cookie.Value, flow.csrf) || !equalProof(r.PostForm.Get("csrf"), flow.csrf) {
		http.Error(w, "Start sign-in again in Armorial.", http.StatusForbidden)
		return
	}
	if !time.Now().Before(flow.deadline) {
		http.Error(w, "Sign-in expired. Start again in Armorial.", http.StatusGone)
		return
	}
	if flow.result == "" {
		switch r.PostForm.Get("action") {
		case "cancel":
			flow.result = "canceled"
		case "verify":
			flow.attempts++
			if flow.attempts > 5 {
				http.Error(w, "Too many attempts. Start again in Armorial.", http.StatusTooManyRequests)
				return
			}
			for _, account := range p.config.Accounts {
				if account.Name == r.PostForm.Get("account") &&
					bcrypt.CompareHashAndPassword([]byte(account.PasswordHash), []byte(r.PostForm.Get("password"))) == nil {
					flow.result, flow.subject = "verified", account.Subject
					break
				}
			}
			if flow.result == "" {
				p.render(w, id, flow.csrf, "Invalid reference service credentials.")
				return
			}
		default:
			http.Error(w, "Invalid sign-in request.", http.StatusBadRequest)
			return
		}
		flow.receipt = randomProof()
	}
	digest := sha256.Sum256([]byte(flow.receipt))
	assertion := map[string]string{
		"challenge": flow.challenge, "result": flow.result, "receipt_sha256": base64.RawURLEncoding.EncodeToString(digest[:]),
	}
	if flow.subject != "" {
		assertion["subject"] = flow.subject
	}
	if err := p.core(r.Context(), http.MethodPost, "/services/external-auth/flows/"+id+"/assertion", "external_auth.assert", assertion, nil); err != nil {
		p.render(w, id, flow.csrf, "Armorial could not confirm sign-in. Try again or return to Armorial.")
		return
	}
	target, _ := url.Parse(p.config.ReturnURL)
	target.Fragment = url.Values{"flow_id": {id}, "receipt": {flow.receipt}}.Encode()
	http.Redirect(w, r, target.String(), http.StatusSeeOther)
}

func (p *provider) advertise(ctx context.Context) {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for {
		p.renew(ctx)
		select {
		case <-ticker.C:
		case <-ctx.Done():
			return
		}
	}
}

func (p *provider) renew(ctx context.Context) {
	if err := p.core(ctx, http.MethodPost, "/services/presence", "", map[string]any{
		"name": p.config.ClientID, "ttl_seconds": 120,
	}, nil); err != nil {
		log.Print("reference presence renewal failed")
		return
	}
	if err := p.core(ctx, http.MethodPut, "/services/external-auth/providers/"+url.PathEscape(p.config.ProviderID), "external_auth.register", map[string]any{
		"id": p.config.ProviderID, "authorization_url": p.config.AuthorizationURL, "icon": "generic", "sort_order": 0,
		"labels":  map[string]string{"en": "Armorial reference service", "zh-CN": "Armorial 验收服务"},
		"actions": []string{"login", "register"},
	}, nil); err != nil {
		log.Print("reference provider grant renewal failed")
	}
}

func (p *provider) core(ctx context.Context, method, path, scope string, body any, response any) error {
	var bearer string
	if scope != "" {
		resource, _ := url.Parse(p.config.CoreURL)
		resource.Path = "/services/external-auth"
		var token struct {
			AccessToken string `json:"access_token"`
		}
		if err := p.call(ctx, http.MethodPost, "/oauth/token", "", map[string]string{
			"grant_type": "client_credentials", "resource": resource.String(), "scope": scope,
		}, &token); err != nil || token.AccessToken == "" {
			return errors.New("provider credential rejected")
		}
		bearer = token.AccessToken
	}
	return p.call(ctx, method, path, bearer, body, response)
}

func (p *provider) call(ctx context.Context, method, path, bearer string, body, response any) error {
	raw, err := json.Marshal(body)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, method, strings.TrimRight(p.config.CoreURL, "/")+path, bytes.NewReader(raw))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	} else if path == "/oauth/token" {
		req.SetBasicAuth(p.config.ClientID, p.config.ClientSecret)
	}
	res, err := p.client.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode < 200 || res.StatusCode > 299 {
		return errors.New("core rejected provider request")
	}
	var envelope struct {
		Success bool            `json:"success"`
		Data    json.RawMessage `json:"data"`
	}
	if json.NewDecoder(io.LimitReader(res.Body, 32<<10)).Decode(&envelope) != nil || !envelope.Success {
		return errors.New("invalid core response")
	}
	if response != nil {
		return json.Unmarshal(envelope.Data, response)
	}
	return nil
}
