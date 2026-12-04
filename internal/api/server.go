// Package api is the authenticated REST control plane: scoped tokens, dry-run, confirmation for destructive
// actions, per-principal rate limits, strict input handling, audit logging and an agent tool catalogue.
package api

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"xfer/internal/audit"
	"xfer/internal/auth"
	"xfer/internal/engine"
	"xfer/internal/policy"
)

const maxBody = 1 << 20

type Server struct {
	Engine      *engine.Engine
	Auth        auth.Authenticator
	Store       *auth.Store
	Audit       *audit.Logger
	AuditPath   string
	Confirm     *auth.Confirmer
	Rate        *auth.RateLimiter
	Mode        policy.Mode
	DefaultRate float64 // requests per second per principal when the token has no explicit rate
	Version     string
}

type ctxKey int

const (
	keyPrincipal ctxKey = iota
	keyReqID
	keyPeer
)

type handlerFn func(w http.ResponseWriter, r *http.Request, p *auth.Principal, dry bool)

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) { writeJSON(w, 200, map[string]any{"ok": true}) })
	route := func(pattern string, scope auth.Scope, dry bool, h handlerFn) {
		mux.HandleFunc(pattern, s.guard(scope, dry, h))
	}
	route("GET /v1/whoami", auth.ScopeRead, false, s.whoami)
	route("GET /v1/stats", auth.ScopeRead, false, s.stats)
	route("GET /v1/tools", auth.ScopeRead, false, s.tools)
	route("GET /v1/transfers", auth.ScopeRead, false, s.listTransfers)
	route("POST /v1/transfers", auth.ScopeTransfer, true, s.createTransfer)
	route("GET /v1/transfers/{id}", auth.ScopeRead, false, s.getTransfer)
	route("POST /v1/transfers/{id}/{action}", auth.ScopeTransfer, false, s.actTransfer)
	route("DELETE /v1/transfers/{id}", auth.ScopeTransfer, true, s.deleteTransfer)
	route("GET /v1/objects/{id}", auth.ScopeRead, false, s.statObject)
	route("GET /v1/automations", auth.ScopeRead, false, s.listAutos)
	route("POST /v1/automations", auth.ScopeAutomation, false, s.addAuto)
	route("DELETE /v1/automations/{id}", auth.ScopeAutomation, false, s.rmAuto)
	route("POST /v1/automations/{id}/{action}", auth.ScopeAutomation, false, s.toggleAuto)
	route("GET /v1/settings", auth.ScopeRead, false, s.getSettings)
	route("PUT /v1/settings", auth.ScopeSettings, true, s.putSettings)
	route("GET /v1/tokens", auth.ScopeAdmin, false, s.listTokens)
	route("POST /v1/tokens", auth.ScopeAdmin, false, s.createToken)
	route("DELETE /v1/tokens/{id}", auth.ScopeAdmin, false, s.revokeToken)
	route("GET /v1/audit", auth.ScopeAdmin, false, s.auditTail)
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) { s.fail(w, r, 404, "not_found", "no such route") })
	return s.recoverer(s.reqID(mux))
}

// Serve runs the API on ln with conservative timeouts and peer-credential plumbing.
func (s *Server) Serve(ln net.Listener) error {
	hs := &http.Server{Handler: s.Handler(), ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second, WriteTimeout: 60 * time.Second,
		IdleTimeout: 2 * time.Minute, MaxHeaderBytes: 64 << 10,
		ConnContext: func(ctx context.Context, c net.Conn) context.Context {
			if pc, ok := c.(*peerConn); ok {
				return context.WithValue(ctx, keyPeer, pc.Peer)
			}
			return ctx
		}}
	return hs.Serve(ln)
}

// ---- middleware ----

func (s *Server) reqID(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b := make([]byte, 6)
		rand.Read(b)
		id := hex.EncodeToString(b)
		w.Header().Set("X-Request-Id", id)
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), keyReqID, id)))
	})
}

func (s *Server) recoverer(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if p := recover(); p != nil {
				s.auditEv(r, nil, "api.panic", r.URL.Path, "error", fmt.Sprint(p))
				s.fail(w, r, 500, "internal", "internal error")
			}
		}()
		next.ServeHTTP(w, r)
	})
}

func (s *Server) guard(scope auth.Scope, supportsDry bool, h handlerFn) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		p, err := s.Auth.Authenticate(r)
		if err != nil {
			s.auditEv(r, nil, "auth.fail", r.Method+" "+r.URL.Path, "denied", "")
			w.Header().Set("WWW-Authenticate", `Bearer realm="xfer"`)
			s.fail(w, r, 401, "unauthorized", "authentication required")
			return
		}
		rate := p.RatePerSec
		if rate == 0 {
			rate = s.DefaultRate
		}
		if rate > 0 && !s.Rate.Allow(p.ID, rate, max(rate*2, 5)) {
			w.Header().Set("Retry-After", "1")
			s.fail(w, r, 429, "rate_limited", "too many requests")
			return
		}
		if !p.Has(scope) {
			s.auditEv(r, p, "authz.deny", r.Method+" "+r.URL.Path, "denied", "needs scope "+string(scope))
			s.fail(w, r, 403, "forbidden", "token lacks the "+string(scope)+" scope")
			return
		}
		dry := r.URL.Query().Get("dry_run") == "true" || r.URL.Query().Get("dry_run") == "1" || r.Header.Get("X-Dry-Run") == "true"
		mutating := r.Method != http.MethodGet
		if p.DryRunOnly && mutating {
			if !supportsDry {
				s.fail(w, r, 403, "dry_run_only", "this token is limited to read-only and dry-run calls")
				return
			}
			dry = true
		}
		h(w, r.WithContext(context.WithValue(r.Context(), keyPrincipal, p)), p, dry)
	}
}

// ---- helpers ----

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(v)
}

func (s *Server) fail(w http.ResponseWriter, r *http.Request, code int, kind, msg string) {
	id, _ := r.Context().Value(keyReqID).(string)
	writeJSON(w, code, map[string]any{"code": kind, "message": msg, "request_id": id})
}

// failErr maps engine and policy errors to responses without leaking host details.
func (s *Server) failErr(w http.ResponseWriter, r *http.Request, err error) {
	var pe *fs.PathError
	switch {
	case errors.Is(err, engine.ErrNotFound):
		s.fail(w, r, 404, "not_found", "no such resource")
	case errors.Is(err, engine.ErrForbidden):
		s.fail(w, r, 403, "forbidden", err.Error())
	case errors.Is(err, policy.ErrDenied):
		s.fail(w, r, 403, "path_denied", err.Error())
	case errors.Is(err, engine.ErrQueueFull):
		w.Header().Set("Retry-After", "5")
		s.fail(w, r, 429, "queue_full", err.Error())
	case errors.As(err, &pe):
		s.fail(w, r, 400, "invalid", "cannot access the given path: "+pe.Err.Error())
	default:
		s.fail(w, r, 400, "invalid", sanitize(err.Error()))
	}
}

func sanitize(s string) string {
	if len(s) > 300 {
		s = s[:300]
	}
	return strings.Map(func(r rune) rune {
		if r < 0x20 {
			return ' '
		}
		return r
	}, s)
}

func (s *Server) decode(w http.ResponseWriter, r *http.Request, v any) bool {
	if ct := r.Header.Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
		s.fail(w, r, 415, "unsupported_media_type", "Content-Type must be application/json")
		return false
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxBody)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			s.fail(w, r, 413, "too_large", "request body too large")
		} else {
			s.fail(w, r, 400, "invalid_json", "malformed or unexpected JSON")
		}
		return false
	}
	if _, err := dec.Token(); err != io.EOF {
		s.fail(w, r, 400, "invalid_json", "unexpected trailing data")
		return false
	}
	return true
}

func (s *Server) auditEv(r *http.Request, p *auth.Principal, action, target, result, detail string) {
	if s.Audit == nil {
		return
	}
	e := audit.Event{Action: action, Target: target, Result: result, Detail: detail}
	if p != nil {
		e.Principal = p.ID + ":" + p.Label
	}
	if pr, ok := r.Context().Value(keyPeer).(Peer); ok && pr.Valid {
		e.Peer = fmt.Sprintf("uid=%d pid=%d", pr.UID, pr.PID)
	}
	e.ReqID, _ = r.Context().Value(keyReqID).(string)
	s.Audit.Log(e)
}

// ---- handlers ----

func (s *Server) whoami(w http.ResponseWriter, r *http.Request, p *auth.Principal, _ bool) {
	var sc []string
	for k, v := range p.Scopes {
		if v {
			sc = append(sc, string(k))
		}
	}
	writeJSON(w, 200, map[string]any{"id": p.ID, "label": p.Label, "scopes": sc, "dry_run_only": p.DryRunOnly, "mode": s.Mode, "version": s.Version})
}

func (s *Server) stats(w http.ResponseWriter, r *http.Request, p *auth.Principal, _ bool) {
	writeJSON(w, 200, s.Engine.Stats())
}

func (s *Server) listTransfers(w http.ResponseWriter, r *http.Request, p *auth.Principal, _ bool) {
	l := s.Engine.List()
	if st := r.URL.Query().Get("state"); st != "" {
		var f []*engine.Transfer
		for _, t := range l {
			if t.State == st {
				f = append(f, t)
			}
		}
		l = f
	}
	limit := 1000
	if v, err := strconv.Atoi(r.URL.Query().Get("limit")); err == nil && v > 0 && v < limit {
		limit = v
	}
	if len(l) > limit {
		l = l[len(l)-limit:]
	}
	writeJSON(w, 200, map[string]any{"transfers": l})
}

func (s *Server) getTransfer(w http.ResponseWriter, r *http.Request, p *auth.Principal, _ bool) {
	t, ok := s.Engine.Get(r.PathValue("id"))
	if !ok {
		s.fail(w, r, 404, "not_found", "no such transfer")
		return
	}
	writeJSON(w, 200, t)
}

type createReq struct {
	Kind                string `json:"kind"`
	Path                string `json:"path"`
	Name                string `json:"name"`
	ExpiresInS          int64  `json:"expires_in_s"`
	DeleteSource        bool   `json:"delete_source"`
	ConfirmDeleteSource bool   `json:"confirm_delete_source"`
	ChunkSize           int64  `json:"chunk_size"`
	ObjectID            string `json:"object_id"`
	DestDir             string `json:"dest_dir"`
	Overwrite           bool   `json:"overwrite"`
	IdemKey             string `json:"idempotency_key"`
}

func (s *Server) privCheck(w http.ResponseWriter, r *http.Request, p *auth.Principal) bool {
	if s.Mode == policy.ModePrivileged && !p.Has(auth.ScopePrivileged) {
		s.auditEv(r, p, "authz.deny", r.URL.Path, "denied", "privileged mode requires the privileged scope")
		s.fail(w, r, 403, "forbidden", "the daemon runs in privileged mode; this token lacks the privileged scope")
		return false
	}
	return true
}

func (s *Server) createTransfer(w http.ResponseWriter, r *http.Request, p *auth.Principal, dry bool) {
	var q createReq
	if !s.decode(w, r, &q) || !s.privCheck(w, r, p) {
		return
	}
	idem := q.IdemKey
	if h := r.Header.Get("Idempotency-Key"); h != "" {
		idem = h
	}
	if len(idem) > 200 {
		s.fail(w, r, 400, "invalid", "idempotency key too long")
		return
	}
	owner := p.ID
	switch q.Kind {
	case "upload":
		if q.DeleteSource {
			if !p.Has(auth.ScopeDelete) {
				s.fail(w, r, 403, "forbidden", "delete_source needs the delete scope")
				return
			}
			if !q.ConfirmDeleteSource {
				s.fail(w, r, 400, "confirmation_required", "set confirm_delete_source=true to delete the source file after a verified upload")
				return
			}
		}
		req := engine.UploadReq{Path: q.Path, Name: q.Name, ExpiresIn: time.Duration(q.ExpiresInS) * time.Second, DeleteSource: q.DeleteSource, Owner: owner, IdemKey: idem, ChunkSize: q.ChunkSize}
		if dry {
			plan, err := s.Engine.PlanUpload(req)
			if err != nil {
				s.failErr(w, r, err)
				return
			}
			writeJSON(w, 200, map[string]any{"dry_run": true, "plan": plan})
			return
		}
		t, err := s.Engine.Upload(req)
		if err != nil {
			s.failErr(w, r, err)
			return
		}
		s.auditEv(r, p, "transfer.create", t.ID, "ok", "upload "+q.Path)
		writeJSON(w, 202, t)
	case "download":
		name := q.Name
		if name == "" {
			o, err := s.Engine.StatObject(r.Context(), q.ObjectID)
			if err != nil {
				s.fail(w, r, 404, "not_found", "no such remote object")
				return
			}
			name = o.Name
		}
		req := engine.DownloadReq{ObjectID: q.ObjectID, DestDir: q.DestDir, Name: name, Owner: owner, IdemKey: idem, Overwrite: q.Overwrite}
		if dry {
			writeJSON(w, 200, map[string]any{"dry_run": true, "plan": map[string]any{"object_id": q.ObjectID, "dest_dir": q.DestDir, "name": name, "overwrite": q.Overwrite}})
			return
		}
		t, err := s.Engine.Download(req)
		if err != nil {
			s.failErr(w, r, err)
			return
		}
		s.auditEv(r, p, "transfer.create", t.ID, "ok", "download "+q.ObjectID)
		writeJSON(w, 202, t)
	default:
		s.fail(w, r, 400, "invalid", "kind must be upload or download")
	}
}

func (s *Server) actTransfer(w http.ResponseWriter, r *http.Request, p *auth.Principal, _ bool) {
	id := r.PathValue("id")
	var err error
	switch a := r.PathValue("action"); a {
	case "pause":
		err = s.Engine.Pause(id)
	case "resume":
		err = s.Engine.Resume(id)
	case "cancel":
		err = s.Engine.Cancel(id)
	default:
		s.fail(w, r, 404, "not_found", "unknown action")
		return
	}
	if err != nil {
		s.failErr(w, r, err)
		return
	}
	s.auditEv(r, p, "transfer."+r.PathValue("action"), id, "ok", "")
	t, _ := s.Engine.Get(id)
	writeJSON(w, 202, t)
}

func (s *Server) deleteTransfer(w http.ResponseWriter, r *http.Request, p *auth.Principal, dry bool) {
	id := r.PathValue("id")
	t, ok := s.Engine.Get(id)
	if !ok {
		s.fail(w, r, 404, "not_found", "no such transfer")
		return
	}
	remote := r.URL.Query().Get("remote") == "true"
	if !remote {
		if dry {
			writeJSON(w, 200, map[string]any{"dry_run": true, "would_remove_record": id})
			return
		}
		if err := s.Engine.Remove(id, false); err != nil {
			s.failErr(w, r, err)
			return
		}
		s.auditEv(r, p, "transfer.remove", id, "ok", "")
		w.WriteHeader(204)
		return
	}
	if !p.Has(auth.ScopeDelete) {
		s.auditEv(r, p, "authz.deny", id, "denied", "remote delete needs delete scope")
		s.fail(w, r, 403, "forbidden", "remote deletion needs the delete scope")
		return
	}
	if !s.privCheck(w, r, p) {
		return
	}
	ct := r.URL.Query().Get("confirm")
	if ct == "" {
		writeJSON(w, 409, map[string]any{"code": "confirmation_required", "message": "repeat this request with confirm=<confirm_token> to delete the remote package",
			"confirm_token": s.Confirm.Issue(p.ID, "delete-remote", id), "expires_in_s": 60,
			"would_delete": map[string]any{"transfer": id, "object_id": t.ObjectID, "name": t.Name, "size": t.Size}})
		return
	}
	if !s.Confirm.Verify(ct, p.ID, "delete-remote", id) {
		s.fail(w, r, 403, "forbidden", "confirmation token invalid or expired")
		return
	}
	if dry {
		writeJSON(w, 200, map[string]any{"dry_run": true, "would_delete_object": t.ObjectID})
		return
	}
	if err := s.Engine.Remove(id, true); err != nil {
		s.failErr(w, r, err)
		return
	}
	s.auditEv(r, p, "object.delete", id, "ok", t.ObjectID)
	w.WriteHeader(204)
}

func (s *Server) statObject(w http.ResponseWriter, r *http.Request, p *auth.Principal, _ bool) {
	o, err := s.Engine.StatObject(r.Context(), r.PathValue("id"))
	if err != nil {
		s.fail(w, r, 404, "not_found", "no such remote object")
		return
	}
	writeJSON(w, 200, o)
}

func (s *Server) listAutos(w http.ResponseWriter, r *http.Request, p *auth.Principal, _ bool) {
	writeJSON(w, 200, map[string]any{"automations": s.Engine.ListAutomations()})
}

type autoReq struct {
	Name       string   `json:"name"`
	Dir        string   `json:"dir"`
	Recursive  bool     `json:"recursive"`
	Include    []string `json:"include"`
	Exclude    []string `json:"exclude"`
	StableForS float64  `json:"stable_for_s"`
	IntervalS  float64  `json:"interval_s"`
	ExpiresInS int64    `json:"expires_in_s"`
	Post       string   `json:"post"`
	Enabled    *bool    `json:"enabled"`
	ConfirmDel bool     `json:"confirm_delete_source"`
}

func (s *Server) addAuto(w http.ResponseWriter, r *http.Request, p *auth.Principal, _ bool) {
	var q autoReq
	if !s.decode(w, r, &q) || !s.privCheck(w, r, p) {
		return
	}
	if q.Post == "delete" && (!p.Has(auth.ScopeDelete) || !q.ConfirmDel) {
		s.fail(w, r, 403, "forbidden", "post=delete needs the delete scope and confirm_delete_source=true")
		return
	}
	en := true
	if q.Enabled != nil {
		en = *q.Enabled
	}
	a, err := s.Engine.AddAutomation(engine.Automation{Name: q.Name, Dir: q.Dir, Recursive: q.Recursive, Include: q.Include, Exclude: q.Exclude,
		StableFor: time.Duration(q.StableForS * float64(time.Second)), Interval: time.Duration(q.IntervalS * float64(time.Second)),
		ExpiresIn: time.Duration(q.ExpiresInS) * time.Second, Post: q.Post, Enabled: en, Owner: p.ID})
	if err != nil {
		s.failErr(w, r, err)
		return
	}
	s.auditEv(r, p, "automation.create", a.ID, "ok", a.Dir)
	writeJSON(w, 201, a)
}

func (s *Server) rmAuto(w http.ResponseWriter, r *http.Request, p *auth.Principal, _ bool) {
	if err := s.Engine.RemoveAutomation(r.PathValue("id")); err != nil {
		s.failErr(w, r, err)
		return
	}
	s.auditEv(r, p, "automation.remove", r.PathValue("id"), "ok", "")
	w.WriteHeader(204)
}

func (s *Server) toggleAuto(w http.ResponseWriter, r *http.Request, p *auth.Principal, _ bool) {
	var on bool
	switch r.PathValue("action") {
	case "enable":
		on = true
	case "disable":
	default:
		s.fail(w, r, 404, "not_found", "unknown action")
		return
	}
	if err := s.Engine.SetAutomationEnabled(r.PathValue("id"), on); err != nil {
		s.failErr(w, r, err)
		return
	}
	s.auditEv(r, p, "automation."+r.PathValue("action"), r.PathValue("id"), "ok", "")
	w.WriteHeader(204)
}

func (s *Server) getSettings(w http.ResponseWriter, r *http.Request, p *auth.Principal, _ bool) {
	writeJSON(w, 200, s.Engine.Settings())
}

func (s *Server) putSettings(w http.ResponseWriter, r *http.Request, p *auth.Principal, dry bool) {
	var q struct {
		Workers     *int   `json:"workers"`
		UploadBPS   *int64 `json:"upload_bps"`
		DownloadBPS *int64 `json:"download_bps"`
	}
	if !s.decode(w, r, &q) {
		return
	}
	cur := s.Engine.Settings()
	up, down := cur.UploadBPS, cur.DownloadBPS
	if q.UploadBPS != nil {
		up = *q.UploadBPS
	}
	if q.DownloadBPS != nil {
		down = *q.DownloadBPS
	}
	const maxBPS = 1 << 40
	if up < 0 || down < 0 || up > maxBPS || down > maxBPS {
		s.fail(w, r, 400, "invalid", "bandwidth limits must be between 0 (unlimited) and 1 TB/s")
		return
	}
	if q.Workers != nil {
		if dry {
			if *q.Workers < 1 || *q.Workers > 4096 {
				s.fail(w, r, 400, "invalid", "workers out of range")
				return
			}
		} else if err := s.Engine.SetWorkers(*q.Workers); err != nil {
			s.fail(w, r, 400, "invalid", err.Error())
			return
		}
	}
	if dry {
		writeJSON(w, 200, map[string]any{"dry_run": true, "settings": map[string]any{"upload_bps": up, "download_bps": down}})
		return
	}
	s.Engine.SetRates(up, down)
	s.auditEv(r, p, "settings.update", "settings", "ok", fmt.Sprintf("workers=%v up=%d down=%d", q.Workers != nil, up, down))
	writeJSON(w, 200, s.Engine.Settings())
}

func (s *Server) listTokens(w http.ResponseWriter, r *http.Request, p *auth.Principal, _ bool) {
	writeJSON(w, 200, map[string]any{"tokens": s.Store.List()})
}

func (s *Server) createToken(w http.ResponseWriter, r *http.Request, p *auth.Principal, _ bool) {
	var q struct {
		Label      string   `json:"label"`
		Scopes     []string `json:"scopes"`
		TTLS       int64    `json:"ttl_s"`
		DryRunOnly bool     `json:"dry_run_only"`
		RatePerSec float64  `json:"rate_per_sec"`
	}
	if !s.decode(w, r, &q) {
		return
	}
	var sc []auth.Scope
	for _, x := range q.Scopes {
		if !p.Has(auth.Scope(x)) {
			s.fail(w, r, 403, "forbidden", "cannot grant a scope you do not hold: "+sanitize(x))
			return
		}
		sc = append(sc, auth.Scope(x))
	}
	if q.TTLS < 0 || q.RatePerSec < 0 {
		s.fail(w, r, 400, "invalid", "ttl_s and rate_per_sec must not be negative")
		return
	}
	tok, rec, err := s.Store.Create(auth.CreateOpts{Label: q.Label, Scopes: sc, TTL: time.Duration(q.TTLS) * time.Second, DryRunOnly: q.DryRunOnly, RatePerSec: q.RatePerSec})
	if err != nil {
		s.fail(w, r, 400, "invalid", err.Error())
		return
	}
	s.auditEv(r, p, "token.create", rec.ID, "ok", rec.Label)
	writeJSON(w, 201, map[string]any{"token": tok, "id": rec.ID, "label": rec.Label, "scopes": rec.Scopes, "expires": rec.Expires})
}

func (s *Server) revokeToken(w http.ResponseWriter, r *http.Request, p *auth.Principal, _ bool) {
	if err := s.Store.Revoke(r.PathValue("id")); err != nil {
		s.fail(w, r, 404, "not_found", "no such token")
		return
	}
	s.auditEv(r, p, "token.revoke", r.PathValue("id"), "ok", "")
	w.WriteHeader(204)
}

func (s *Server) auditTail(w http.ResponseWriter, r *http.Request, p *auth.Principal, _ bool) {
	n := 100
	if v, err := strconv.Atoi(r.URL.Query().Get("n")); err == nil && v > 0 && v <= 1000 {
		n = v
	}
	lines, err := audit.Tail(s.AuditPath, n)
	if err != nil {
		s.fail(w, r, 500, "internal", "audit log unavailable")
		return
	}
	var evs []json.RawMessage
	for _, l := range lines {
		evs = append(evs, json.RawMessage(l))
	}
	writeJSON(w, 200, map[string]any{"events": evs})
}
