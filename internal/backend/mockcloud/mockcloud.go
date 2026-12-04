// Package mockcloud is a zero-cost local stand-in for an object-storage control plane with S3-style
// multipart semantics: create, put part (verified against a client-supplied sha256), list parts,
// complete (all parts must be present), ranged read, expiry, delete. It also offers fault injection and a
// discard mode (hash and count but do not store) so multi-GB tests do not need multi-GB of disk.
// It is a test fixture, not a production server: it has no SigV4 and keeps metadata in memory.
package mockcloud

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math"
	mrand "math/rand/v2"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"xfer/internal/backend"
)

type Options struct {
	DataDir  string
	Token    string
	Discard  bool    // do not store part bytes, only hashes
	FailRate float64 // probability of an injected 503 per request
	Latency  time.Duration
}

type obj struct {
	backend.Object
	parts map[int]backend.Part
	idem  string
}

type Server struct {
	opt      Options
	mu       sync.Mutex
	objs     map[string]*obj
	idem     map[string]string
	now      func() time.Time
	mux      *http.ServeMux
	BytesIn  atomic.Int64
	Requests atomic.Int64
}

var idRE = regexp.MustCompile(`^[a-f0-9]{16}$`)

func New(o Options) (*Server, error) {
	if o.DataDir == "" && !o.Discard {
		return nil, fmt.Errorf("DataDir required")
	}
	if o.DataDir != "" {
		if err := os.MkdirAll(o.DataDir, 0o700); err != nil {
			return nil, err
		}
	}
	s := &Server{opt: o, objs: map[string]*obj{}, idem: map[string]string{}, now: time.Now, mux: http.NewServeMux()}
	s.mux.HandleFunc("POST /v1/objects", s.create)
	s.mux.HandleFunc("GET /v1/objects/{id}", s.stat)
	s.mux.HandleFunc("DELETE /v1/objects/{id}", s.del)
	s.mux.HandleFunc("PUT /v1/objects/{id}/parts/{n}", s.putPart)
	s.mux.HandleFunc("GET /v1/objects/{id}/parts", s.listParts)
	s.mux.HandleFunc("POST /v1/objects/{id}/complete", s.complete)
	s.mux.HandleFunc("GET /v1/objects/{id}/manifest", s.manifest)
	s.mux.HandleFunc("GET /v1/objects/{id}/data", s.data)
	return s, nil
}

func (s *Server) SetNow(f func() time.Time) { s.mu.Lock(); s.now = f; s.mu.Unlock() }

func (s *Server) nowT() time.Time { s.mu.Lock(); defer s.mu.Unlock(); return s.now() }

func jerr(w http.ResponseWriter, status int, code, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(map[string]any{"code": code, "message": msg})
}

func jok(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.Requests.Add(1)
	if s.opt.Token != "" {
		got := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		if subtle.ConstantTimeCompare([]byte(got), []byte(s.opt.Token)) != 1 {
			jerr(w, 401, "unauthorized", "bad token")
			return
		}
	}
	if s.opt.Latency > 0 {
		time.Sleep(s.opt.Latency)
	}
	if s.opt.FailRate > 0 && mrand.Float64() < s.opt.FailRate {
		w.Header().Set("Retry-After", "0")
		jerr(w, 503, "injected", "injected failure")
		return
	}
	s.mux.ServeHTTP(w, r)
}

// lookup returns the object, writing the error response itself on failure.
func (s *Server) lookup(w http.ResponseWriter, r *http.Request, allowExpired bool) *obj {
	id := r.PathValue("id")
	if !idRE.MatchString(id) {
		jerr(w, 404, "not_found", "no such object")
		return nil
	}
	s.mu.Lock()
	o := s.objs[id]
	now := s.now()
	s.mu.Unlock()
	if o == nil || o.State == "deleted" {
		jerr(w, 404, "not_found", "no such object")
		return nil
	}
	if !allowExpired && now.After(o.ExpiresAt) {
		jerr(w, 410, "expired", "object has expired")
		return nil
	}
	return o
}

func (s *Server) create(w http.ResponseWriter, r *http.Request) {
	var req backend.CreateReq
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(&req); err != nil {
		jerr(w, 400, "bad_request", "invalid json")
		return
	}
	if req.Size < 0 || req.ChunkSize <= 0 || req.Name == "" || len(req.Name) > 255 {
		jerr(w, 400, "bad_request", "name, size and chunk_size required")
		return
	}
	parts := int((req.Size + req.ChunkSize - 1) / req.ChunkSize)
	if parts == 0 {
		parts = 1
	}
	if parts > 10000 {
		jerr(w, 400, "bad_request", "too many parts (max 10000)")
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if req.IdempotencyKey != "" {
		if id, ok := s.idem[req.IdempotencyKey]; ok {
			jok(w, 200, s.objs[id].Object)
			return
		}
	}
	b := make([]byte, 8)
	rand.Read(b)
	id := hex.EncodeToString(b)
	exp := time.Duration(req.ExpiresInSec) * time.Second
	if exp <= 0 {
		exp = 7 * 24 * time.Hour
	}
	o := &obj{Object: backend.Object{ID: id, Name: req.Name, Size: req.Size, ChunkSize: req.ChunkSize, Parts: parts, State: "uploading", ExpiresAt: s.now().Add(exp)}, parts: map[int]backend.Part{}}
	s.objs[id] = o
	if req.IdempotencyKey != "" {
		s.idem[req.IdempotencyKey] = id
	}
	if !s.opt.Discard {
		os.MkdirAll(filepath.Join(s.opt.DataDir, id), 0o700)
	}
	jok(w, 201, o.Object)
}

func (s *Server) stat(w http.ResponseWriter, r *http.Request) {
	if o := s.lookup(w, r, false); o != nil {
		s.mu.Lock()
		c := o.Object
		s.mu.Unlock()
		jok(w, 200, c)
	}
}

func (s *Server) del(w http.ResponseWriter, r *http.Request) {
	o := s.lookup(w, r, true)
	if o == nil {
		return
	}
	s.mu.Lock()
	o.State = "deleted"
	s.mu.Unlock()
	if !s.opt.Discard {
		os.RemoveAll(filepath.Join(s.opt.DataDir, o.ID))
	}
	w.WriteHeader(204)
}

func (s *Server) partSize(o *obj, n int) int64 {
	if n < o.Parts {
		return o.ChunkSize
	}
	last := o.Size - int64(o.Parts-1)*o.ChunkSize
	return last
}

func (s *Server) putPart(w http.ResponseWriter, r *http.Request) {
	o := s.lookup(w, r, false)
	if o == nil {
		return
	}
	n, err := strconv.Atoi(r.PathValue("n"))
	if err != nil || n < 1 || n > o.Parts {
		jerr(w, 400, "bad_request", "part number out of range")
		return
	}
	if o.State != "uploading" {
		jerr(w, 409, "conflict", "object is not accepting parts")
		return
	}
	want := s.partSize(o, n)
	claimed := strings.ToLower(r.Header.Get("X-Part-SHA256"))
	if len(claimed) != 64 {
		jerr(w, 400, "bad_request", "X-Part-SHA256 required")
		return
	}
	var f *os.File
	tmp := ""
	if !s.opt.Discard {
		tmp = filepath.Join(s.opt.DataDir, o.ID, fmt.Sprintf("%d.tmp-%d", n, mrand.Uint64()))
		if f, err = os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0o600); err != nil {
			jerr(w, 500, "internal", "storage error")
			return
		}
		defer os.Remove(tmp)
	}
	h := sha256.New()
	var dst io.Writer = h
	if f != nil {
		dst = io.MultiWriter(h, f)
	}
	got, err := io.Copy(dst, io.LimitReader(r.Body, want+1))
	if f != nil {
		f.Close()
	}
	if err != nil {
		jerr(w, 400, "bad_request", "body read failed")
		return
	}
	s.BytesIn.Add(got)
	if got != want {
		jerr(w, 422, "size_mismatch", fmt.Sprintf("part %d must be %d bytes, got %d", n, want, got))
		return
	}
	sum := hex.EncodeToString(h.Sum(nil))
	if sum != claimed {
		jerr(w, 422, "checksum_mismatch", "part sha256 does not match X-Part-SHA256")
		return
	}
	if f != nil {
		if err := os.Rename(tmp, filepath.Join(s.opt.DataDir, o.ID, strconv.Itoa(n))); err != nil {
			jerr(w, 500, "internal", "storage error")
			return
		}
	}
	s.mu.Lock()
	o.parts[n] = backend.Part{N: n, SHA256: sum, Size: got}
	s.mu.Unlock()
	jok(w, 200, backend.Part{N: n, SHA256: sum, Size: got})
}

func (s *Server) listParts(w http.ResponseWriter, r *http.Request) {
	o := s.lookup(w, r, false)
	if o == nil {
		return
	}
	s.mu.Lock()
	out := make([]backend.Part, 0, len(o.parts))
	for n := 1; n <= o.Parts; n++ {
		if p, ok := o.parts[n]; ok {
			out = append(out, p)
		}
	}
	s.mu.Unlock()
	jok(w, 200, map[string]any{"parts": out})
}

func (s *Server) complete(w http.ResponseWriter, r *http.Request) {
	o := s.lookup(w, r, false)
	if o == nil {
		return
	}
	var req struct {
		Parts []backend.Part `json:"parts"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4<<20)).Decode(&req); err != nil {
		jerr(w, 400, "bad_request", "invalid json")
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if o.State == "complete" {
		jok(w, 200, o.Object)
		return
	}
	if len(req.Parts) != o.Parts {
		jerr(w, 409, "incomplete", fmt.Sprintf("expected %d parts, got %d", o.Parts, len(req.Parts)))
		return
	}
	hs := make([]string, o.Parts)
	for _, p := range req.Parts {
		have, ok := o.parts[p.N]
		if p.N < 1 || p.N > o.Parts || !ok || have.SHA256 != p.SHA256 {
			jerr(w, 409, "incomplete", fmt.Sprintf("part %d missing or different", p.N))
			return
		}
		hs[p.N-1] = p.SHA256
	}
	sum, err := backend.TreeHash(hs)
	if err != nil {
		jerr(w, 400, "bad_request", err.Error())
		return
	}
	o.State, o.Checksum = "complete", sum
	jok(w, 200, o.Object)
}

func (s *Server) manifest(w http.ResponseWriter, r *http.Request) {
	o := s.lookup(w, r, false)
	if o == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if o.State != "complete" {
		jerr(w, 409, "incomplete", "object not complete")
		return
	}
	m := backend.Manifest{ID: o.ID, Size: o.Size, ChunkSize: o.ChunkSize, Checksum: o.Checksum}
	for n := 1; n <= o.Parts; n++ {
		m.Parts = append(m.Parts, o.parts[n].SHA256)
	}
	jok(w, 200, m)
}

func (s *Server) data(w http.ResponseWriter, r *http.Request) {
	o := s.lookup(w, r, false)
	if o == nil {
		return
	}
	if s.opt.Discard {
		jerr(w, 501, "not_implemented", "discard mode keeps no data")
		return
	}
	if o.State != "complete" {
		jerr(w, 409, "incomplete", "object not complete")
		return
	}
	off, n := int64(0), o.Size
	if rg := r.Header.Get("Range"); rg != "" {
		var a, b int64
		if _, err := fmt.Sscanf(rg, "bytes=%d-%d", &a, &b); err != nil || a < 0 || b < a || a >= o.Size {
			jerr(w, 416, "bad_range", "unsatisfiable range")
			return
		}
		if b >= o.Size {
			b = o.Size - 1
		}
		off, n = a, b-a+1
		w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", a, b, o.Size))
		defer func() {}()
	}
	w.Header().Set("Content-Length", strconv.FormatInt(n, 10))
	if n != o.Size {
		w.WriteHeader(206)
	}
	end := off + n
	for off < end {
		pn := int(off/o.ChunkSize) + 1
		po := off - int64(pn-1)*o.ChunkSize
		take := int64(math.Min(float64(end-off), float64(s.partSize(o, pn)-po)))
		f, err := os.Open(filepath.Join(s.opt.DataDir, o.ID, strconv.Itoa(pn)))
		if err != nil {
			return
		}
		_, err = io.Copy(w, io.NewSectionReader(f, po, take))
		f.Close()
		if err != nil {
			return
		}
		off += take
	}
}
