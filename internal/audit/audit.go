// Package audit writes a tamper-evident (hash chained) JSON-lines audit log.
package audit

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"sync"
	"time"
)

type Event struct {
	Seq       uint64    `json:"seq"`
	Time      time.Time `json:"ts"`
	Action    string    `json:"action"`
	Principal string    `json:"principal,omitempty"`
	Peer      string    `json:"peer,omitempty"`
	Target    string    `json:"target,omitempty"`
	Result    string    `json:"result,omitempty"`
	Detail    string    `json:"detail,omitempty"`
	ReqID     string    `json:"req_id,omitempty"`
	Prev      string    `json:"prev"`
	Hash      string    `json:"hash"`
}

var secretRE = regexp.MustCompile(`xf_[0-9a-f]{8}_[A-Za-z0-9_-]{10,}`)

func redact(s string) string { return secretRE.ReplaceAllString(s, "xf_[redacted]") }

type Logger struct {
	mu     sync.Mutex
	f      *os.File
	seq    uint64
	prev   string
	mirror io.Writer
}

const genesis = "0000000000000000000000000000000000000000000000000000000000000000"

func hashOf(e Event) string {
	e.Hash = ""
	b, _ := json.Marshal(e)
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// Open appends to path, continuing the existing chain. mirror (e.g. stderr or journald) is optional.
func Open(path string, mirror io.Writer) (*Logger, error) {
	l := &Logger{prev: genesis, mirror: mirror}
	if _, err := Verify(path); err != nil && !os.IsNotExist(err) {
		return nil, fmt.Errorf("existing audit log failed verification (rotate it deliberately): %w", err)
	}
	if f, err := os.Open(path); err == nil {
		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 1<<20), 1<<20)
		for sc.Scan() {
			var e Event
			if json.Unmarshal(sc.Bytes(), &e) == nil {
				l.seq, l.prev = e.Seq, e.Hash
			}
		}
		f.Close()
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600)
	if err != nil {
		return nil, err
	}
	l.f = f
	return l, nil
}

func (l *Logger) Log(e Event) {
	e.Detail, e.Target, e.Peer = redact(e.Detail), redact(e.Target), redact(e.Peer)
	l.mu.Lock()
	defer l.mu.Unlock()
	l.seq++
	e.Seq, e.Time, e.Prev = l.seq, time.Now().UTC(), l.prev
	e.Hash = hashOf(e)
	b, _ := json.Marshal(e)
	b = append(b, '\n')
	l.f.Write(b)
	l.f.Sync()
	l.prev = e.Hash
	if l.mirror != nil {
		l.mirror.Write(b)
	}
}

func (l *Logger) Close() error { return l.f.Close() }

// Verify checks the whole chain and returns the number of valid events.
func Verify(path string) (int, error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	prev, n := genesis, 0
	for sc.Scan() {
		var e Event
		if err := json.Unmarshal(sc.Bytes(), &e); err != nil {
			return n, fmt.Errorf("line %d: %w", n+1, err)
		}
		if e.Prev != prev || e.Seq != uint64(n+1) || hashOf(e) != e.Hash {
			return n, fmt.Errorf("line %d: %w", n+1, errors.New("chain broken or entry modified"))
		}
		prev = e.Hash
		n++
	}
	return n, sc.Err()
}

// Tail returns up to the last n raw lines.
func Tail(path string, n int) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var lines []string
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for sc.Scan() {
		lines = append(lines, sc.Text())
		if len(lines) > n {
			lines = lines[1:]
		}
	}
	return lines, sc.Err()
}
