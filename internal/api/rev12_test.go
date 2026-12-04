package api

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"xfer/internal/engine"
	"xfer/internal/journal"
	"xfer/internal/policy"
)

// when more
// than 1,000 transfers match, the list keeps the most recent 1,000 by creation time, with and without a
// state filter. The oldest of 1,001 failed uploads carries a pending source delete, so a list that kept the
// oldest 1,000 instead would include it and drop the newest row.
func TestListCapKeepsMostRecentTransfers(t *testing.T) {
	state := t.TempDir()
	j, _, err := journal.Open(filepath.Join(state, "journal.log"))
	if err != nil {
		t.Fatal(err)
	}
	when := time.Now().Add(-time.Hour)
	var ids []string
	for i := 0; i <= 1000; i++ {
		at := when.Add(time.Duration(i) * time.Second)
		tr := engine.Transfer{ID: fmt.Sprintf("tr_%012x", i), Created: at, Updated: at, Kind: "upload", State: engine.StateFailed, DeleteSource: i == 0, PostPending: i == 0}
		b, err := json.Marshal(map[string]any{"t": "tr", "tr": &tr})
		if err != nil {
			t.Fatal(err)
		}
		if err := j.Append(b); err != nil {
			t.Fatal(err)
		}
		ids = append(ids, tr.ID)
	}
	if err := j.Close(); err != nil {
		t.Fatal(err)
	}
	f := newFx(t, policy.ModeUnprivileged, func(c *engine.Config) { c.StateDir = state })
	if tr, ok := f.en.Get(ids[0]); !ok || !tr.DeleteSource || !tr.PostPending {
		t.Fatalf("sentinel %v %v after replay", tr, ok)
	}
	for _, path := range []string{"/v1/transfers", "/v1/transfers?state=failed"} {
		w, _ := f.do(f.admin, "GET", path, nil)
		if w.Code != 200 {
			t.Fatalf("%s: %d %s", path, w.Code, w.Body)
		}
		var got struct{ Transfers []engine.Transfer }
		if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
			t.Fatal(err)
		}
		if len(got.Transfers) != 1000 {
			t.Fatalf("%s: %d rows, want 1000", path, len(got.Transfers))
		}
		for _, tr := range got.Transfers {
			if tr.DeleteSource || tr.ID == ids[0] {
				t.Fatalf("%s: the oldest transfer %s (pending delete) is listed; the cap must keep the most recent", path, tr.ID)
			}
		}
		if first, last := got.Transfers[0].ID, got.Transfers[999].ID; first != ids[1] || last != ids[1000] {
			t.Fatalf("%s: rows %s..%s, want %s..%s", path, first, last, ids[1], ids[1000])
		}
	}
}
