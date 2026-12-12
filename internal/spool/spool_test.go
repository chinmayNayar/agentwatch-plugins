package spool

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"testing"
	"time"
)

type body struct {
	N  int    `json:"n"`
	ID string `json:"event_id"`
}

func (b body) EventID() string { return b.ID }

func TestAppendFlushRetryDedupe(t *testing.T) {
	s := New(t.TempDir())
	for i := 0; i < 5; i++ {
		if err := s.Append("ingest", body{N: i, ID: "e" + string(rune('0'+i))}); err != nil {
			t.Fatal(err)
		}
	}
	// A retried batch: the same event id twice is sent once.
	_ = s.Append("ingest", body{N: 9, ID: "e0"})
	var got []string
	down := true
	send := func(r Record) SendResult {
		if down && r.ID == "e2" {
			return Retry
		}
		got = append(got, r.ID)
		return Sent
	}
	sent, _, _ := s.Flush(context.Background(), send)
	if sent != 2 || len(got) != 2 {
		t.Fatalf("first pass sent %d (%v)", sent, got)
	}
	if s.Pending() != 4 { // e2, e3, e4, e0-dup kept for later
		t.Fatalf("pending %d", s.Pending())
	}
	down = false
	got = nil
	sent, _, _ = s.Flush(context.Background(), send)
	// Within one pass a duplicate id is sent once; across passes the server
	// dedupes by event_id, so the duplicate goes out with the same id.
	if sent != 4 || got[3] != "e0" {
		t.Fatalf("second pass sent %d: %v", sent, got)
	}
	if s.Pending() != 0 {
		t.Fatalf("left %d", s.Pending())
	}
}

func TestPermanentFailuresGoToDead(t *testing.T) {
	dir := t.TempDir()
	s := New(dir)
	_ = s.Append("ingest", body{N: 1, ID: "a"})
	_, dead, _ := s.Flush(context.Background(), func(Record) SendResult { return Permanent })
	if dead != 1 || s.Pending() != 0 {
		t.Fatalf("dead=%d pending=%d", dead, s.Pending())
	}
	if _, err := os.Stat(filepath.Join(dir, "dead", "dead.jsonl")); err != nil {
		t.Fatal(err)
	}
}

// Spool full: the oldest telemetry is dropped first, sensor security events
// are kept, and every drop is counted for the heartbeat.
func TestFullSpoolDropsOldestTelemetryFirstAndCounts(t *testing.T) {
	old := MaxBytes
	MaxBytes = 600
	defer func() { MaxBytes = old }()
	s := New(t.TempDir())
	for i := 0; i < 20; i++ {
		if err := s.Append("ingest", body{N: i, ID: NewID()}); err != nil {
			t.Fatalf("append %d: %v (room should be made by dropping old telemetry)", i, err)
		}
	}
	if s.size() > MaxBytes {
		t.Fatalf("spool grew past the cap: %d", s.size())
	}
	ns := ingestNumbers(t, s)
	if len(ns) == 0 || ns[len(ns)-1] != 19 {
		t.Fatalf("newest telemetry must be kept; have %v", ns)
	}
	if ns[0] == 0 {
		t.Fatalf("oldest telemetry must go first; have %v", ns)
	}
	dropped := s.Dropped()
	if dropped != 20-len(ns) {
		t.Fatalf("dropped count %d, want %d", dropped, 20-len(ns))
	}
	s.ResetDropped(dropped)
	if s.Dropped() != 0 {
		t.Fatal("reset failed")
	}
}

func TestFullSpoolKeepsSecurityEvents(t *testing.T) {
	old := MaxBytes
	MaxBytes = 600
	defer func() { MaxBytes = old }()
	s := New(t.TempDir())
	if err := s.Append("event", body{N: -1, ID: NewID()}); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 20; i++ {
		_ = s.Append("ingest", body{N: i, ID: NewID()})
	}
	if err := s.Append("event", body{N: -2, ID: NewID()}); err != nil {
		t.Fatalf("a security event must be kept when telemetry fills the spool: %v", err)
	}
	evs := typeCount(t, s, "event")
	if evs != 2 {
		t.Fatalf("security events kept: %d, want 2", evs)
	}
}

func TestFullSpoolWhileFlusherRunsDropsTheNewTelemetry(t *testing.T) {
	old := MaxBytes
	MaxBytes = 600
	defer func() { MaxBytes = old }()
	s := New(t.TempDir())
	for i := 0; i < 20; i++ {
		_ = s.Append("ingest", body{N: i, ID: NewID()})
	}
	unlock, ok := s.Lock() // a flusher is sending: segments must not be rewritten under it
	if !ok {
		t.Fatal("lock")
	}
	defer unlock()
	before := s.Dropped()
	if err := s.Append("ingest", body{N: 99, ID: NewID()}); err != ErrFull {
		t.Fatalf("want ErrFull while the flusher holds the lock, got %v", err)
	}
	if s.Dropped() != before+1 {
		t.Fatal("the drop must be counted")
	}
}

func allRecords(t *testing.T, s *Spool) []Record {
	t.Helper()
	var out []Record
	for _, f := range s.files(true) {
		lines, _ := readLines(f)
		for _, l := range lines {
			var r Record
			if json.Unmarshal(l, &r) == nil {
				out = append(out, r)
			}
		}
	}
	return out
}

func ingestNumbers(t *testing.T, s *Spool) []int {
	var ns []int
	for _, r := range allRecords(t, s) {
		if r.Type != "ingest" {
			continue
		}
		var b body
		_ = json.Unmarshal(r.Body, &b)
		ns = append(ns, b.N)
	}
	sort.Ints(ns)
	return ns
}

func typeCount(t *testing.T, s *Spool, typ string) int {
	n := 0
	for _, r := range allRecords(t, s) {
		if r.Type == typ {
			n++
		}
	}
	return n
}

func TestOneFlusherAtATime(t *testing.T) {
	s := New(t.TempDir())
	unlock, ok := s.Lock()
	if !ok {
		t.Fatal("first lock failed")
	}
	if _, ok2 := s.Lock(); ok2 {
		t.Fatal("second lock succeeded")
	}
	unlock()
	if _, ok3 := s.Lock(); !ok3 {
		t.Fatal("lock not released")
	}
}

func TestStaleLockIsTakenOver(t *testing.T) {
	dir := t.TempDir()
	s := New(dir)
	p := filepath.Join(dir, ".lock")
	_ = os.WriteFile(p, []byte("1"), 0o600)
	old := time.Now().Add(-10 * time.Minute)
	_ = os.Chtimes(p, old, old)
	if _, ok := s.Lock(); !ok {
		t.Fatal("stale lock not taken over")
	}
}

func TestConcurrentAppendsKeepWholeLines(t *testing.T) {
	s := New(t.TempDir())
	var wg sync.WaitGroup
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func(i int) { defer wg.Done(); _ = s.Append("ingest", body{N: i, ID: NewID()}) }(i)
	}
	wg.Wait()
	n := 0
	_, _, _ = s.Flush(context.Background(), func(Record) SendResult { n++; return Sent })
	if n != 50 {
		t.Fatalf("sent %d of 50 (a torn line would be dropped as invalid)", n)
	}
}
