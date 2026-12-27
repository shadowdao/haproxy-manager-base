package whpheavy

import (
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestSmallRequestsNeverWait(t *testing.T) {
	g := newGate(10000, time.Hour)
	release, ok := g.acquire(10000)
	if !ok {
		t.Fatal("large request refused")
	}
	defer release()
	for range 100 {
		if _, ok := g.acquire(threshold); !ok {
			t.Fatal("small request held back")
		}
	}
}

func TestBytesInFlightAreBounded(t *testing.T) {
	g := newGate(15000, time.Minute)
	var now, peak, done atomic.Int64
	var wg sync.WaitGroup
	for i := range 60 {
		w := []int{7500, 1000, 3000}[i%3]
		wg.Add(1)
		go func() {
			defer wg.Done()
			release, ok := g.acquire(w)
			if !ok {
				return
			}
			defer release()
			n := now.Add(int64(w))
			for p := peak.Load(); n > p && !peak.CompareAndSwap(p, n); p = peak.Load() {
			}
			time.Sleep(2 * time.Millisecond)
			now.Add(int64(-w))
			done.Add(1)
		}()
	}
	wg.Wait()
	if peak.Load() > 15000 || done.Load() != 60 {
		t.Fatalf("peak=%d done=%d, want peak <= 15000 and done = 60", peak.Load(), done.Load())
	}
}

func TestOversizedRequestRunsAlone(t *testing.T) {
	g := newGate(1000, 10*time.Millisecond)
	release, ok := g.acquire(100000)
	if !ok {
		t.Fatal("request above the budget refused")
	}
	if _, ok := g.acquire(threshold + 1); ok {
		t.Fatal("second request admitted beside an oversized one")
	}
	release()
	if _, ok := g.acquire(threshold + 1); !ok {
		t.Fatal("budget not freed")
	}
}

func TestDisabledAndEnv(t *testing.T) {
	g := newGate(0, time.Millisecond)
	for range 8 {
		if _, ok := g.acquire(1 << 20); !ok {
			t.Fatal("disabled gate refused a request")
		}
	}
	for v, want := range map[string]int{"": defaultBudget, "0": 0, "65536": 65536, "-1": defaultBudget, "x": defaultBudget} {
		if got := budgetFromEnv(v); got != want {
			t.Errorf("budgetFromEnv(%q) = %d, want %d", v, got, want)
		}
	}
}

func TestWeight(t *testing.T) {
	for _, c := range []struct {
		query, body, headers string
		want                 int
	}{
		{"a=1&b=2", "", "", 1},
		{"", "a=1&b=2&c=3", "", 2},
		{"", `{"a":[1,2,3]}`, "", 2},
		{"", strings.Repeat("x", 1<<16), "accept: a, b, c", 0},
		{"", "", strings.Repeat("a=1; ", cookieAllowance+7), 7},
	} {
		if got := weight([]byte(c.query), []byte(c.body), []byte(c.headers)); got != c.want {
			t.Errorf("weight(%.20q, %.20q, %.20q) = %d, want %d", c.query, c.body, c.headers, got, c.want)
		}
	}
}
