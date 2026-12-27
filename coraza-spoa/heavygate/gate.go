// Package whpheavy bounds how many request arguments coraza-spoa inspects at
// the same time, so that agent memory does not grow with the number of CPU
// cores. Memory use during inspection grows with the number of arguments a
// request splits into far more than with its size, so the bound is a budget of
// arguments shared by the requests that carry many of them. Requests with few
// arguments, however large, never wait.
//
// The Dockerfile copies this file into the upstream module as
// internal/whpheavy and applies patches/heavy-gate.patch, which calls Acquire
// before a transaction is created.
package whpheavy

import (
	"bytes"
	"context"
	"os"
	"strconv"
	"time"

	"golang.org/x/sync/semaphore"
)

const (
	// Requests with at most this many arguments never wait.
	threshold = 500
	// Cookie separators up to this many are ordinary and do not count.
	cookieAllowance = 64
	// About the most arguments a 16 KB inspected body can hold, so the worst
	// requests are inspected one at a time and lighter ones side by side.
	defaultBudget = 7500
	// The same as HAProxy's SPOE "timeout processing": a waiter that gives up
	// here is one HAProxy has already stopped waiting for, so skipping the
	// inspection changes nothing for that request. Raise it with that timeout.
	defaultWait = 500 * time.Millisecond

	budgetEnv = "CORAZA_HEAVY_ARGS" // 0 disables the gate
)

type gate struct {
	sem    *semaphore.Weighted // nil when disabled
	budget int
	wait   time.Duration
}

var std = newGate(budgetFromEnv(os.Getenv(budgetEnv)), defaultWait)

func budgetFromEnv(v string) int {
	n, err := strconv.Atoi(v)
	if err != nil || n < 0 {
		return defaultBudget
	}
	return n
}

func newGate(budget int, wait time.Duration) *gate {
	g := &gate{budget: budget, wait: wait}
	if budget > 0 {
		g.sem = semaphore.NewWeighted(int64(budget))
	}
	return g
}

// weight estimates the number of arguments from the separators, without
// parsing: "&" in the query and body, "," in a JSON body, ";" in the headers
// (cookies). It may count high, which only matters under load.
func weight(query, body, headers []byte) int {
	return bytes.Count(query, []byte("&")) +
		bytes.Count(body, []byte("&")) +
		bytes.Count(body, []byte(",")) +
		max(0, bytes.Count(headers, []byte(";"))-cookieAllowance)
}

// Acquire reserves part of the budget for a request with many arguments;
// others pass at once. When ok is true the caller must call release after the
// transaction is closed. ok is false when the budget did not come free in
// time: do not inspect the request.
func Acquire(query, body, headers []byte) (release func(), ok bool) {
	return std.acquire(weight(query, body, headers))
}

func (g *gate) acquire(w int) (func(), bool) {
	if g.sem == nil || w <= threshold {
		return func() {}, true
	}
	// A request larger than the whole budget runs alone.
	n := int64(min(w, g.budget))
	ctx, cancel := context.WithTimeout(context.Background(), g.wait)
	defer cancel()
	if g.sem.Acquire(ctx, n) != nil {
		return nil, false
	}
	return func() { g.sem.Release(n) }, true
}
