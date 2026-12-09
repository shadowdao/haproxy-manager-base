//go:build phpparity

package waftests

// Real-PHP parity for the multipart rules: run with php-parity/run.sh, which
// starts php:8.3-cli and php:8.5-cli (`php -S`, the same rfc1867 parser FPM
// and LSAPI use) and sets PHP_PARITY="8.3=host:port,8.5=host:port".
//
//  1. Every body the WAF lets through: each of PHP's $_POST values and
//     $_FILES names is one of Coraza's ARGS_POST values / FILES (nothing
//     reaches the application that the rules did not see; PHP keeps only the
//     last of several same-named fields, so it may see fewer). Includes
//     20k+ random bodies built from the tokens both parsers split on.
//  2. Every raw-body bypass: PHP really does hand the application a value
//     Coraza never inspected (or inspected decoded), and the WAF denies it.

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"math/rand"
	"net"
	"net/http"
	"os"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/corazawaf/coraza/v3"
	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
)

type phpView struct {
	PHP   string   `json:"php"`
	Post  []string `json:"post"`
	Files []string `json:"files"`
}

func phpTargets(t *testing.T) map[string]string {
	env := os.Getenv("PHP_PARITY")
	if env == "" {
		t.Skip("PHP_PARITY not set (run php-parity/run.sh)")
	}
	out := map[string]string{}
	for _, kv := range strings.Split(env, ",") {
		k, v, _ := strings.Cut(kv, "=")
		out[k] = v
	}
	return out
}

func phpPost(t *testing.T, addr string, r req) phpView {
	t.Helper()
	var conn net.Conn
	var err error
	for i := 0; i < 20; i++ {
		if conn, err = net.DialTimeout("tcp", addr, 2*time.Second); err == nil {
			break
		}
		time.Sleep(250 * time.Millisecond)
	}
	if err != nil {
		t.Fatalf("php at %s: %v", addr, err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	fmt.Fprintf(conn, "POST /index.php HTTP/1.1\r\nHost: x\r\nContent-Type: %s\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", r.ctype, len(r.body), r.body)
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatalf("php response: %v", err)
	}
	b, _ := io.ReadAll(resp.Body)
	var v phpView
	if err := json.Unmarshal(b, &v); err != nil {
		t.Fatalf("php said %q: %v", b, err)
	}
	return v
}

// corazaView runs the image profile and returns the verdict plus ARGS_POST
// values and FILES names as the rules saw them.
func corazaView(w coraza.WAF, r req) (blocked bool, rule int, post, files []string) {
	tx := w.NewTransaction()
	defer tx.Close()
	tx.ProcessURI("/index.php", "POST", "HTTP/1.1")
	tx.AddRequestHeader("host", "x")
	tx.AddRequestHeader("content-type", r.ctype)
	tx.AddRequestHeader("content-length", fmt.Sprint(len(r.body)))
	tx.AddRequestHeader("x-whp-waf-body", "complete")
	it := tx.ProcessRequestHeaders()
	if it == nil {
		_, _, _ = tx.WriteRequestBody([]byte(r.body))
		it, _ = tx.ProcessRequestBody()
	}
	vars := tx.(plugintypes.TransactionState).Variables()
	for _, md := range vars.ArgsPost().FindAll() {
		post = append(post, md.Value())
	}
	for _, md := range vars.Files().FindAll() {
		files = append(files, md.Value())
	}
	if it != nil {
		return true, it.RuleID, post, files
	}
	return false, 0, post, files
}

func sorted(s []string) string {
	c := append([]string(nil), s...)
	sort.Strings(c)
	b, _ := json.Marshal(c)
	return string(b)
}

func TestPHPParityAllowedBodies(t *testing.T) {
	targets := phpTargets(t)
	w := getWAF(t, true, false)
	bodies := clientBodies()
	for name, r := range map[string]req{
		"browser fields": mpReq("x", "/", mpType, mpPart(`Content-Disposition: form-data; name="a"`, "1"),
			mpPart(`Content-Disposition: form-data; name="b"`, "two\r\nlines")),
		"LWSP after delimiter (Go splits, PHP must too or drop)": {ctype: mpType,
			body: "--XB \r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nv1\r\n--XB--\r\n"},
		"boundary prefix inside a field": {ctype: mpType,
			body: mpPart(`Content-Disposition: form-data; name="a"`, "x\r\n--XBjunk\r\ny") + "--XB--\r\n"},
	} {
		bodies[name] = r
	}
	for name, r := range bodies {
		blocked, rule, post, files := corazaView(w, r)
		if blocked {
			t.Logf("%s: denied by %d, parity not required", name, rule)
			continue
		}
		for ver, addr := range targets {
			p := phpPost(t, addr, r)
			// PHP may see LESS than Coraza (a part it drops), never more.
			for _, v := range p.Post {
				if !contains(post, v) {
					t.Errorf("[PHP %s] %s: PHP field value %q never reached the rules (Coraza saw %s)", p.PHP, name, v, sorted(post))
				}
			}
			for _, f := range p.Files {
				if !contains(files, f) {
					t.Errorf("[PHP %s] %s: PHP file %q not in FILES %s", p.PHP, name, f, sorted(files))
				}
			}
			if !subMultiset(p.Post, post) || !subMultiset(p.Files, files) {
				t.Errorf("[PHP %s/%s] %s: PHP post %s files %s; Coraza post %s files %s", ver, p.PHP, name, sorted(p.Post), sorted(p.Files), sorted(post), sorted(files))
			}
		}
	}
}

// subMultiset: every value PHP got was inspected by Coraza (PHP keeps only
// the last of several same-named fields, so it may see fewer, never others).
func subMultiset(php, coraza []string) bool {
	left := map[string]int{}
	for _, v := range coraza {
		left[v]++
	}
	for _, v := range php {
		if left[v] == 0 {
			return false
		}
		left[v]--
	}
	return true
}

func contains(s []string, v string) bool {
	for _, x := range s {
		if x == v {
			return true
		}
	}
	return false
}

func TestPHPParityBypassesAreRealAndDenied(t *testing.T) {
	targets := phpTargets(t)
	w := getWAF(t, true, false)
	const marker = "MARK=3Cscript=3E"
	for name, c := range rawBypasses(marker) {
		if name == "base64 field" {
			continue // neither parser decodes base64: denied by policy only
		}
		r := req{ctype: mpType, body: c.body}
		blocked, _, post, _ := corazaView(w, r)
		if !blocked {
			t.Errorf("%s: not denied", name)
		}
		for ver, addr := range targets {
			p := phpPost(t, addr, r)
			hidden := ""
			for _, v := range p.Post {
				if strings.Contains(v, marker) {
					hidden = v
				}
			}
			if hidden == "" {
				t.Errorf("[PHP %s] %s: PHP did not hand the app the raw hidden value (post %s): the differential is gone or the case is wrong", ver, name, sorted(p.Post))
			}
			if contains(post, hidden) {
				t.Errorf("[PHP %s] %s: Coraza saw the raw value too (%s): not a differential", ver, name, sorted(post))
			}
			t.Logf("[PHP %s] %s: PHP post %s, Coraza ARGS_POST %s", p.PHP, name, sorted(p.Post), sorted(post))
		}
	}
}

// Random bodies built from the tokens both parsers care about (delimiters,
// CR, LF, padding, header lines, QP). Whatever the WAF lets through must
// reach PHP exactly as the rules saw it. Deterministic seed; PARITY_N bodies.
func TestPHPParityRandomBodies(t *testing.T) {
	targets := phpTargets(t)
	w := getWAF(t, true, false)
	toks := []string{"--XB", "--XB--", "\r\n", "\r\n", "\r\n", "\n", "\r", " ", "\t", "-",
		"Content-Disposition: form-data; name=\"a\"", "Content-Disposition: form-data; name=\"b\"; filename=\"f.txt\"",
		"Content-Type: text/plain", "Content-Transfer-Encoding: quoted-printable", "Content-Transfer-Encoding: binary",
		"\r\n\r\n", "v1", "v=3D2", "x", ":", "--XBz", "\r\n--XB\r\n", "\r\n--XB--\r\n",
		// Padding toward PHP's 5120-byte header buffer (MaxLine is 4096).
		"X-Pad: " + strings.Repeat("A", 1900), strings.Repeat("B", 1300)}
	n := 3000
	if v := os.Getenv("PARITY_N"); v != "" {
		fmt.Sscan(v, &n)
	}
	seed := int64(20261209)
	if v := os.Getenv("PARITY_SEED"); v != "" {
		fmt.Sscan(v, &seed)
	}
	rng := rand.New(rand.NewSource(seed))
	hdrs := []string{`Content-Disposition: form-data; name="a"`, `Content-Disposition: form-data; name="b"; filename="f.txt"`,
		"Content-Type: text/plain", "Content-Transfer-Encoding: binary", "Content-Transfer-Encoding: quoted-printable",
		"X-Pad: " + strings.Repeat("A", 2000)}
	pick := func(p float64, a, b string) string {
		if rng.Float64() < p {
			return a
		}
		return b
	}
	allowed := 0
	for i := 0; i < n; i++ {
		// Structured bodies (parts, header lines, values) with a small chance
		// of damage at every seam, so a good share is still let through.
		var b strings.Builder
		for p, m := 0, 1+rng.Intn(3); p < m; p++ {
			b.WriteString(pick(0.9, "--XB", toks[rng.Intn(len(toks))]))
			b.WriteString(pick(0.85, "\r\n", toks[rng.Intn(len(toks))]))
			b.WriteString(hdrs[rng.Intn(2)])
			if rng.Intn(3) == 0 {
				b.WriteString(pick(0.85, "\r\n", toks[rng.Intn(len(toks))]) + hdrs[2+rng.Intn(4)])
			}
			b.WriteString(pick(0.85, "\r\n\r\n", toks[rng.Intn(len(toks))]))
			for k, kk := 0, rng.Intn(5); k < kk; k++ {
				b.WriteString(toks[rng.Intn(len(toks))])
			}
			b.WriteString(pick(0.85, "\r\n", toks[rng.Intn(len(toks))]))
		}
		b.WriteString(pick(0.85, "--XB--", toks[rng.Intn(len(toks))]))
		b.WriteString(pick(0.7, "\r\n", toks[rng.Intn(len(toks))]))
		r := req{ctype: mpType, body: b.String()}
		blocked, _, post, files := corazaView(w, r)
		if blocked {
			continue
		}
		allowed++
		for ver, addr := range targets {
			p := phpPost(t, addr, r)
			if !subMultiset(p.Post, post) || !subMultiset(p.Files, files) {
				t.Errorf("[PHP %s] body %q: PHP post %s files %s; Coraza post %s files %s", ver, r.body, sorted(p.Post), sorted(p.Files), sorted(post), sorted(files))
			}
		}
	}
	t.Logf("%d of %d random bodies allowed and compared against %d PHP versions", allowed, n, len(targets))
	if allowed < n/20 {
		t.Errorf("only %d bodies allowed: the corpus does not exercise parity", allowed)
	}
}
