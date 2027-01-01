package waftests

import (
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"

	corazaconf "github.com/corazawaf/coraza-coreruleset/coraza/v3"
	lts "github.com/corazawaf/coraza-coreruleset/lts/v4"
	"github.com/corazawaf/coraza/v3"
	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
	"github.com/corazawaf/coraza/v3/types"
	"github.com/jcchavezs/mergefs"
	"github.com/jcchavezs/mergefs/io"

	// The raw-body multipart pre-check the image compiles into coraza-spoa
	// (coraza-spoa/mpguard): it wraps Coraza's multipart body processor and
	// feeds rules 209646-209648, exactly as in the shipped binary.
	_ "mpguard"
)

// The directive order mirrors coraza-spoa/config.yaml. The Go module versions
// in go.mod are the ones the pinned coraza-spoa tag bundles (the same CRS pin
// as catalog-extractor/go.mod).
//
//	profile "image":  the image exactly as shipped (SecRuleEngine DetectionOnly,
//	                  the baked overrides.conf promotions).
//	profile "enforce": the image plus WHP's enforce-mode promotion of the
//	                  anomaly-score block (949110), which is what whp01 runs: any
//	                  inbound score >= 5 blocks, on any URL.
//	withExcl=false:   the same, WITHOUT app-exclusions.conf (the control: shows
//	                  the false positive is real and that the exclusion is what
//	                  removes it).
//
// optIn is the exact rule shape WHP is to render into pre-overrides.conf (loaded
// before app-exclusions.conf) for each host that enabled the dolibarr profile.
const optIn = `
SecRule &REQUEST_HEADERS:Host "@eq 1" \
    "id:990000900,phase:1,pass,nolog,t:none,chain"
SecRule REQUEST_HEADERS:Host "@rx ^(?:crm\.example\.com|erp\.example\.org)(?::[0-9]{1,5})?$" \
    "t:none,t:lowercase,setvar:tx.whp_app_dolibarr=1"
`

func directives(withExcl, enforce bool) string {
	excl := ""
	if withExcl {
		excl = "Include " + abs("../app-exclusions.conf")
	}
	promo := ""
	if enforce {
		promo = `SecRuleUpdateActionById 949110 "ctl:ruleEngine=On"`
	}
	return fmt.Sprintf(`
Include @coraza.conf-recommended
SecRequestBodyLimit 131072
SecRequestBodyInMemoryLimit 131072
SecRequestBodyLimitAction ProcessPartial
SecRequestBodyJsonDepthLimit 64
Include @crs-setup-lts.conf.example
%s
%s
Include %s
Include @owasp_crs_lts/*.conf
Include %s
%s
SecRuleEngine DetectionOnly
SecAuditEngine Off
`, optIn, excl, abs("../pre-crs-denies.conf"), abs("../overrides.conf"), promo)
}

func abs(p string) string {
	a, err := filepath.Abs(p)
	if err != nil {
		panic(err)
	}
	return a
}

// strictEnv gates the multipart parser-differential denies (overrides.conf
// rule 992909630, operator @whpEnvFlag in coraza-spoa/mpguard/envflag.go).
// WHP runs its sidecar with it set, so every profile below models WHP: the
// env is set before any WAF is built (the operator reads it at rule load).
// TestMultipartStrictGate builds its own WAFs with it unset / "0" to pin the
// image default (a standalone, non-WHP deployment).
const strictEnv = "CORAZA_MULTIPART_STRICT"

func TestMain(m *testing.M) {
	os.Setenv(strictEnv, "1")
	os.Exit(m.Run())
}

// buildWAFWithStrict builds an uncached image-profile WAF (exclusions on,
// detect-only + baked promotions) with CORAZA_MULTIPART_STRICT set to val,
// or unset when unset is true. Holds wafMu so no cached build sees the
// temporary value.
func buildWAFWithStrict(t *testing.T, val string, unset bool) coraza.WAF {
	return buildWAFWithStrictProfile(t, val, unset, false)
}

// buildWAFWithStrictProfile is buildWAFWithStrict with a choice of profile
// (enforce=true adds WHP's 949110 promotion).
func buildWAFWithStrictProfile(t *testing.T, val string, unset, enforce bool) coraza.WAF {
	return buildWAFWithStrictDirectives(t, val, unset, directives(true, enforce))
}

// buildWAFWithStrictEngine is the image profile with the final SecRuleEngine
// set to engine (a non-WHP deployment running On).
func buildWAFWithStrictEngine(t *testing.T, val, engine string) coraza.WAF {
	return buildWAFWithStrictDirectives(t, val, false,
		strings.Replace(directives(true, false), "SecRuleEngine DetectionOnly", "SecRuleEngine "+engine, 1))
}

func buildWAFWithStrictDirectives(t *testing.T, val string, unset bool, dirs string) coraza.WAF {
	t.Helper()
	wafMu.Lock()
	defer wafMu.Unlock()
	saved, had := os.LookupEnv(strictEnv)
	defer func() {
		if had {
			os.Setenv(strictEnv, saved)
		} else {
			os.Unsetenv(strictEnv)
		}
	}()
	if unset {
		os.Unsetenv(strictEnv)
	} else {
		os.Setenv(strictEnv, val)
	}
	w, err := coraza.NewWAF(coraza.NewWAFConfig().
		WithDirectives(dirs).
		WithRootFS(mergefs.Merge(lts.FS, corazaconf.FS, io.OSFS)))
	if err != nil {
		t.Fatalf("WAF build failed: %v", err)
	}
	return w
}

var (
	wafMu sync.Mutex
	wafs  = map[string]coraza.WAF{}
)

func getWAF(t *testing.T, withExcl, enforce bool) coraza.WAF {
	t.Helper()
	key := fmt.Sprint(withExcl, enforce)
	wafMu.Lock()
	defer wafMu.Unlock()
	if w, ok := wafs[key]; ok {
		return w
	}
	if _, err := os.Stat(abs("../overrides.conf")); err != nil {
		t.Fatal(err)
	}
	w, err := coraza.NewWAF(coraza.NewWAFConfig().
		WithDirectives(directives(withExcl, enforce)).
		WithRootFS(mergefs.Merge(lts.FS, corazaconf.FS, io.OSFS)))
	if err != nil {
		t.Fatalf("WAF build failed: %v", err)
	}
	wafs[key] = w
	return w
}

type req struct {
	method  string
	host    string
	uri     string
	cookie  string
	ctype   string
	body    string
	headers map[string]string
}

type verdict struct {
	blocked bool
	rule    int
	status  int    // interruption status (0 when not blocked)
	action  string // interruption action
	matched map[int]bool
	// id -> "VAR:key" list for every match, for diagnostics
	where map[int][]string
	// what coraza-spoa puts into txn.coraza.rule_ids (see exported)
	listed map[int]bool
	// every TX variable and HIGHEST_SEVERITY, as "name=value", sorted
	state []string
}

func (v verdict) ids() []int {
	var o []int
	for id := range v.matched {
		o = append(o, id)
	}
	sort.Ints(o)
	return o
}

// onRun, when set, sees every request passed to run (corpora in
// deny_order_test.go collects the other tests' requests with it).
var onRun func(req)

func run(w coraza.WAF, r req) verdict {
	if onRun != nil {
		onRun(r)
	}
	tx := w.NewTransaction()
	defer tx.Close()
	tx.ProcessConnection("203.0.113.9", 4000, "10.0.0.1", 80)
	m := r.method
	if m == "" {
		m = "POST"
	}
	tx.ProcessURI(r.uri, m, "HTTP/1.1")
	h := r.host
	if h == "" {
		h = "crm.example.com"
	}
	if h != "-" {
		tx.AddRequestHeader("host", h)
	}
	tx.AddRequestHeader("user-agent", "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/141.0.0.0 Safari/537.36")
	tx.AddRequestHeader("accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")
	if r.cookie != "" {
		tx.AddRequestHeader("cookie", r.cookie)
	}
	if r.ctype != "" {
		tx.AddRequestHeader("content-type", r.ctype)
	}
	for k, v := range r.headers {
		tx.AddRequestHeader(k, v)
	}
	if _, ok := r.headers["X-WHP-WAF-Body"]; !ok {
		tx.AddRequestHeader("x-whp-waf-body", "complete")
	}
	if m != "GET" {
		tx.AddRequestHeader("content-length", fmt.Sprint(len(r.body)))
	}
	it := tx.ProcessRequestHeaders()
	if it == nil {
		if r.body != "" {
			tx.WriteRequestBody([]byte(r.body))
		}
		it, _ = tx.ProcessRequestBody()
	}
	v := verdict{blocked: it != nil, matched: map[int]bool{}, where: map[int][]string{}, listed: exported(tx), state: txState(tx)}
	if it != nil {
		v.rule, v.status, v.action = it.RuleID, it.Status, it.Action
	}
	for _, mr := range tx.MatchedRules() {
		id := mr.Rule().ID()
		v.matched[id] = true
		for _, md := range mr.MatchedDatas() {
			v.where[id] = append(v.where[id], md.Variable().Name()+":"+md.Key())
		}
	}
	return v
}

// exported is the rule list coraza-spoa v0.9.2 returns to HAProxy when the
// request phase ends (internal/application.go, exportWAFMetrics and
// isAttackRule): matches with a message and an id in these ranges. The
// Dockerfile checks that the pinned version still exports 190000-199999.
func exported(tx types.Transaction) map[int]bool {
	out := map[int]bool{}
	for _, mr := range tx.MatchedRules() {
		id := mr.Rule().ID()
		if mr.Message() != "" && (id >= 910000 && id < 960000 || id >= 190000 && id < 200000) {
			out[id] = true
		}
	}
	return out
}

func txState(tx types.Transaction) []string {
	vars := tx.(plugintypes.TransactionState).Variables()
	out := []string{"HIGHEST_SEVERITY=" + vars.HighestSeverity().Get()}
	for _, m := range vars.TX().FindAll() {
		out = append(out, m.Key()+"="+m.Value())
	}
	sort.Strings(out)
	return out
}

// form renders an application/x-www-form-urlencoded body with the args in
// order.
func form(kv ...string) string {
	var p []string
	for i := 0; i+1 < len(kv); i += 2 {
		p = append(p, url.QueryEscape(kv[i])+"="+url.QueryEscape(kv[i+1]))
	}
	return strings.Join(p, "&")
}

// multipart renders a browser-style multipart body (boundary XB).
func multipart(kv ...string) string {
	var b strings.Builder
	for i := 0; i+1 < len(kv); i += 2 {
		b.WriteString("--XB\r\nContent-Disposition: form-data; name=\"" + kv[i] + "\"\r\n\r\n" + kv[i+1] + "\r\n")
	}
	b.WriteString("--XB--\r\n")
	return b.String()
}

const (
	urlenc = "application/x-www-form-urlencoded"
	mpType = "multipart/form-data; boundary=XB"
)
