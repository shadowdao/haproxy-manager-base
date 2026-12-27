package waftests

import (
	"net/url"
	"testing"

	corazaconf "github.com/corazawaf/coraza-coreruleset/coraza/v3"
	lts "github.com/corazawaf/coraza-coreruleset/lts/v4"
	"github.com/corazawaf/coraza/v3"
	"github.com/jcchavezs/mergefs"
	"github.com/jcchavezs/mergefs/io"
)

// 933180 is the local copy of the CRS 4.25.0 rule: it denies with no WAF mode
// switched on, and exclusions written for the CRS id still apply to it.
func TestVariableFunctionRule(t *testing.T) {
	load := func(extra string) coraza.WAF {
		w, err := coraza.NewWAF(coraza.NewWAFConfig().
			WithDirectives(shippedDirectives(t) + extra).
			WithRootFS(mergefs.Merge(lts.FS, corazaconf.FS, io.OSFS)))
		if err != nil {
			t.Fatalf("config.yaml does not load: %v", err)
		}
		return w
	}
	post := func(v string) req {
		return req{uri: "/x.php", ctype: urlenc, body: "content=" + url.QueryEscape(v)}
	}
	w := load("")
	for _, v := range []string{`$a(1)`, `$a[b[c[1]]](1)`, `$a["]"](1)`, `$a['[']( 1 )`} {
		got := run(w, post(v))
		if !got.matched[933180] || !got.blocked || got.status != 403 {
			t.Errorf("%q: blocked=%v status=%d, matched %v", v, got.blocked, got.status, got.ids())
		}
	}
	excluded := load("\nSecAction \"id:999100,phase:1,pass,nolog,ctl:ruleRemoveTargetById=933180;ARGS:content\"")
	if got := run(excluded, post(`$a[b[c[1]]](1)`)); got.matched[933180] {
		t.Errorf("exclusion on 933180 ignored, matched %v", got.ids())
	}
}
