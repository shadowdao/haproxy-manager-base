package waftests

import (
	"os"
	"strings"
	"testing"

	corazaconf "github.com/corazawaf/coraza-coreruleset/coraza/v3"
	lts "github.com/corazawaf/coraza-coreruleset/lts/v4"
	"github.com/corazawaf/coraza/v3"
	"github.com/jcchavezs/mergefs"
	"github.com/jcchavezs/mergefs/io"
)

// shippedDirectives is the directive block of config.yaml with the image's
// /etc/coraza paths pointed at this repo and the audit log switched off.
func shippedDirectives(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile("../config.yaml")
	if err != nil {
		t.Fatal(err)
	}
	_, rest, ok := strings.Cut(string(b), "directives: |\n")
	if !ok {
		t.Fatal("config.yaml: no directives block")
	}
	var out []string
	for _, line := range strings.Split(rest, "\n") {
		if line != "" && !strings.HasPrefix(line, "      ") {
			break
		}
		line = strings.TrimPrefix(line, "      ")
		if strings.HasPrefix(line, "SecAudit") {
			continue
		}
		out = append(out, strings.Replace(line, "/etc/coraza/", abs("..")+"/", 1))
	}
	return strings.Join(out, "\n")
}

// The shipped config must load on this engine, and no argument may go
// uninspected: the recommended file stops reading at 1000 and, under
// DetectionOnly, only logs that.
func TestShippedConfigInspectsEveryArgument(t *testing.T) {
	w, err := coraza.NewWAF(coraza.NewWAFConfig().
		WithDirectives(shippedDirectives(t)).
		WithRootFS(mergefs.Merge(lts.FS, corazaconf.FS, io.OSFS)))
	if err != nil {
		t.Fatalf("config.yaml does not load: %v", err)
	}
	filler := strings.Repeat("a=1&", 1500)
	for name, r := range map[string]req{
		"query": {method: "GET", uri: "/x.php?" + filler + "f=../../../etc/passwd"},
		"body":  {uri: "/x.php", ctype: urlenc, body: filler + "f=..%2F..%2F..%2Fetc%2Fpasswd"},
	} {
		v := run(w, r)
		if !v.matched[930120] {
			t.Errorf("%s: argument past 1000 was not inspected, matched %v", name, v.ids())
		}
		if v.matched[200004] || v.matched[200005] {
			t.Errorf("%s: argument limit reached, matched %v", name, v.ids())
		}
	}
}
