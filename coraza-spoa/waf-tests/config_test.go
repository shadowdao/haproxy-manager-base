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

// The shipped config caps the number of arguments to bound inspection time.
// Up to the cap every argument is inspected, past the recommended file's 1000
// included; over it the request is denied, with no WAF mode switched on.
func TestShippedConfigArgumentLimit(t *testing.T) {
	w, err := coraza.NewWAF(coraza.NewWAFConfig().
		WithDirectives(shippedDirectives(t)).
		WithRootFS(mergefs.Merge(lts.FS, corazaconf.FS, io.OSFS)))
	if err != nil {
		t.Fatalf("config.yaml does not load: %v", err)
	}
	form := func(n int) req {
		return req{uri: "/x.php", ctype: urlenc, body: strings.Repeat("a=1&", n-1) + "a=1"}
	}
	query := func(n int) req {
		return req{method: "GET", uri: "/x.php?" + strings.Repeat("a&", n-1) + "a"}
	}
	list := func(n int) req {
		return req{uri: "/x.php", ctype: "application/json", body: "[" + strings.Repeat("1,", n-1) + "1]"}
	}
	// A GeoJSON polygon of n points: two values and one array per point.
	shape := func(n int) req {
		return req{uri: "/x.php", ctype: "application/json",
			body: `{"type":"Polygon","coordinates":[[` + strings.Repeat("[-122.12345,37.12345],", n-1) + `[-122.12345,37.12345]]]}`}
	}
	idList := func(n int) req {
		return req{uri: "/x.php", ctype: "application/json", body: `{"ids":[` + strings.Repeat("1234,", n-1) + `1234]}`}
	}

	for name, r := range map[string]req{
		"query": {method: "GET", uri: "/x.php?" + strings.Repeat("a=1&", 1500) + "f=../../../etc/passwd"},
		"body":  {uri: "/x.php", ctype: urlenc, body: strings.Repeat("a=1&", 1500) + "f=..%2F..%2F..%2Fetc%2Fpasswd"},
	} {
		if v := run(w, r); !v.matched[930120] || v.matched[209621] {
			t.Errorf("%s: argument 1501 not inspected, matched %v", name, v.ids())
		}
	}

	for name, r := range map[string]req{"form": form(2900), "query": query(2900), "json": list(2900),
		"polygon": shape(700), "id list": idList(2900)} {
		if v := run(w, r); v.matched[209620] || v.matched[209621] {
			t.Errorf("%s under the limit: matched %v", name, v.ids())
		}
	}

	// The total over query string and body is held to the same number.
	split := func(q, body int, f func(int) req) req {
		r := f(body)
		r.uri = query(q).uri
		return r
	}
	for name, r := range map[string]req{
		"query and form": split(1500, 1500, form),
		"query and json": split(1500, 1499, list), // an array counts itself too
	} {
		if v := run(w, r); v.matched[209620] || v.matched[209621] {
			t.Errorf("%s at the total limit: matched %v", name, v.ids())
		}
	}
	for name, r := range map[string]req{
		"query and form":           split(1501, 1500, form),
		"query and json":           split(1500, 1501, list),
		"query and form, both cap": split(3000, 3000, form),
	} {
		v := run(w, r)
		if !v.blocked || v.rule != 209620 || v.status != 400 {
			t.Errorf("%s over the total limit: blocked=%v rule=%d status=%d, matched %v", name, v.blocked, v.rule, v.status, v.ids())
		}
	}

	// Up to a full buffer of the smallest arguments.
	for name, r := range map[string]req{
		"form": form(3800), "query": query(7000), "json": list(7000),
	} {
		v := run(w, r)
		if !v.blocked || v.rule != 209621 || v.status != 400 {
			t.Errorf("%s over the limit: blocked=%v rule=%d status=%d, matched %v", name, v.blocked, v.rule, v.status, v.ids())
		}
	}
}
