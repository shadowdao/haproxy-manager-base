package waftests

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/corazawaf/coraza/v3"
)

// pre-crs-denies.conf: detection-only copies (1996xx) of the rules in
// overrides.conf that deny on their own merit (2096xx). They name the original
// in txn.coraza.rule_ids also when 949110 ends the request before it runs, and
// change nothing else.

const (
	copiesFile     = "pre-crs-denies.conf"
	copyOffset     = 10000 // id of the original minus id of its copy
	enforcePromo   = "\nSecRuleUpdateActionById 949110 \"ctl:ruleEngine=On\"\n"
	sqliQuery      = "zz=1%27%20UNION%20SELECT%20user_pass%20FROM%20wp_users--%20-"
	nestedArgName  = "n[][][][][][][][][][][][][][][][][]" // 17 levels: 209610
	nestedArgQuery = nestedArgName + "=1"
	denyOrderHost  = "www.example.com"
	// ownDeny is an operator's deny rule that does not switch the engine on.
	ownDeny = "\nSecRule ARGS:op \"@streq 1\" \"id:999002,phase:2,deny,status:403,log,t:none\"\n"
)

// full runs every engine and strict mode in the two comparison tests, with more
// random bodies (minutes of CPU). The image build runs the modes WHP uses.
var full = os.Getenv("DENY_ORDER_FULL") == "1"

func isCopy(id int) bool { return id >= 199600 && id <= 199699 }

// strictOnly: the original denies only with CORAZA_MULTIPART_STRICT=1.
func strictOnly(original int) bool { return original >= 209630 }

// imageDirectives is the shipped config.yaml plus the Dolibarr opt-in of this
// package's corpora and, for enforce, WHP's promotion of 949110.
func imageDirectives(t *testing.T, enforce bool) string {
	t.Helper()
	d := insertBefore(t, shippedDirectives(t), "Include "+abs("../pre-overrides.conf"), optIn)
	if enforce {
		d += enforcePromo
	}
	return d
}

func insertBefore(t *testing.T, dirs, line, text string) string {
	t.Helper()
	if strings.Count(dirs, line+"\n") != 1 {
		t.Fatalf("%q is not in the directives exactly once", line)
	}
	return strings.Replace(dirs, line+"\n", text+"\n"+line+"\n", 1)
}

// withoutCopies is the same configuration as it was before the copies existed.
func withoutCopies(t *testing.T, dirs string) string {
	t.Helper()
	inc := "Include " + abs("../"+copiesFile) + "\n"
	if strings.Count(dirs, inc) != 1 {
		t.Fatalf("want one Include of %s", copiesFile)
	}
	return strings.Replace(dirs, inc, "", 1)
}

func engineOn(dirs string) string {
	return strings.Replace(dirs, "SecRuleEngine DetectionOnly", "SecRuleEngine On", 1)
}

func withQuery(r req, q string) req {
	sep := "?"
	if strings.Contains(r.uri, "?") {
		sep = "&"
	}
	r.uri += sep + q
	return r
}

// denyPayloads has one request per deny rule. 209649 needs 209640 out of
// the way: Coraza 3.9 reports an unterminated body as a parse error as well.
func denyPayloads() map[int]req {
	cd := `Content-Disposition: form-data; name="msg"`
	mp := func(parts ...string) req { return mpReq(denyOrderHost, "/contact.php", mpType, parts...) }
	out := map[int]req{
		209610: {host: denyOrderHost, uri: "/contact.php", ctype: urlenc, body: form(nestedArgName, "1")},
		209613: mp(mpPart(cd+strings.Repeat("\r\nX-A: b", 40), "hello")),
		209615: mp(strings.Repeat(mpPart(`Content-Disposition: form-data; name="f[]"; filename=""`, ""), 65)),
		209616: mp(mpPart(`Content-Disposition: form-data; name="PHP_SESSION_UPLOAD_PROGRESS"`, "x")),
		209631: {host: denyOrderHost, uri: "/contact.php", ctype: mpType, body: mpBody(mpPart(cd, "hello")),
			headers: map[string]string{"Content-Type": mpType}},
		209632: {host: denyOrderHost, uri: "/contact.php", ctype: "multipart/form-data; BOUNDARY=XB", body: mpBody(mpPart(cd, "hello"))},
		209633: mp(mpPart(cd+`; filename*=UTF-8''x.txt`, "hello")),
		209634: mp(mpPart(cd+`; name="other"`, "hello")),
		209638: mp(mpPart(cd+`; filename="x.txt"; size=10`, "hello")),
		209639: mp(mpPart(cd+"\r\n"+cd, "hello")),
		209640: mp("--XB\r\n" + cd + "\r\nbroken header line\r\n\r\nhello\r\n"),
	}
	raw := rawBypasses("hello")
	for id, name := range map[int]string{209646: "part after close", 209647: "bare LF before delimiter in a file",
		209648: "quoted-printable field", 209649: "no closing boundary"} {
		stamp := "partial" // on a complete body 209640 denies first
		if id == 209649 {
			stamp = "complete"
		}
		out[id] = req{host: denyOrderHost, uri: "/contact.php", ctype: mpType, body: raw[name].body,
			headers: map[string]string{"X-WHP-WAF-Body": stamp}}
	}
	return out
}

// partialChainRequests match the first link(s) of a deny rule's chain, or its
// counters, but not the whole rule: nothing here is denied by one.
func partialChainRequests() map[string]req {
	cd := `Content-Disposition: form-data; name="msg"`
	cut := mpReq(denyOrderHost, "/contact.php", mpType, "--XB\r\n"+cd+"\r\nbroken header line\r\n\r\nhello\r\n")
	cut.headers = map[string]string{"X-WHP-WAF-Body": "partial"}
	// Complete, the repeated header is a parse error and 209640 denies.
	headers := mpReq(denyOrderHost, "/contact.php", mpType, mpPart(cd+strings.Repeat("\r\nX-A: b", 30), "hello"))
	headers.headers = cut.headers
	return map[string]req{
		"209616: field name, not multipart": {host: denyOrderHost, uri: "/contact.php", ctype: urlenc,
			body: form("PHP_SESSION_UPLOAD_PROGRESS", "x")},
		"209631: two Content-Type, not multipart": {host: denyOrderHost, uri: "/contact.php", ctype: urlenc, body: form("a", "1"),
			headers: map[string]string{"Content-Type": urlenc}},
		"209632-209640: ordinary multipart": mpReq(denyOrderHost, "/contact.php", mpType, mpPart(cd, "hello")),
		"209640: parse error, cut body":     cut,
		"209613: 30 part headers":           headers,
		"209615: 20 empty files": mpReq(denyOrderHost, "/contact.php", mpType,
			strings.Repeat(mpPart(`Content-Disposition: form-data; name="f[]"; filename=""`, ""), 20)),
		"209641-209645: ordinary signature": post("/user/card.php?id=7", urlenc, "token", tok, "signature", sigTable),
	}
}

// dolibarrDenyPayloads has one request per deny rule of app-exclusions.conf.
func dolibarrDenyPayloads() map[int]req {
	p := func(uri, arg string) req {
		return post(uri, urlenc, "token", tok, "action", "update", arg, "<p>$(id)</p>")
	}
	return map[int]req{
		209641: p("/user/card.php?id=7", "signature"),
		209642: p("/admin/mails_templates.php", "content"),
		209643: p("/comm/mailing/card.php", "bodyemail"),
		209644: p("/comm/action/card.php", "note"),
		209645: p("/comm/propal/card.php?id=3", "note_public"),
	}
}

// The corpora are the requests of this package's other tests, taken as those
// tests send them, so a request added there is compared here as well.
func corpora(t *testing.T) []req {
	t.Helper()
	seen := map[string]bool{}
	var out []req
	add := func(r req) {
		if k := fmt.Sprintf("%q", r); !seen[k] {
			seen[k] = true
			out = append(out, r)
		}
	}
	onRun = add
	defer func() { onRun = nil }()
	for _, c := range []struct {
		name string
		test func(*testing.T)
	}{
		{"ShippedConfigArgumentLimit", TestShippedConfigArgumentLimit},
		{"SignatureSave", TestSignatureSave},
		{"GroupsAndArgs", TestGroupsAndArgs},
		{"StillBlocks", TestStillBlocks},
		{"NotDolibarr", TestNotDolibarr},
		{"HostOptIn", TestHostOptIn},
		{"RichTextStillDetected", TestRichTextStillDetected},
		{"RCEStillDeniedImageProfile", TestRCEStillDeniedImageProfile},
		{"MultipartDifferential", TestMultipartDifferential},
		{"FilenameStarPartIsInspected", TestFilenameStarPartIsInspected},
		{"DifferentialShapesDenied", TestDifferentialShapesDenied},
		{"StrictErrorOnlyOnCompleteBody", TestStrictErrorOnlyOnCompleteBody},
		{"LegitMultipartPasses", TestLegitMultipartPasses},
		{"PartCountIsPerPart", TestPartCountIsPerPart},
		{"CutBodyIsNotAStrictError", TestCutBodyIsNotAStrictError},
		{"RawBodyBypassesDenied", TestRawBodyBypassesDenied},
		{"RawBodyClientsPass", TestRawBodyClientsPass},
		{"RawBodyTruncatedUploadsPass", TestRawBodyTruncatedUploadsPass},
		{"VariableFunctionRule", TestVariableFunctionRule},
	} {
		before := len(out)
		if !t.Run("corpus/"+c.name, c.test) {
			t.Fatalf("%s failed", c.name)
		}
		if len(out) == before {
			t.Errorf("%s added no request", c.name)
		}
	}
	for _, r := range denyPayloads() {
		add(r)
	}
	for _, r := range dolibarrDenyPayloads() {
		add(r)
	}
	for _, r := range partialChainRequests() {
		add(r)
	}
	random := 60
	if full {
		random = 300
	}
	for _, body := range randomBodies(random, 20261209) {
		add(req{ctype: mpType, body: body})
	}
	return out
}

// A request that a 2096xx rule would deny always has the copy in the list,
// alone and when the anomaly score ends the request first, in every engine
// mode. Where the original does not deny (multipart strict mode off or log),
// the copy is not listed.
func TestDenyOrder_CopyIsListed(t *testing.T) {
	payloads := denyPayloads()
	for _, p := range []struct {
		name string
		dirs string
		// the rules that may end a request holding an SQL injection as well
		first []int
	}{
		{"image", imageDirectives(t, false), nil}, // the original
		{"enforce", imageDirectives(t, true), []int{949110}},
		// With the engine on, Coraza's own 200002, 200003 and 200013 deny some of the
		// bodies before the copies run. HAProxy gets them as ruleid.
		{"engine on", engineOn(imageDirectives(t, false)), []int{949110, 200002, 200003, 200013}},
	} {
		for _, strict := range []string{"", "log", "1"} {
			w := buildWAFWithStrictDirectives(t, strict, strict == "", p.dirs)
			scoreFirst := 0
			for id, r := range payloads {
				denies := strict == "1" || !strictOnly(id)
				for _, sqli := range []bool{false, true} { // the second adds to the first
					name := fmt.Sprintf("%s, strict %q, %d, SQL injection %v", p.name, strict, id, sqli)
					if sqli {
						r = withQuery(r, sqliQuery)
					}
					v := run(w, r)
					if v.rule >= 200000 && v.rule <= 200013 {
						if p.name != "engine on" {
							t.Errorf("%s: blocked by %d", name, v.rule)
						}
						continue
					}
					if v.listed[id-copyOffset] != denies {
						t.Errorf("%s: listed %v, want copy listed=%v", name, v.listed, denies)
					}
					if denies && !v.blocked {
						t.Errorf("%s: not blocked", name)
					}
					if sqli && p.first != nil {
						if !slices.Contains(p.first, v.rule) || v.matched[id] {
							t.Errorf("%s: blocked by %d, original matched=%v; want %v before it", name, v.rule, v.matched[id], p.first)
						}
						scoreFirst++
					}
					if sqli && !v.listed[942100] {
						t.Errorf("%s: 942100 not listed", name)
					}
				}
			}
			if p.first != nil && scoreFirst < 3 {
				t.Errorf("%s, strict %q: 949110 ended only %d requests first", p.name, strict, scoreFirst)
			}
			for name, r := range partialChainRequests() {
				for id := range run(w, withQuery(r, sqliQuery)).listed {
					if isCopy(id) {
						t.Errorf("%s, strict %q, %s: %d listed", p.name, strict, name, id)
					}
				}
			}
		}
	}
}

// The denies of app-exclusions.conf are before the CRS already, so they are the
// rule that ends the request and need no copy.
func TestDenyOrder_AppExclusionDeniesComeFirst(t *testing.T) {
	w := buildWAFWithStrictDirectives(t, "", true, imageDirectives(t, true))
	for id, r := range dolibarrDenyPayloads() {
		if v := run(w, withQuery(r, sqliQuery)); v.rule != id {
			t.Errorf("%d with SQL injection: blocked by %d", id, v.rule)
		}
	}
}

var notCompared = regexp.MustCompile(`^(?:whp_copy_|[0-9]=)`).MatchString

// sameWithoutCopies runs r in both configurations: verdict, reported rule,
// every other match, every other TX variable and the severity are the same.
// Not compared: the capture slots TX:0-9. CRS fills them in Go's map order, so
// they differ between two runs of one configuration; the copies never capture.
func sameWithoutCopies(t *testing.T, without, with coraza.WAF, r req) verdict {
	t.Helper()
	o, n := run(without, r), run(with, r)
	if o.blocked != n.blocked || o.status != n.status || o.action != n.action || o.rule != n.rule {
		t.Errorf("VERDICT CHANGED: without %v %s %d by %d, with %v %s %d by %d: %.300q",
			o.blocked, o.action, o.status, o.rule, n.blocked, n.action, n.status, n.rule, fmt.Sprint(r))
	}
	rest := slices.DeleteFunc(n.ids(), isCopy)
	if !slices.Equal(o.ids(), rest) {
		t.Errorf("other matches changed: without %v, with %v: %.300q", o.ids(), rest, fmt.Sprint(r))
	}
	was, is := slices.DeleteFunc(o.state, notCompared), slices.DeleteFunc(n.state, notCompared)
	if !slices.Equal(was, is) {
		t.Errorf("TX variables changed: without %v, with %v: %.300q", was, is, fmt.Sprint(r))
	}
	return n
}

func TestDenyOrder_VerdictsUnchanged(t *testing.T) {
	reqs := corpora(t)
	t.Logf("%d requests, each in 3 variants", len(reqs))
	for _, p := range []struct {
		name string
		dirs string
	}{
		{"image", imageDirectives(t, false)},
		{"enforce", imageDirectives(t, true)},
		{"engine on", engineOn(imageDirectives(t, false))},
	} {
		for _, strict := range []string{"", "log", "1"} {
			if !full && (strict == "log" || p.name == "engine on") {
				continue
			}
			t.Run(fmt.Sprintf("%s, strict %q", p.name, strict), func(t *testing.T) {
				t.Parallel()
				with := buildWAFWithStrictDirectives(t, strict, strict == "", p.dirs)
				without := buildWAFWithStrictDirectives(t, strict, strict == "", withoutCopies(t, p.dirs))
				blocked, passed, listed := 0, 0, 0
				for _, base := range reqs {
					for _, r := range []req{base, withQuery(base, sqliQuery), withQuery(base, nestedArgQuery)} {
						v := sameWithoutCopies(t, without, with, r)
						if v.blocked {
							blocked++
						} else {
							passed++
						}
						for id := range v.listed {
							if isCopy(id) {
								listed++
								break
							}
						}
					}
				}
				t.Logf("%d blocked, %d passed, %d with a copy listed", blocked, passed, listed)
				if blocked == 0 || passed == 0 || listed == 0 {
					t.Error("the corpus does not exercise the copies")
				}
			})
		}
	}
}

func override(action string, ids ...int) string {
	s := "\n"
	for _, id := range ids {
		s += fmt.Sprintf("SecRuleUpdateActionById %d \"%s\"\n", id, action)
	}
	return s
}

// Operators override rules in local-overrides.conf, 2096xx and CRS rules alike,
// also several times. Whatever they do, the copies change nothing.
func TestDenyOrder_OverridesKeepVerdicts(t *testing.T) {
	originals := []int{209610, 209613, 209615, 209616, 209631, 209632, 209633, 209634, 209638, 209639, 209640, 209646, 209647, 209648, 209649}
	const off, on, detect = "ctl:ruleEngine=Off", "ctl:ruleEngine=On", "ctl:ruleEngine=DetectionOnly"
	tails := map[string]string{}
	for _, action := range []string{detect, on, off, "pass", "pass," + detect, "allow", "allow:phase", "allow:request", "deny,status:418"} {
		tails["209610 "+action] = override(action, 209610)
		tails["all 2096xx "+action] = override(action, originals...)
		tails["942100 "+action] = override(action, 942100)
		tails["949110 "+action] = override(action, 949110)
	}
	for name, pair := range map[string][2]string{"Off+On": {off, on}, "On+Off": {on, off}, "Off+DetectionOnly": {off, detect},
		"DetectionOnly+On": {detect, on}, "allow+On": {"allow", on}, "pass+Off": {"pass", off}} {
		tails["stacked on 209610: "+name] = override(pair[0], 209610) + override(pair[1], 209610)
		tails["stacked on all 2096xx: "+name] = override(pair[0], originals...) + override(pair[1], originals...)
		tails["stacked on 942100: "+name] = override(pair[0], 942100) + override(pair[1], 942100)
		tails["209610 and 209638: "+name] = override(pair[0], 209610) + override(pair[1], 209638)
		tails["942100 and 209610: "+name] = override(pair[0], 942100) + override(pair[1], 209610)
	}
	tails["942100 removed"] = "\nSecRuleRemoveById 942100\n"
	tails["209610 removed"] = "\nSecRuleRemoveById 209610\n"
	tails["engine range removed"] = "\nSecRuleRemoveById 200000-209999\n"

	var reqs []req
	add := func(r req) {
		// /backup.sql: 920440 switches the engine on in phase 1.
		restricted := r
		restricted.uri = "/backup.sql"
		for _, r := range []req{r, restricted} {
			s := withQuery(r, sqliQuery)
			reqs = append(reqs, r, s, withQuery(r, nestedArgQuery), withQuery(s, nestedArgQuery),
				withQuery(r, "op=1"), withQuery(withQuery(r, "op=1"), nestedArgQuery))
		}
	}
	for _, r := range denyPayloads() {
		add(r)
	}
	for _, r := range partialChainRequests() {
		add(r)
	}
	for _, p := range []struct {
		name string
		dirs string
	}{
		{"image", imageDirectives(t, false)},
		{"enforce", imageDirectives(t, true)},
		{"engine on", engineOn(imageDirectives(t, false))},
	} {
		for _, strict := range []string{"", "log", "1"} {
			if !full && (strict != "1" || p.name != "enforce") {
				continue
			}
			for name, tail := range tails {
				t.Run(fmt.Sprintf("%s, strict %q, %s", p.name, strict, name), func(t *testing.T) {
					t.Parallel()
					d := p.dirs + tail + ownDeny
					with := buildWAFWithStrictDirectives(t, strict, strict == "", d)
					without := buildWAFWithStrictDirectives(t, strict, strict == "", withoutCopies(t, d))
					for _, r := range reqs {
						sameWithoutCopies(t, without, with, r)
					}
				})
			}
		}
	}
}

// Over the corpora, a copy matches exactly when its original does. The
// originals are kept from ending the request for this.
func TestDenyOrder_CopiesMatchLikeTheirOriginals(t *testing.T) {
	ids := []int{}
	for id := range denyPayloads() {
		ids = append(ids, id)
	}
	w := buildWAFWithStrictDirectives(t, "1", false, imageDirectives(t, false)+override("pass", ids...)+
		"\nSecRuleRemoveById 949110\nSecRuleRemoveById 933180\n")
	compared, hits := 0, map[int]int{}
	for _, base := range corpora(t) {
		for _, r := range []req{base, withQuery(base, nestedArgQuery)} {
			v := run(w, r)
			if v.blocked {
				continue // by another rule, before the originals
			}
			compared++
			for _, id := range ids {
				if v.matched[id] != v.listed[id-copyOffset] {
					t.Errorf("%d matched=%v, copy listed=%v: %.300q", id, v.matched[id], v.listed[id-copyOffset], fmt.Sprint(r))
				}
				if v.matched[id] {
					hits[id]++
				}
			}
		}
	}
	t.Logf("%d requests compared, hits %v", compared, hits)
	for _, id := range ids {
		if hits[id] == 0 {
			t.Errorf("no request reaches %d", id)
		}
	}
}

// Statically: every rule of overrides.conf with its own deny has a copy, each
// copy has its original's conditions, and a copy can only match and count.
func TestDenyOrder_CopiesPinnedToOriginals(t *testing.T) {
	own := map[string]string{"whp_cve109618_hdr_budget": "whp_copy_hdr_budget", "whp_cve109618_empty_files": "whp_copy_empty_files",
		"whp_mp_cd": "whp_copy_cd", "whp_mp_cd_ok": "whp_copy_cd_ok", "whp_mp_parts": "whp_copy_parts"}
	nameRx := regexp.MustCompile(`whp_\w+`)
	rename := func(s string) string {
		return nameRx.ReplaceAllStringFunc(s, func(n string) string {
			if c, ok := own[n]; ok {
				return c
			}
			return n
		})
	}
	linkRx := regexp.MustCompile(`^(SecRule \S+ "(?:[^"\\]|\\.)*") "(.*)"$`)
	actionRx := regexp.MustCompile(`(?:[^,']|'[^']*')+`)
	// keep returns what a copy shares with its original.
	keep := func(actions []string) []string {
		var out []string
		for _, a := range actions {
			if strings.HasPrefix(a, "phase:") || strings.HasPrefix(a, "t:") || strings.HasPrefix(a, "setvar:") || a == "chain" {
				out = append(out, a)
			}
		}
		return out
	}
	allowed := regexp.MustCompile(`^(?:id:\d+|phase:2|pass|nolog|chain|t:none|msg:'Detection-only copy of \d+'|tag:'whp/detection-copy'|setvar:tx\.whp_copy_\w+=\+?-?\d+)$`)

	originals := map[int]secRule{}
	needed := map[int]bool{}
	for _, r := range secRules(t, "../overrides.conf") {
		if strings.HasPrefix(r.text, "SecRuleUpdate") {
			continue
		}
		originals[r.id] = r
		if r.disruptive() {
			needed[r.id] = true
		}
	}
	// 933180 may be passed by a learn session, like 949110.
	for _, r := range secRules(t, "../overrides.conf") {
		if r.disruptive() && r.id != 933180 && (r.id < 209600 || r.id > 209699) {
			t.Errorf("%d denies after the CRS and is outside 2096xx: it has no copy in %s", r.id, copiesFile)
		}
	}
	delete(needed, 933180)

	for _, c := range secRules(t, "../"+copiesFile) {
		if c.id == 199629 {
			continue // the gate, TestDenyOrder_GateCoversTheCopies
		}
		o, ok := originals[c.id+copyOffset]
		if !isCopy(c.id) || !ok {
			t.Errorf("%d is not the copy of a rule in overrides.conf", c.id)
			continue
		}
		delete(needed, o.id)
		ol, cl := strings.Split(o.text, "\n"), strings.Split(c.text, "\n")
		if len(ol) != len(cl) {
			t.Errorf("%d has %d links, its copy %d", o.id, len(ol), len(cl))
			continue
		}
		for i := range ol {
			om, cm := linkRx.FindStringSubmatch(ol[i]), linkRx.FindStringSubmatch(cl[i])
			if om == nil || cm == nil {
				t.Errorf("%d link %d: cannot parse %q / %q", o.id, i+1, ol[i], cl[i])
				continue
			}
			if rename(om[1]) != cm[1] {
				t.Errorf("%d link %d: condition differs\n original %s\n copy     %s", o.id, i+1, rename(om[1]), cm[1])
			}
			oa, ca := actionRx.FindAllString(rename(om[2]), -1), actionRx.FindAllString(cm[2], -1)
			if !slices.Equal(keep(oa), keep(ca)) {
				t.Errorf("%d link %d: actions %v, copy has %v", o.id, i+1, keep(oa), keep(ca))
			}
			for _, a := range ca {
				if !allowed.MatchString(a) {
					t.Errorf("copy %d link %d: action %q is not allowed", c.id, i+1, a)
				}
			}
			if i == 0 && (!slices.Contains(ca, "pass") || !slices.Contains(ca, "nolog")) {
				t.Errorf("copy %d needs pass and nolog", c.id)
			}
			if i == 0 && o.disruptive() && !slices.Contains(ca, fmt.Sprintf("msg:'Detection-only copy of %d'", o.id)) {
				t.Errorf("copy %d needs the msg naming %d: without one coraza-spoa does not list it", c.id, o.id)
			}
		}
	}
	for id := range needed {
		t.Errorf("%d in overrides.conf denies by itself and has no copy in %s", id, copiesFile)
	}

	// No other rule reads the counters.
	for _, f := range []string{"../config.yaml", "../pre-overrides.conf", "../app-exclusions.conf", "../overrides.conf", "../local-overrides.conf"} {
		b, err := os.ReadFile(abs(f))
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(strings.ToLower(string(b)), "whp_copy_") {
			t.Errorf("%s uses a whp_copy_ variable", f)
		}
	}

	// The file is the last thing loaded before the CRS.
	var prev string
	for _, l := range strings.Split(shippedDirectives(t), "\n") {
		l = strings.TrimSpace(l)
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		if l == "Include @owasp_crs_lts/*.conf" && prev != "Include "+abs("../"+copiesFile) {
			t.Errorf("config.yaml loads %q directly before the CRS, want %s", prev, copiesFile)
		}
		prev = l
	}
}

// The gate removes the copies of everything the strict gate 992909630 removes.
func TestDenyOrder_GateCoversTheCopies(t *testing.T) {
	removal := regexp.MustCompile(`ruleRemoveById=(\d+)-(\d+)`)
	ranges := func(file string, id, offset int) []string {
		var out []string
		for _, r := range secRules(t, file) {
			if r.id != id {
				continue
			}
			for _, m := range removal.FindAllStringSubmatch(r.text, -1) {
				lo, _ := strconv.Atoi(m[1])
				hi, _ := strconv.Atoi(m[2])
				out = append(out, fmt.Sprintf("%d-%d", lo+offset, hi+offset))
			}
		}
		return out
	}
	want, got := ranges("../overrides.conf", 992909630, 0), ranges("../"+copiesFile, 199629, copyOffset)
	if len(want) == 0 || !slices.Equal(want, got) {
		t.Errorf("gate covers the copies of %v, want %v", got, want)
	}
}

// Removing or muting an original does not reach its copy: the request passes
// as before, and the list still names it.
func TestDenyOrder_RemovedOriginalLeavesTheCopy(t *testing.T) {
	r := denyPayloads()[209610]
	for _, tail := range []string{"\nSecRuleRemoveById 209610\n", override("pass,ctl:ruleEngine=DetectionOnly", 209610)} {
		w := buildWAFWithStrictDirectives(t, "1", false, imageDirectives(t, true)+tail)
		if v := run(w, r); v.blocked || !v.listed[199610] {
			t.Errorf("%s: blocked=%v by %d, copy listed=%v", strings.TrimSpace(tail), v.blocked, v.rule, v.listed[199610])
		}
	}
}

// A copy writes nothing: a request that only a copy matches is not audited, and
// one that is audited anyway does not name the copy.
func TestDenyOrder_CopiesAreNotLogged(t *testing.T) {
	audited := func(tail, query string) string {
		file := filepath.Join(t.TempDir(), "audit.log")
		dirs := strings.Replace(directives(true, true), "SecAuditEngine Off",
			"SecAuditEngine RelevantOnly\nSecAuditLogParts ABIJDEFHKZ\nSecAuditLogFormat JSON\nSecAuditLogType Serial\nSecAuditLog "+file, 1)
		if !strings.Contains(dirs, file) {
			t.Fatal("audit directives not injected")
		}
		tx := buildWAFWithStrictDirectives(t, "1", false, dirs+tail).NewTransaction()
		tx.ProcessConnection("203.0.113.9", 4000, "10.0.0.1", 443)
		tx.ProcessURI("/contact.php?"+query, "GET", "HTTP/1.1")
		tx.AddRequestHeader("Host", denyOrderHost)
		tx.AddRequestHeader("User-Agent", "Mozilla/5.0")
		tx.AddRequestHeader("Accept", "*/*")
		tx.ProcessRequestHeaders()
		if _, err := tx.ProcessRequestBody(); err != nil {
			t.Fatal(err)
		}
		if !exported(tx)[199610] {
			t.Fatal("199610 not listed")
		}
		tx.ProcessLogging()
		tx.Close()
		b, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	if got := audited("\nSecRuleRemoveById 209610\n", nestedArgQuery); got != "" {
		t.Errorf("a copy alone made an audit entry: %.300s", got)
	}
	got := audited("", nestedArgQuery+"&"+sqliQuery)
	if !strings.Contains(got, "949110") {
		t.Errorf("request ended by 949110 is not audited: %.300s", got)
	}
	if strings.Contains(got, "199610") || strings.Contains(got, "Detection-only copy") {
		t.Error("the audit entry names the copy")
	}
}

type secRule struct {
	id   int
	text string // the whole chain, one link per line, continuations joined
}

var disruptiveRx = regexp.MustCompile(`[",\s](?:deny|drop|block|allow|redirect|proxy|whpmpdeny)\b[,:"]`)

func (r secRule) disruptive() bool { return disruptiveRx.MatchString(r.text) }

// secRules parses every rule (with its chain) and action update of the files.
func secRules(t *testing.T, files ...string) []secRule {
	t.Helper()
	idRx := regexp.MustCompile(`\bid:'?(\d+)`)
	updRx := regexp.MustCompile(`^SecRuleUpdateActionById\s+"?(\d+)`)
	var out []secRule
	for _, f := range files {
		b, err := os.ReadFile(abs(f))
		if err != nil {
			t.Fatal(err)
		}
		chained := false
		for _, l := range strings.Split(regexp.MustCompile(`\\\n\s*`).ReplaceAllString(string(b), ""), "\n") {
			l = strings.TrimSpace(l)
			if u := updRx.FindStringSubmatch(l); u != nil {
				id, _ := strconv.Atoi(u[1])
				out = append(out, secRule{id, l})
				continue
			}
			if !strings.HasPrefix(l, "SecRule ") && !strings.HasPrefix(l, "SecAction ") {
				continue
			}
			if chained {
				out[len(out)-1].text += "\n" + l
			} else {
				m := idRx.FindStringSubmatch(l)
				if m == nil {
					t.Fatalf("%s: rule without an id: %s", f, l)
				}
				id, _ := strconv.Atoi(m[1])
				out = append(out, secRule{id, l})
			}
			chained = regexp.MustCompile(`[",]chain\b`).MatchString(l)
		}
	}
	return out
}
