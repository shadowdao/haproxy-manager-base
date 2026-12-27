package waftests

import (
	"fmt"
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/corazawaf/coraza/v3"
)

// 209630-209640 (overrides.conf): multipart shapes Coraza (Go mime/multipart)
// and PHP's rfc1867 parser read differently are denied in every mode; the
// shapes real clients send pass.

const (
	rcePayload  = ";cat /etc/passwd;"                       // 932xxx, promoted in the image itself
	xssPayload  = `<script>alert(document.cookie)</script>` // 941xxx, blocks via 949110 (enforce)
	sqliPayload = "1' UNION SELECT user_pass FROM wp_users-- -"
)

func mpPart(hdr, val string) string { return "--XB\r\n" + hdr + "\r\n\r\n" + val + "\r\n" }

func mpBody(parts ...string) string { return strings.Join(parts, "") + "--XB--\r\n" }

func mpReq(host, uri, ctype string, parts ...string) req {
	return req{host: host, uri: uri, ctype: ctype, body: mpBody(parts...)}
}

func isDifferentialRule(id int) bool { return id >= 209630 && id <= 209649 }

// The deny rules of the set (209630 and 209635-209637 are pass-only counters).
func isDifferentialDeny(id int) bool {
	return isDifferentialRule(id) && id != 209630 && (id < 209635 || id > 209637)
}

// Filenames CRS 920120 ("multipart/form-data bypass": ' ; = " in a FILES name)
// already scores; WHP's enforce profile blocks those on 949110 with or without
// this change. For them only the absence of a differential deny is asserted.
var crs920120Filename = map[string]bool{
	"browser: %22-escaped quote in filename":                true,
	"Go multipart.Writer / curl: escaped quote in filename": true,
	"browser: apostrophe and semicolon in filename":         true,
}

// both profiles: the image as shipped (detect-only + promotions) and WHP enforce.
func profiles(t *testing.T) map[string]func(req) verdict {
	img := getWAF(t, true, false)
	enf := getWAF(t, true, true)
	return map[string]func(req) verdict{
		"image":   func(r req) verdict { return run(img, r) },
		"enforce": func(r req) verdict { return run(enf, r) },
	}
}

// A part named only by filename* is a form field to PHP. Coraza inspects it as
// one since 3.9.0 (it used to file it as an upload), so the CRS rules see the
// value, and a harmless value is still denied as a parser differential.
func TestFilenameStarPartIsInspected(t *testing.T) {
	w := getWAF(t, true, false)
	const cd = `Content-Disposition: form-data; name="msg"; filename*=UTF-8''x.txt`
	star := run(w, mpReq("www.example.com", "/contact.php", mpType, mpPart(cd, rcePayload)))
	hit932 := false
	for id := range star.matched {
		hit932 = hit932 || (id >= 932100 && id <= 932999)
	}
	if !star.blocked || !hit932 {
		t.Errorf("filename* part: want the value inspected and denied, got blocked=%v rule %d matched %v", star.blocked, star.rule, star.ids())
	}
	benign := run(w, mpReq("www.example.com", "/contact.php", mpType, mpPart(cd, "hello")))
	if !benign.blocked || !isDifferentialRule(benign.rule) {
		t.Errorf("benign filename* part: want a 2096xx differential deny, got blocked=%v rule %d matched %v", benign.blocked, benign.rule, benign.ids())
	}
}

func TestDifferentialShapesDenied(t *testing.T) {
	cd := `Content-Disposition: form-data; name="msg"`
	cases := map[string]req{}
	for pname, payload := range map[string]string{"benign": "hello world", "rce": rcePayload, "xss": xssPayload, "sqli": sqliPayload} {
		add := func(name string, r req) { cases[pname+": "+name] = r }
		p := func(hdr string) req {
			return mpReq("www.example.com", "/wp-admin/admin-ajax.php", mpType,
				mpPart(`Content-Disposition: form-data; name="action"`, "save"), mpPart(hdr, payload))
		}
		add("filename*", p(cd+`; filename*=UTF-8''x.txt`))
		add("filename* uppercase", p(cd+`; FILENAME*=utf-8''x.txt`))
		add("filename* quoted", p(cd+`; filename*="UTF-8''x.txt"`))
		add("filename*0", p(cd+`; filename*0="x"; filename*1=".txt"`))
		add("filename*0*", p(cd+`; filename*0*=UTF-8''x.txt`))
		add("filename* with space", p(cd+`; filename* =UTF-8''x.txt`))
		add("name*", p(`Content-Disposition: form-data; name*=UTF-8''msg`))
		add("name* beside name", p(cd+`; name*=UTF-8''other`))
		add("name*0", p(`Content-Disposition: form-data; name*0="m"; name*1="sg"`))
		add("repeated name", p(cd+`; name="other"`))
		add("repeated filename", p(cd+`; filename="a.txt"; filename="b.txt"`))
		add("repeated name, case", p(cd+`; NAME="other"`))
		add("space before =", p(cd+`; filename ="x.txt"`))
		add("tab before =", p(cd+";\tfilename\t=\"x.txt\""))
		add("space before ;", p(cd+` ; filename="x.txt"`))
		add("single-quote span", p(`Content-Disposition: form-data; name='; filename="x.txt"; z='`))
		add("single-quoted filename", p(cd+`; filename='x.txt'`))
		add("backslash in quoted", p(`Content-Disposition: form-data; name="m\\"; filename="x.txt"; z="\\"`))
		add("escaped backslash", p(`Content-Disposition: form-data; name="a\\"; filename="x.txt"`))
		add("lone backslash", p(cd+`; filename="a\b.txt"`))
		add("duplicate unrelated param", p(cd+`; filename="x.php"; foo="a"; foo="b"`))
		add("extra param", p(cd+`; filename="x.txt"; size=10`))
		add("filename before name", p(`Content-Disposition: form-data; filename="x.txt"; name="msg"`))
		add("filename only", p(`Content-Disposition: form-data; filename="x.txt"`))
		add("not form-data", p(`Content-Disposition: attachment; name="msg"; filename="x.txt"`))
		add("no params value", p(`Content-Disposition: form-data; filename`))
		add("empty unquoted filename", p(cd+`; filename=`))
		add("two Content-Disposition", p(`Content-Disposition: form-data; name="other"`+"\r\n"+cd+`; filename="x.txt"`))
		add("no Content-Disposition", p("Content-Type: text/plain"))
		add("lowercase header name, filename*", p(`content-disposition: form-data; name="msg"; filename*=UTF-8''x.txt`))
		add("folded filename*", p(cd+";\r\n filename*=UTF-8''x.txt"))
		// Request Content-Type shapes.
		body := mpBody(mpPart(cd, payload))
		for _, ct := range []string{
			"multipart/form-data; xboundary=YY; boundary=XB",
			"multipart/form-data; boundary=XB; boundary=YY",
			"multipart/form-data; boundary*=UTF-8''XB",
			"multipart/form-data; charset=\"boundary=YY\"; boundary=XB",
			"multipart/form-data; BOUNDARY=XB",
			"multipart/form-data ; boundary=XB",
			"multipart/form-data, boundary=XB",
			"multipart/form-data; charset=utf-8; boundary=XB; charset=iso-8859-1",
			"multipart/form-data; charset=utf-8; boundary=XB; charset=utf-8",
			"multipart/form-data; boundary=\"X\\B\"",
			"multipart/form-data; boundary=",
			"multipart/form-data",
		} {
			add("Content-Type "+ct, req{host: "www.example.com", uri: "/x.php", ctype: ct, body: body})
		}
		add("two Content-Type headers", req{host: "www.example.com", uri: "/x.php", ctype: mpType, body: body,
			headers: map[string]string{"Content-Type": "application/x-www-form-urlencoded"}})
		// Body Go cannot parse (header line without a colon), complete body.
		add("strict error", req{host: "www.example.com", uri: "/x.php", ctype: mpType,
			body: "--XB\r\n" + cd + "\r\nbroken header line\r\n\r\n" + payload + "\r\n--XB--\r\n"})
	}
	for pname, run := range profiles(t) {
		for name, r := range cases {
			v := run(r)
			if !v.blocked {
				t.Errorf("[%s] %s: NOT blocked, matched %v", pname, name, v.ids())
				continue
			}
			// In the image profile (nothing else blocks XSS/SQLi or a benign value)
			// the shape itself must be denied by the new rules. In enforce, 949110
			// (CRS, earlier in file order) may deny first, e.g. CRS 920120/920420
			// already score some of these shapes; any block is fine there.
			mustBeDiff := pname == "image" && !strings.HasPrefix(name, "rce")
			if mustBeDiff && !isDifferentialDeny(v.rule) {
				t.Errorf("[%s] %s: blocked by %d, want a 209630-209640 deny", pname, name, v.rule)
			}
		}
	}
}

// A body the edge stamped partial (cut by its 16 KB buffer) may end inside a
// part; 209640 must not fire on a parse error there, only on a complete body.
func TestStrictErrorOnlyOnCompleteBody(t *testing.T) {
	for pname, run := range profiles(t) {
		r := mpReq("www.example.com", "/wp-admin/async-upload.php", mpType,
			mpPart(`Content-Disposition: form-data; name="name"`, "photo.jpg"))
		// A second part whose header block Go cannot read (NextPart errors, the
		// same thing a cut inside a header line can produce).
		r.body = strings.TrimSuffix(r.body, "--XB--\r\n") + "--XB\r\nContent-Disposition: form-data; name=\"x\"\r\nbroken header line\r\n\r\nv\r\n--XB--\r\n"
		r.headers = map[string]string{"X-WHP-WAF-Body": "partial"}
		v := run(r)
		if v.matched[209640] {
			t.Errorf("[%s] truncated body: 209640 fired", pname)
		}
		if v.blocked && isDifferentialRule(v.rule) {
			t.Errorf("[%s] truncated body: blocked by %d", pname, v.rule)
		}
		// Non-vacuous: the same bytes stamped complete are a strict error.
		r.headers = nil
		if v := run(r); !v.matched[209640] || !v.blocked {
			t.Errorf("[%s] same body stamped complete: 209640 did not deny (blocked=%v rule %d)", pname, v.blocked, v.rule)
		}
	}
}

func TestLegitMultipartPasses(t *testing.T) {
	png := "\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01\x08\x06\x00\x00\x00\x1f\x15\xc4\x89"
	cd := func(n string) string { return `Content-Disposition: form-data; name="` + n + `"` }
	file := func(n, fn, ct, content string) string {
		return mpPart(cd(n)+`; filename="`+fn+`"`+"\r\nContent-Type: "+ct, content)
	}
	wk := "multipart/form-data; boundary=XB"
	cases := map[string]req{
		"browser: file + fields": mpReq("www.example.com", "/upload.php", wk,
			mpPart(cd("title"), "Holiday photos"), mpPart(cd("tags[]"), "beach"), mpPart(cd("tags[]"), "sun"),
			file("photo", "IMG_0001.png", "image/png", png)),
		"browser: UTF-8 filename": mpReq("www.example.com", "/upload.php", wk,
			file("doc", "Résumé – José CV 履歴書 (final).pdf", "application/pdf", "%PDF-1.4 hello")),
		"browser: %22-escaped quote in filename": mpReq("www.example.com", "/upload.php", wk,
			file("doc", "say %22hi%22.txt", "text/plain", "hello")),
		"Go multipart.Writer / curl: escaped quote in filename": mpReq("www.example.com", "/upload.php", wk,
			mpPart(cd("doc")+`; filename="say \"hi\".txt"`+"\r\nContent-Type: text/plain", "hello")),
		"browser: apostrophe and semicolon in filename": mpReq("www.example.com", "/upload.php", wk,
			file("doc", "John's notes; v2 = final.txt", "text/plain", "hello")),
		"browser: empty file input": mpReq("www.example.com", "/upload.php", wk,
			mpPart(cd("title"), "x"), file("photo", "", "application/octet-stream", "")),
		"browser: no fields at all besides file": mpReq("www.example.com", "/upload.php", wk,
			file("f", "a.bin", "application/octet-stream", "\x00\x01\x02")),
		"webkit boundary": {host: "www.example.com", uri: "/upload.php",
			ctype: "multipart/form-data; boundary=----WebKitFormBoundary7MA4YWxkTrZu0gW",
			body:  "------WebKitFormBoundary7MA4YWxkTrZu0gW\r\n" + cd("q") + "\r\n\r\nhello\r\n------WebKitFormBoundary7MA4YWxkTrZu0gW--\r\n"},
		"quoted boundary (.NET style, no filename*)": {host: "www.example.com", uri: "/upload.php",
			ctype: `multipart/form-data; boundary="0f7a1c2e-1b2c-4d5e-8f90-123456789abc"`,
			body:  "--0f7a1c2e-1b2c-4d5e-8f90-123456789abc\r\nContent-Disposition: form-data; name=file; filename=report.csv\r\nContent-Type: text/csv\r\n\r\na,b\r\n1,2\r\n--0f7a1c2e-1b2c-4d5e-8f90-123456789abc--\r\n"},
		"charset after boundary": {host: "www.example.com", uri: "/upload.php",
			ctype: "multipart/form-data; boundary=XB; charset=UTF-8", body: mpBody(mpPart(cd("q"), "hello"))},
		"charset before boundary": {host: "www.example.com", uri: "/upload.php",
			ctype: "multipart/form-data; charset=utf-8; boundary=XB", body: mpBody(mpPart(cd("q"), "hello"))},
		"no space after ;": {host: "www.example.com", uri: "/upload.php",
			ctype: "multipart/form-data;boundary=XB", body: mpBody(mpPart(`Content-Disposition: form-data;name="q"`, "hello"))},
		"part Content-Type with charset": mpReq("www.example.com", "/upload.php", wk,
			mpPart(cd("q")+"\r\nContent-Type: text/plain; charset=UTF-8", "hello")),
		"WordPress media upload (plupload)": mpReq("www.example.com", "/wp-admin/async-upload.php", wk,
			mpPart(cd("name"), "IMG_0001.png"), mpPart(cd("action"), "upload-attachment"),
			mpPart(cd("_wpnonce"), "3f2a1b9c8d"), mpPart(cd("post_id"), "0"),
			file("async-upload", "IMG_0001.png", "image/png", png)),
		"WordPress REST media upload (curl)": mpReq("www.example.com", "/wp-json/wp/v2/media", wk,
			file("file", "brochure.pdf", "application/pdf", "%PDF-1.7\n1 0 obj\n<<>>\nendobj\n")),
		"Contact Form 7 submit with attachment": mpReq("www.example.com", "/wp-json/contact-form-7/v1/contact-forms/123/feedback", wk,
			mpPart(cd("_wpcf7"), "123"), mpPart(cd("_wpcf7_version"), "6.0.1"), mpPart(cd("_wpcf7_locale"), "en_US"),
			mpPart(cd("_wpcf7_unit_tag"), "wpcf7-f123-p45-o1"), mpPart(cd("_wpcf7_container_post"), "45"),
			mpPart(cd("_wpcf7_posted_data_hash"), ""), mpPart(cd("your-name"), "Jane Doe"),
			mpPart(cd("your-email"), "jane@example.com"), mpPart(cd("your-subject"), "Quote request"),
			mpPart(cd("your-message"), "Hi, could you send me a quote for 20 units?\r\nThanks, Jane"),
			file("your-file", "plan.pdf", "application/pdf", "%PDF-1.4 plan")),
		"Gravity Forms style nested names": mpReq("www.example.com", "/", wk,
			mpPart(cd("input_1.3"), "Jane"), mpPart(cd("input_3[]"), "a"), mpPart(cd("is_submit_1"), "1"),
			mpPart(cd("gform_unique_id"), ""), file("input_5", "cv.docx", "application/vnd.openxmlformats-officedocument.wordprocessingml.document", "PK\x03\x04")),
		"trailing semicolon": mpReq("www.example.com", "/upload.php", wk,
			mpPart(cd("q")+";", "hello")),
		"uppercase Form-Data": mpReq("www.example.com", "/upload.php", wk,
			mpPart(`Content-Disposition: Form-Data; name="q"`, "hello")),
		"same file twice": mpReq("www.example.com", "/upload.php", wk,
			file("files[]", "a.txt", "text/plain", "a"), file("files[]", "b.txt", "text/plain", "b")),
	}
	for pname, run := range profiles(t) {
		for name, r := range cases {
			v := run(r)
			if v.blocked && !(pname == "enforce" && crs920120Filename[name] && v.rule == 949110 && v.matched[920120]) {
				t.Errorf("[%s] %s: blocked by %d, matched %v where %v", pname, name, v.rule, v.ids(), v.where)
			}
			for id := range v.matched {
				if isDifferentialDeny(id) {
					t.Errorf("[%s] %s: differential rule %d matched", pname, name, id)
				}
			}
		}
	}
}

// overrides.conf invariants for 209630-209649: inside the engine range
// (break-glass 991000001 removes 200000-209999), every deny is whpmpdeny on
// the chain starter and no rule carries a ctl.
func TestDifferentialRuleInvariants(t *testing.T) {
	b, err := os.ReadFile(abs("../overrides.conf"))
	if err != nil {
		t.Fatal(err)
	}
	txt := regexp.MustCompile(`(?m)^\s*#.*$`).ReplaceAllString(string(b), "")
	txt = strings.ReplaceAll(txt, "\\\n", " ")
	// Split into rules (a SecRule line plus any chained links).
	lines := regexp.MustCompile(`(?m)^SecRule`).Split(txt, -1)
	var rules [][]string
	for _, l := range lines {
		if strings.TrimSpace(l) == "" {
			continue
		}
		if len(rules) > 0 && strings.Contains(rules[len(rules)-1][len(rules[len(rules)-1])-1], ",chain") && !strings.Contains(l, "id:") {
			rules[len(rules)-1] = append(rules[len(rules)-1], l)
			continue
		}
		rules = append(rules, []string{l})
	}
	idRx := regexp.MustCompile(`id:(\d+)`)
	seen := map[int]bool{}
	for _, r := range rules {
		m := idRx.FindStringSubmatch(r[0])
		if m == nil {
			continue
		}
		id, _ := strconv.Atoi(m[1])
		if id < 209630 || id > 209649 {
			continue
		}
		seen[id] = true
		// Gated denies: whpmpdeny on the starter (and nowhere else),
		// whpmpengine on the last link only (where ctl:ruleEngine=On was;
		// an unchained rule has it at the end of its actions), never a plain
		// deny, another disruptive action or a ctl. Counters carry none.
		all := strings.Join(r, " ")
		counter := id == 209630 || (id >= 209635 && id <= 209637)
		for _, bad := range []string{",deny,", "ctl:", ",block,", ",drop,", ",redirect", ",allow"} {
			if strings.Contains(all, bad) {
				t.Errorf("%d: carries %q", id, strings.Trim(bad, ","))
			}
		}
		if counter {
			if strings.Contains(all, "whpmp") {
				t.Errorf("%d: counter carries a whpmp action", id)
			}
			continue
		}
		if !strings.Contains(r[0], "whpmpdeny,") {
			t.Errorf("%d: starter lacks whpmpdeny", id)
		}
		for i, link := range r {
			if i > 0 && strings.Contains(link, "whpmpdeny") {
				t.Errorf("%d: whpmpdeny on chain link %d (must be on the starter)", id, i)
			}
			if strings.Contains(link, "whpmpengine") != (i == len(r)-1) {
				t.Errorf("%d: whpmpengine on link %d of %d (must be on the last link only)", id, i, len(r))
			}
		}
		if len(r) == 1 && !regexp.MustCompile(`whpmpengine"\s*$`).MatchString(strings.TrimSpace(r[0])) {
			t.Errorf("%d: unchained rule must end with whpmpengine (after every other action)", id)
		}
	}
	for id := 209630; id <= 209649; id++ {
		if id >= 209641 && id <= 209645 {
			continue // Dolibarr denies, app-exclusions.conf
		}
		if !seen[id] {
			t.Errorf("rule %d missing", id)
		}
	}
}

// Rule ids must be unique across every directive file the image loads: Coraza
// refuses to start on a duplicate id, and the sidecar is fail-open, so a clash
// would silently switch the WAF off fleet-wide. config.yaml is included because
// it carries inline rules too (e.g. the Coraza 3.8.1 argument-limit guard,
// 209620/209621, on the coraza-release/3.8.1 branch).
func TestRuleIDsUniqueAcrossImage(t *testing.T) {
	idRx := regexp.MustCompile(`(?m)^[^#\n]*?\bid:'?(\d+)`)
	seen := map[string]string{}
	for _, f := range []string{"../config.yaml", "../pre-overrides.conf", "../app-exclusions.conf", "../overrides.conf", "../local-overrides.conf"} {
		b, err := os.ReadFile(abs(f))
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range idRx.FindAllStringSubmatch(string(b), -1) {
			if prev, ok := seen[m[1]]; ok {
				t.Errorf("rule id %s defined in both %s and %s", m[1], prev, f)
			}
			seen[m[1]] = f
		}
	}
	if len(seen) < 40 {
		t.Fatalf("found only %d ids; the scan is broken", len(seen))
	}
}

// The multipart differential denies are OPT-IN (non-WHP compatibility): with
// CORAZA_MULTIPART_STRICT unset or falsy, rule 992909630 removes 209630-209640
// and 209646-209649 in phase 1, so a .NET-style `filename*=` upload and the
// raw-body shapes pass exactly as before 2026.11.12; with it set (WHP, and
// every other test in this package) they are denied.
func TestMultipartStrictGate(t *testing.T) {
	dotnet := mpReq("www.example.com", "/upload.php", mpType,
		mpPart(`Content-Disposition: form-data; name=file; filename=report.txt; filename*=utf-8''report.txt`, "hello world"))
	raw := rawBypasses("hello world")
	// In the enforce profile CRS's own anomaly score (949110) may still block
	// some shapes, as it did before the gate existed; only the gated rules
	// must stay silent there.
	check := func(label string, w coraza.WAF, wantDeny bool) {
		crsMayBlock := strings.HasSuffix(label, "/enforce")
		v := run(w, dotnet)
		hit := false
		for id := range v.matched {
			if isDifferentialRule(id) && id != 209630 && id != 209635 && id != 209636 && id != 209637 {
				hit = true
			}
		}
		if wantDeny && !(v.blocked && isDifferentialDeny(v.rule)) {
			t.Errorf("%s: .NET filename* upload not denied by 2096xx: blocked=%v rule=%d matched=%v", label, v.blocked, v.rule, v.ids())
		}
		if !wantDeny && ((v.blocked && (!crsMayBlock || isDifferentialRule(v.rule))) || hit) {
			t.Errorf("%s: .NET filename* upload hit the gated rules: blocked=%v rule=%d matched=%v", label, v.blocked, v.rule, v.ids())
		}
		for name, c := range raw {
			r := req{host: "www.example.com", uri: "/contact.php", ctype: mpType, body: c.body,
				headers: map[string]string{"X-WHP-WAF-Body": "complete"}}
			v := run(w, r)
			if wantDeny && !v.blocked {
				t.Errorf("%s: raw shape %q not denied, matched %v", label, name, v.ids())
			}
			if !wantDeny {
				if v.blocked && (!crsMayBlock || isDifferentialRule(v.rule)) {
					t.Errorf("%s: raw shape %q blocked by %d with the gate off, matched %v", label, name, v.rule, v.ids())
				}
				for id := range v.matched {
					if id >= 209631 && id <= 209649 && id != 209635 && id != 209636 && id != 209637 {
						t.Errorf("%s: raw shape %q matched gated rule %d", label, name, id)
					}
				}
			}
		}
	}
	check("unset", buildWAFWithStrict(t, "", true), false)
	check("0", buildWAFWithStrict(t, "0", false), false)
	check("garbage", buildWAFWithStrict(t, "maybe", false), false)
	check("unset/enforce", buildWAFWithStrictProfile(t, "", true, true), false)
	check("1", buildWAFWithStrict(t, "1", false), true)
	check("1/enforce", buildWAFWithStrictProfile(t, "1", false, true), true)
	check("TRUE", buildWAFWithStrict(t, "TRUE", false), true)
}

// CORAZA_MULTIPART_STRICT=log: every gated rule still matches and is logged
// with its own id, but none denies and none switches the engine on, in the
// image (DetectionOnly) and enforce profiles and under SecRuleEngine On.
func TestMultipartStrictLogMode(t *testing.T) {
	dotnet := func(val string) req {
		return mpReq("www.example.com", "/upload.php", mpType,
			mpPart(`Content-Disposition: form-data; name=file; filename=report.txt; filename*=utf-8''report.txt`, val))
	}
	type tc struct {
		name string
		r    req
		rule int
	}
	cases := []tc{{".NET filename*", dotnet("hello world"), 209633}}
	for name, c := range rawBypasses("hello world") {
		cases = append(cases, tc{"raw " + name, req{host: "www.example.com", uri: "/contact.php", ctype: mpType, body: c.body,
			headers: map[string]string{"X-WHP-WAF-Body": "complete"}}, c.rule})
	}
	for _, p := range []struct {
		label        string
		w            coraza.WAF
		stockMayDeny bool // engine On / 949110 promoted: CRS or 200002 may deny as before
	}{
		{"log/image", buildWAFWithStrict(t, "log", false), false},
		{"LOG/image", buildWAFWithStrict(t, " LOG ", false), false},
		{"log/enforce", buildWAFWithStrictProfile(t, "log", false, true), true},
		{"log/engine-on", buildWAFWithStrictEngine(t, "log", "On"), true},
	} {
		logged := 0
		for _, c := range cases {
			v := run(p.w, c.r)
			if v.blocked && (isDifferentialRule(v.rule) || !p.stockMayDeny) {
				t.Errorf("%s %s: blocked by %d in log mode, matched %v", p.label, c.name, v.rule, v.ids())
				continue
			}
			if v.blocked {
				logged++ // a stock rule got there first (200003 catches these since Coraza 3.9.0)
				continue
			}
			if !v.matched[c.rule] && !(c.rule != 209640 && v.matched[209640]) {
				t.Errorf("%s %s: rule %d not logged, matched %v", p.label, c.name, c.rule, v.ids())
			}
			logged++
		}
		if logged < len(cases)/2 {
			t.Errorf("%s: only %d of %d cases reached the gated rules", p.label, logged, len(cases))
		}
	}
	// Log mode never turns blocking on: an XSS value in a .NET-style upload is
	// logged only in the image profile (DetectionOnly, 949110 not promoted),
	// while =1 denies it through 209633.
	x := dotnet(xssPayload)
	if v := run(buildWAFWithStrict(t, "log", false), x); v.blocked || !v.matched[209633] {
		t.Errorf("log/image XSS: blocked=%v by %d, 209633 matched=%v; want logged only", v.blocked, v.rule, v.matched[209633])
	}
	if v := run(buildWAFWithStrict(t, "1", false), x); !v.blocked || v.rule != 209633 {
		t.Errorf("1/image XSS: blocked=%v by %d, want 209633", v.blocked, v.rule)
	}
}

// CORAZA_MULTIPART_STRICT=1 is the pre-log-mode behaviour exactly: 403, action
// deny, the rule's own id, in DetectionOnly and under SecRuleEngine On; and a
// per-rule demotion (WHP's "detect" state, SecRuleUpdateActionById <id>
// "ctl:ruleEngine=DetectionOnly", appended after whpmpengine) still wins on
// the unchained raw-body rules, as it did over ctl:ruleEngine=On.
func TestMultipartStrictDenyMode(t *testing.T) {
	raw := rawBypasses("hello world")
	for _, p := range []struct {
		label string
		w     coraza.WAF
	}{
		{"1/image", buildWAFWithStrict(t, "1", false)},
		{"1/engine-on", buildWAFWithStrictEngine(t, "1", "On")},
	} {
		own := 0
		for name, c := range raw {
			r := req{host: "www.example.com", uri: "/contact.php", ctype: mpType, body: c.body,
				headers: map[string]string{"X-WHP-WAF-Body": "partial"}}
			// Partial: since Coraza 3.9.0 the parser itself flags most shapes,
			// so on a complete body 209640 denies before the raw-body rules.
			if c.rule == 209649 {
				continue // a cut body has no close: never denied for it
			}
			v := run(p.w, r)
			if !v.blocked {
				t.Errorf("%s %s: not blocked, matched %v", p.label, name, v.ids())
				continue
			}
			if isDifferentialRule(v.rule) {
				if v.status != 403 || v.action != "deny" {
					t.Errorf("%s %s: interruption %d/%s/%q, want 403 deny", p.label, name, v.rule, fmt.Sprint(v.status), v.action)
				}
				if v.rule == c.rule {
					own++
				}
			}
		}
		// Under SecRuleEngine On the stock rule 200003 denies first.
		if p.label == "1/image" && own < len(raw)/2 {
			t.Errorf("%s: only %d of %d shapes denied by their own rule", p.label, own, len(raw))
		}
	}
	demoted := buildWAFWithStrictDirectives(t, "1", false,
		directives(true, false)+"\nSecRuleUpdateActionById 209646 \"ctl:ruleEngine=DetectionOnly\"\n")
	b := raw["part after close"].body
	v := run(demoted, req{host: "www.example.com", uri: "/contact.php", ctype: mpType, body: b,
		headers: map[string]string{"X-WHP-WAF-Body": "partial"}})
	if v.blocked || !v.matched[209646] {
		t.Errorf("209646 demoted to DetectionOnly: blocked=%v by %d, matched=%v; want logged only", v.blocked, v.rule, v.matched[209646])
	}
}

// Parts are counted from MULTIPART_NAME, one per part. ARGS_POST and FILES can
// hold more than one value for a part (a second reading of its filename), which
// must not look like a part without a Content-Disposition.
func TestPartCountIsPerPart(t *testing.T) {
	w := getWAF(t, true, false)
	for name, cd := range map[string]string{
		"windows path":  `Content-Disposition: form-data; name="f"; filename="C:\Users\jane\a.png"`,
		"escaped quote": `Content-Disposition: form-data; name="f"; filename="a \"b\".png"`,
		"dotted name":   `Content-Disposition: form-data; name="user.avatar"; filename="a.png"`,
	} {
		v := run(w, mpReq("www.example.com", "/upload.php", mpType, mpPart(cd, "x")))
		if v.matched[209639] {
			t.Errorf("%s: 209639 matched %v", name, v.where[209639])
		}
	}
}

// A body the edge cut is not malformed for ending early, but the same bytes
// stamped complete are, and other defects in a cut body are still flagged.
func TestCutBodyIsNotAStrictError(t *testing.T) {
	w := getWAF(t, true, false)
	cut := "--XB\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.jpg\"\r\n\r\n" + strings.Repeat("x", 4096)
	for name, body := range map[string]string{"mid part": cut, "mid boundary": cut + "\r\n--X"} {
		for stamp, want := range map[string]bool{"partial": false, "complete": true} {
			v := run(w, req{host: "www.example.com", uri: "/upload.php", ctype: mpType, body: body,
				headers: map[string]string{"X-WHP-WAF-Body": stamp}})
			if v.matched[200003] != want {
				t.Errorf("%s stamped %s: 200003 matched=%v, want %v", name, stamp, v.matched[200003], want)
			}
		}
	}
	bad := "--XB\r\nContent-Disposition: form-data; name=\"f\"\r\nContent-Transfer-Encoding: base64\r\n\r\n" + strings.Repeat("x", 4096)
	v := run(w, req{host: "www.example.com", uri: "/upload.php", ctype: mpType, body: bad,
		headers: map[string]string{"X-WHP-WAF-Body": "partial"}})
	if !v.matched[200003] {
		t.Errorf("cut body with a transfer encoding: 200003 not matched, matched %v", v.ids())
	}
}
