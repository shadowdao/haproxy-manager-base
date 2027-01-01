package waftests

import (
	"bytes"
	"fmt"
	"math/rand"
	gomultipart "mime/multipart"
	"net/textproto"
	"strings"
	"testing"

	"mpguard"
)

// 209646-209648 (overrides.conf, fed by coraza-spoa/mpguard): raw-body
// multipart shapes PHP splits differently from Go are denied in every mode,
// also on a body the edge stamped partial when the shape is before the cut;
// what browsers, WordPress, CF7, Gravity Forms, curl, Go and Python send
// passes, complete or truncated.

var ruleFor = map[mpguard.Kind]int{mpguard.AfterClose: 209646, mpguard.BareLF: 209647,
	mpguard.TransferEncoding: 209648, mpguard.LongLine: 209648, mpguard.Unterminated: 209649}

func isRawBodyDeny(id int) bool { return id >= 209646 && id <= 209649 }

func TestMpguardActive(t *testing.T) {
	if !mpguard.Active() {
		t.Fatal("Coraza's multipart body processor is not wrapped by mpguard")
	}
}

// rawBypasses returns, per payload, bodies (boundary XB) in which PHP sees a
// field "evil" carrying the payload that Coraza either never sees or sees
// only as file content / decoded differently.
func rawBypasses(payload string) map[string]struct {
	body string
	rule int
} {
	cd := `Content-Disposition: form-data; name="msg"`
	file := `Content-Disposition: form-data; name="upload"; filename="a.png"` + "\r\nContent-Type: image/png"
	evil := `Content-Disposition: form-data; name="evil"` + "\r\n\r\n" + payload
	return map[string]struct {
		body string
		rule int
	}{
		"part after close": {
			mpPart(cd, "hello") + "--XB--\r\n" + "--XB\r\n" + evil + "\r\n--XB--\r\n", 209646},
		"part after close, no CRLF after close": {
			mpPart(cd, "hello") + "--XB--" + "\r\n--XB\r\n" + evil + "\r\n--XB--\r\n", 209646},
		"part after close-with-junk": {
			mpPart(cd, "hello") + "--XB--junk\r\n--XB\r\n" + evil + "\r\n--XB--\r\n", 209646},
		"bare LF before delimiter in a file": {
			mpPart(file, "\x89PNG\n--XB\r\n"+evil) + "--XB--\r\n", 209647},
		"bare LF after delimiter in a file": {
			mpPart(file, "\x89PNG\r\n--XB\n"+evil) + "--XB--\r\n", 209647},
		"quoted-printable field": {
			mpPart(`Content-Disposition: form-data; name="evil"`+"\r\nContent-Transfer-Encoding: quoted-printable", payload) + "--XB--\r\n", 209648},
		// Measured on PHP 8.3/8.5 (found by TestPHPParityRandomBodies): the
		// last part never ends, Go drops it at EOF (Coraza 3.7 ignores the
		// io.ErrUnexpectedEOF), PHP hands the app "\t:" + payload.
		"no closing boundary": {
			mpPart(cd, "hello") + "--XB\r\n" + `Content-Disposition: form-data; name="evil"` + "\r\n\t:" + payload, 209649},
		// Found by the PR #36 review, measured on PHP 8.3/8.5: PHP splits the
		// 5120-byte header line at its FILLUNIT buffer seam, so the hidden
		// Content-Disposition makes the part a field for PHP; Go reads one
		// X-Pad header and the part is a file (content never inspected).
		"header line split at PHP's 5 KB buffer": {
			"--XB\r\nX-Pad: " + strings.Repeat("A", 5120-len("X-Pad: ")) + `Content-Disposition: form-data; name="evil"` + "\r\n" +
				`Content-Disposition: form-data; name="safe"; filename="a.txt"` + "\r\n\r\n" + payload + "\r\n--XB--\r\n", 209648},
		"preamble line split at PHP's 5 KB buffer": {
			strings.Repeat("A", 5120) + "--XB\r\n" + evil + "\r\n--XB--\r\n", 209648},
		"base64 field": {
			mpPart(`Content-Disposition: form-data; name="evil"`+"\r\nContent-Transfer-Encoding: base64", payload) + "--XB--\r\n", 209648},
	}
}

func TestRawBodyBypassesDenied(t *testing.T) {
	for pname, run := range profiles(t) {
		for plName, pl := range map[string]string{"benign": "hello world", "rce": rcePayload, "xss": xssPayload, "sqli": sqliPayload} {
			for name, c := range rawBypasses(pl) {
				// The guard itself flags every case, whatever denies first.
				if f := mpguard.Check([]byte(c.body), "XB", true); ruleFor[f.Kind] != c.rule {
					t.Errorf("%s/%s: mpguard says %v (%s), want rule %d", plName, name, f.Kind, f.Detail, c.rule)
				}
				for _, stamp := range []string{"complete", "partial"} {
					if c.rule == 209649 && stamp == "partial" {
						continue // a cut body has no close: never denied for it
					}
					r := req{host: "www.example.com", uri: "/wp-admin/admin-ajax.php", ctype: mpType, body: c.body,
						headers: map[string]string{"X-WHP-WAF-Body": stamp}}
					v := run(r)
					if !v.blocked {
						t.Errorf("[%s] %s/%s (%s): NOT blocked, matched %v", pname, plName, name, stamp, v.ids())
						continue
					}
					// Rules run in file order and the first deny ends the
					// transaction: CRS 949110 (enforce, or a promoted 932xxx) and
					// 209640 (Go parse error, complete bodies only) sit before
					// 209646-209648 and may deny first. Otherwise the raw-body
					// rule must be the deny.
					earlier := v.rule == 949110 || (v.rule == 209640 && stamp == "complete")
					if v.rule != c.rule && !earlier {
						t.Errorf("[%s] %s/%s (%s): blocked by %d, want %d", pname, plName, name, stamp, v.rule, c.rule)
					}
					// Where nothing else can deny (image profile, partial body,
					// payload not promoted on its own) it is the raw-body rule.
					if pname == "image" && plName != "rce" && stamp == "partial" && v.rule != c.rule {
						t.Errorf("[%s] %s/%s (%s): blocked by %d, want %d", pname, plName, name, stamp, v.rule, c.rule)
					}
				}
			}
		}
	}
}

// The control: without the guard's verdict the hidden field is invisible to
// the rules (the payload in it never reaches ARGS), which is the bypass.
func TestRawBodyBypassIsReal(t *testing.T) {
	w := getWAF(t, true, false)
	b := rawBypasses(rcePayload)["bare LF before delimiter in a file"].body
	v := run(w, req{host: "www.example.com", uri: "/x.php", ctype: mpType, body: b})
	for id := range v.matched {
		if id >= 932100 && id <= 932999 {
			t.Fatalf("932xxx (%d) saw the payload; the file-content premise is gone", id)
		}
	}
	// Coraza 3.9.0 flags the shape itself, so 209640 denies before 209647.
	if f := mpguard.Check([]byte(b), "XB", true); f.Kind != mpguard.BareLF || v.rule != 209640 {
		t.Fatalf("want mpguard bare-lf and a 209640 deny, got %v and %d (%v)", f.Kind, v.rule, v.ids())
	}
}

// Real client shapes, byte for byte as their libraries build them.
func clientBodies() map[string]req {
	out := map[string]req{}
	png := "\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR" + strings.Repeat("\x00\n\r-", 64)
	add := func(name, boundary, body string) {
		out[name] = req{host: "www.example.com", uri: "/wp-admin/async-upload.php",
			ctype: "multipart/form-data; boundary=" + boundary, body: body}
	}
	browser := func(b string) string {
		return "--" + b + "\r\nContent-Disposition: form-data; name=\"name\"\r\n\r\nIMG_0001.png\r\n" +
			"--" + b + "\r\nContent-Disposition: form-data; name=\"action\"\r\n\r\nupload-attachment\r\n" +
			"--" + b + "\r\nContent-Disposition: form-data; name=\"async-upload\"; filename=\"IMG_0001.png\"\r\nContent-Type: image/png\r\n\r\n" + png + "\r\n" +
			"--" + b + "--\r\n"
	}
	add("Chrome/Safari (WebKit) media upload", "----WebKitFormBoundaryq9Xc2d3HfK1ZpWmA", browser("----WebKitFormBoundaryq9Xc2d3HfK1ZpWmA"))
	add("Firefox media upload", "----geckoformboundary4c1e7d3f9b2a8e6d", browser("----geckoformboundary4c1e7d3f9b2a8e6d"))
	add("curl -F", "------------------------9e8a5c3b1d7f2a04", "--------------------------9e8a5c3b1d7f2a04\r\nContent-Disposition: form-data; name=\"file\"; filename=\"brochure.pdf\"\r\nContent-Type: application/pdf\r\n\r\n%PDF-1.7\n1 0 obj\n<<>>\nendobj\n\r\n--------------------------9e8a5c3b1d7f2a04--\r\n")
	// Python requests / urllib3 encode_multipart_formdata.
	add("Python requests", "3f2b6c1e9a8d4e7f0b5c2a1d6e9f8a7b", "--3f2b6c1e9a8d4e7f0b5c2a1d6e9f8a7b\r\nContent-Disposition: form-data; name=\"title\"\r\n\r\nReport\r\n--3f2b6c1e9a8d4e7f0b5c2a1d6e9f8a7b\r\nContent-Disposition: form-data; name=\"file\"; filename=\"r.csv\"\r\nContent-Type: text/csv\r\n\r\na,b\n1,2\n\r\n--3f2b6c1e9a8d4e7f0b5c2a1d6e9f8a7b--\r\n")
	// Go net/http client body from mime/multipart.Writer.
	var g bytes.Buffer
	mw := gomultipart.NewWriter(&g)
	_ = mw.WriteField("post_id", "0")
	fw, _ := mw.CreateFormFile("file", "photo.jpg")
	_, _ = fw.Write([]byte("\xff\xd8\xff\xe0" + strings.Repeat("\r\n--", 32)))
	h := textproto.MIMEHeader{}
	h.Set("Content-Disposition", `form-data; name="caption"`)
	pw, _ := mw.CreatePart(h)
	_, _ = pw.Write([]byte("hi"))
	_ = mw.Close()
	add("Go multipart.Writer", mw.Boundary(), g.String())
	cf7 := "----WebKitFormBoundaryCF7x1y2z3"
	add("Contact Form 7 with attachment", cf7,
		"--"+cf7+"\r\nContent-Disposition: form-data; name=\"_wpcf7\"\r\n\r\n123\r\n"+
			"--"+cf7+"\r\nContent-Disposition: form-data; name=\"your-message\"\r\n\r\nHi,\r\ncould you quote 20 units?\r\n"+
			"--"+cf7+"\r\nContent-Disposition: form-data; name=\"your-file\"; filename=\"plan.pdf\"\r\nContent-Type: application/pdf\r\n\r\n%PDF-1.4 plan\r\n"+
			"--"+cf7+"--\r\n")
	gf := "----WebKitFormBoundaryGFa1b2c3"
	add("Gravity Forms upload", gf,
		"--"+gf+"\r\nContent-Disposition: form-data; name=\"input_1.3\"\r\n\r\nJane\r\n"+
			"--"+gf+"\r\nContent-Disposition: form-data; name=\"input_3[]\"\r\n\r\na\r\n"+
			"--"+gf+"\r\nContent-Disposition: form-data; name=\"input_5\"; filename=\"cv.docx\"\r\nContent-Type: application/vnd.openxmlformats-officedocument.wordprocessingml.document\r\n\r\nPK\x03\x04\r\n"+
			"--"+gf+"\r\nContent-Disposition: form-data; name=\"gform_submit\"\r\n\r\n1\r\n"+
			"--"+gf+"--\r\n")
	add("WordPress REST media (no trailing CRLF)", "wpRESTb0undary", "--wpRESTb0undary\r\nContent-Disposition: form-data; name=\"file\"; filename=\"a.png\"\r\nContent-Type: image/png\r\n\r\n"+png+"\r\n--wpRESTb0undary--")
	add("Java/old PHP client: CTE binary", "JavaB0undary", "--JavaB0undary\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.bin\"\r\nContent-Type: application/octet-stream\r\nContent-Transfer-Encoding: binary\r\n\r\n\x00\x01\r\n--JavaB0undary--\r\n")
	return out
}

func TestRawBodyClientsPass(t *testing.T) {
	for pname, run := range profiles(t) {
		for name, r := range clientBodies() {
			v := run(r)
			// Coraza 3.9.0 treats any part Content-Transfer-Encoding, "binary"
			// included, as a strict multipart error (200003, hence 209640).
			if strings.Contains(name, "CTE") {
				// enforce: CRS 922120 scores it and 949110 denies before 209640.
				if !v.blocked || (v.rule != 209640 && !(pname == "enforce" && v.rule == 949110 && v.matched[922120])) {
					t.Errorf("[%s] %s: blocked=%v by %d, want 209640", pname, name, v.blocked, v.rule)
				}
				continue
			}
			if v.blocked {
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

// A large upload cut by the edge's 16 KB buffer, at every offset across the
// part boundaries and inside the file: never a raw-body (or any 2096xx) deny.
func TestRawBodyTruncatedUploadsPass(t *testing.T) {
	big := strings.Repeat("\xff\xd8\r\n\n--\r\n-", 4096) // 36 KB of hostile-looking binary
	full := clientBodies()["Chrome/Safari (WebKit) media upload"]
	full.body = strings.Replace(full.body, "\r\n\r\n\x89PNG", "\r\n\r\n"+big+"\x89PNG", 1)
	img := getWAF(t, true, false)
	step := 1
	for n := 0; n <= 16384 && n <= len(full.body); n += step {
		if n > 600 {
			step = 509
		}
		r := full
		r.body = full.body[:n]
		r.headers = map[string]string{"X-WHP-WAF-Body": "partial"}
		v := run(img, r)
		for id := range v.matched {
			if isDifferentialDeny(id) {
				t.Fatalf("cut at %d: differential rule %d matched (%v)", n, id, v.where)
			}
		}
		if v.blocked {
			t.Fatalf("cut at %d: blocked by %d", n, v.rule)
		}
	}
}

// The rules render the guard's detail into the audit log line.
func TestRawBodyLogdata(t *testing.T) {
	w := getWAF(t, true, false)
	tx := w.NewTransaction()
	defer tx.Close()
	tx.ProcessURI("/x.php", "POST", "HTTP/1.1")
	tx.AddRequestHeader("host", "www.example.com")
	tx.AddRequestHeader("content-type", mpType)
	body := mpPart(`Content-Disposition: form-data; name="a"`, "x") + "--XB--\r\nEVIL"
	tx.AddRequestHeader("content-length", fmt.Sprint(len(body)))
	tx.ProcessRequestHeaders()
	_, _, _ = tx.WriteRequestBody([]byte(body))
	it, _ := tx.ProcessRequestBody()
	if it == nil || it.RuleID != 209646 || it.Status != 403 {
		t.Fatalf("want 403 by 209646, got %+v", it)
	}
	for _, mr := range tx.MatchedRules() {
		if mr.Rule().ID() == 209646 && !strings.Contains(mr.Data(), "after-close: 4 bytes after the closing boundary") {
			t.Errorf("logdata %q", mr.Data())
		}
	}
}

// randomBodies builds n multipart bodies (boundary XB) from the tokens both
// parsers care about: delimiters, CR, LF, padding, header lines, QP.
func randomBodies(n int, seed int64) []string {
	toks := []string{"--XB", "--XB--", "\r\n", "\r\n", "\r\n", "\n", "\r", " ", "\t", "-",
		"Content-Disposition: form-data; name=\"a\"", "Content-Disposition: form-data; name=\"b\"; filename=\"f.txt\"",
		"Content-Type: text/plain", "Content-Transfer-Encoding: quoted-printable", "Content-Transfer-Encoding: binary",
		"\r\n\r\n", "v1", "v=3D2", "x", ":", "--XBz", "\r\n--XB\r\n", "\r\n--XB--\r\n",
		// Padding toward PHP's 5120-byte header buffer (MaxLine is 4096).
		"X-Pad: " + strings.Repeat("A", 1900), strings.Repeat("B", 1300)}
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
	out := make([]string, 0, n)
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
		out = append(out, b.String())
	}
	return out
}
