package mpguard

import (
	"bytes"
	"mime/multipart"
	"net/textproto"
	"strings"
	"testing"
	"time"
)

const B = "----WebKitFormBoundary7MA4YWxkTrZu0gW"

func part(hdr, val string) string { return "--" + B + "\r\n" + hdr + "\r\n\r\n" + val + "\r\n" }
func closeB() string              { return "--" + B + "--\r\n" }

const cdMsg = `Content-Disposition: form-data; name="msg"`
const cdFile = `Content-Disposition: form-data; name="f"; filename="a.png"` + "\r\nContent-Type: image/png"

// Bodies real clients send (shapes captured from Chrome/Firefox/Safari,
// curl, Go multipart.Writer, Python requests/urllib3).
func legit() map[string]string {
	png := "\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01\x08\x06\x00\x00\x00\x1f\x15\xc4\x89"
	m := map[string]string{
		"browser fields + file":           part(cdMsg, "hello") + part(cdFile, png) + closeB(),
		"empty field value (browser)":     part(cdMsg, "") + part(cdMsg, "") + closeB(),
		"empty form (Chrome)":             closeB(),
		"no trailing CRLF (some libs)":    part(cdMsg, "x") + "--" + B + "--",
		"trailing CRLFs and spaces":       part(cdMsg, "x") + "--" + B + "--\r\n\r\n  \t",
		"CTE binary (old Java/PHP)":       part(cdMsg+"\r\nContent-Transfer-Encoding: binary", "x") + closeB(),
		"CTE 8bit/7bit any case":          part(cdMsg+"\r\ncontent-transfer-encoding: 8BIT", "x") + part(cdMsg+"\r\nContent-Transfer-Encoding:7bit ", "y") + closeB(),
		"file with LF text":               part(cdFile, "line1\nline2\n--not-the-boundary\n") + closeB(),
		"file mentions boundary mid-line": part(cdFile, "x --"+B+"\r\n") + closeB(),
		"long filename (255)":             part(`Content-Disposition: form-data; name="f"; filename="`+strings.Repeat("x", 251)+`.txt"`, "x") + closeB(),
		"preamble":                        "preamble text\r\n" + part(cdMsg, "x") + closeB(),
	}
	var b bytes.Buffer
	w := multipart.NewWriter(&b)
	_ = w.SetBoundary(B)
	_ = w.WriteField("name", "Jane")
	fw, _ := w.CreateFormFile("file", "a.bin")
	_, _ = fw.Write([]byte(strings.Repeat("\x00\r\n\n-", 2000)))
	h := textproto.MIMEHeader{}
	h.Set("Content-Disposition", `form-data; name="x"`)
	_, _ = w.CreatePart(h)
	_ = w.Close()
	m["Go multipart.Writer"] = b.String()
	return m
}

func TestLegitPasses(t *testing.T) {
	for name, body := range legit() {
		if f := Check([]byte(body), B, true); f.Kind != None {
			t.Errorf("%s: %v %s", name, f.Kind, f.Detail)
		}
	}
}

// Every prefix of every legit body (the edge's cut can land on any byte)
// must pass too.
func TestTruncationNeverFlagsLegit(t *testing.T) {
	for name, body := range legit() {
		for n := 0; n <= len(body); n++ {
			if f := Check([]byte(body[:n]), B, false); f.Kind != None {
				t.Fatalf("%s cut at %d/%d: %v %s", name, n, len(body), f.Kind, f.Detail)
			}
		}
	}
}

func TestBypassesFlagged(t *testing.T) {
	evil := cdMsg + "\r\n\r\n<?php system($_GET[1]); ?>"
	cases := map[string]struct {
		body string
		want Kind
	}{
		"part after close":                    {part(cdMsg, "a") + closeB() + "--" + B + "\r\n" + evil + "\r\n" + closeB(), AfterClose},
		"junk after close":                    {part(cdMsg, "a") + closeB() + "x", AfterClose},
		"close then junk same line":           {part(cdMsg, "a") + "--" + B + "--x\r\n--" + B + "\r\n" + evil + "\r\n", AfterClose},
		"close at body start":                 {closeB() + part(cdMsg, "a") + closeB(), AfterClose},
		"part after close (LF)":               {part(cdMsg, "a") + closeB() + "\n--" + B + "\n" + evil, AfterClose},
		"bare LF before delimiter":            {part(cdFile, "PNG\n--"+B+"\r\n"+evil+"\r\n") + closeB(), BareLF},
		"bare LF after delimiter":             {part(cdFile, "PNG\r\n--"+B+"\n"+evil+"\r\n") + closeB(), BareLF},
		"all-LF body":                         {"--" + B + "\n" + cdMsg + "\n\nx\n--" + B + "--\n", BareLF},
		"close after bare LF":                 {part(cdFile, "PNG\n--"+B+"--\r\n"), BareLF},
		"close ends in bare LF":               {part(cdMsg, "a") + "--" + B + "--\n", BareLF},
		"malformed delimiter line":            {part(cdMsg, "a") + "--" + B + " junk\r\n" + evil + "\r\n" + closeB(), BareLF},
		"CR CR LF delimiter":                  {part(cdMsg, "a") + "--" + B + "\r\r\n" + evil + "\r\n" + closeB(), BareLF},
		"bare LF in truncated body":           {part(cdFile, "PNG\n--"+B+"\r\n"+evil)[:len(part(cdFile, ""))+len(B)+20], BareLF},
		"quoted-printable":                    {part(cdMsg+"\r\nContent-Transfer-Encoding: quoted-printable", "=3Cscript=3E") + closeB(), TransferEncoding},
		"QP lower, after CT":                  {part(cdMsg+"\r\nContent-Type: text/plain\r\ncontent-transfer-encoding:Quoted-Printable", "x") + closeB(), TransferEncoding},
		"base64":                              {part(cdMsg+"\r\nContent-Transfer-Encoding: base64", "PHNjcmlwdD4=") + closeB(), TransferEncoding},
		"folded QP":                           {part(cdMsg+"\r\nContent-Transfer-Encoding:\r\n quoted-printable", "x") + closeB(), TransferEncoding},
		"binary folded junk":                  {part(cdMsg+"\r\nContent-Transfer-Encoding: binary\r\n\tx", "x") + closeB(), TransferEncoding},
		"space before colon":                  {part(cdMsg+"\r\nContent-Transfer-Encoding : quoted-printable", "x") + closeB(), TransferEncoding},
		"empty CTE":                           {part(cdMsg+"\r\nContent-Transfer-Encoding:", "x") + closeB(), TransferEncoding},
		"QP on second part":                   {part(cdMsg, "a") + part(cdMsg+"\r\nContent-Transfer-Encoding: quoted-printable", "x") + closeB(), TransferEncoding},
		"empty part, delimiter after headers": {"--" + B + "\r\n" + cdMsg + "\r\n\r\n--" + B + "\r\n" + cdMsg + "\r\n\r\nx\r\n" + closeB(), BareLF},
		"empty part, close after headers":     {"--" + B + "\r\n" + cdMsg + "\r\n\r\n" + closeB(), BareLF},
		"FILLUNIT seam header":                {"--" + B + "\r\nX-Pad: " + strings.Repeat("A", 5120-7) + `Content-Disposition: form-data; name="evil"` + "\r\n" + cdFile + "\r\n\r\n<script>\r\n" + closeB(), LongLine},
		"long preamble line":                  {strings.Repeat("A", 5120) + "--" + B + "\r\n" + cdMsg + "\r\n\r\nx\r\n" + closeB(), LongLine},
		"long header line cut by window":      {"--" + B + "\r\nX-Pad: " + strings.Repeat("A", 5000), LongLine},
		"no close at all":                     {part(cdMsg, "a") + part(cdMsg, "<script>"), Unterminated},
		"close never on its own line":         {part(cdMsg, "a") + "x--" + B + "--\r\n", Unterminated},
		"QP after LWSP delimiter":             {"--" + B + " \r\n" + cdMsg + "\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\nx\r\n" + closeB(), BareLF},
		"boundary prefix in a value":          {part(cdMsg, "a\r\n--"+B+"xyz\r\nb") + closeB(), BareLF},
		"bare LF boundary prefix":             {part(cdMsg, "a\n--"+B+"xyz\r\nb") + closeB(), BareLF},
	}
	for name, c := range cases {
		complete := !strings.Contains(name, "truncated")
		f := Check([]byte(c.body), B, complete)
		if f.Kind != c.want {
			t.Errorf("%s: got %v (%s), want %v", name, f.Kind, f.Detail, c.want)
		}
	}
}

// The QP header must be judged only once its header block is complete inside
// the window (Go cannot parse an incomplete block either).
func TestTruncatedHeaderBlockNotJudged(t *testing.T) {
	b := part(cdMsg+"\r\nContent-Transfer-Encoding: quoted-printable", "x")
	cut := strings.Index(b, "printable") + len("printable\r\n")
	if f := Check([]byte(b[:cut]), B, false); f.Kind != None {
		t.Errorf("incomplete header block judged: %v", f.Detail)
	}
	if f := Check([]byte(b[:cut+2]), B, false); f.Kind != TransferEncoding {
		t.Errorf("complete header block not judged: %v", f.Kind)
	}
}

func TestDetailIsLogSafe(t *testing.T) {
	f := Check([]byte(part(cdMsg+"\r\nContent-Transfer-Encoding: x'\"\\\x01"+strings.Repeat("A", 200), "x")+closeB()), B, true)
	if f.Kind != TransferEncoding || strings.ContainsAny(f.Detail, "'\"\\\x01") || len(f.Detail) > 140 {
		t.Errorf("detail not sanitised/bounded: %q", f.Detail)
	}
}

// Linear time on adversarial bodies at the size Coraza buffers (131072).
func TestBoundedCost(t *testing.T) {
	bodies := map[string]string{
		"many delimiters, no blank line": strings.Repeat("--"+B+"\r\nX-A: b\r\n", 131072/(len(B)+14)),
		"many boundary prefixes":         strings.Repeat("\r\n--"+B+"x", 131072/(len(B)+5)),
		"many header lines":              "--" + B + "\r\n" + strings.Repeat("A: b\r\n", 131072/6),
		"short boundary dense":           strings.Repeat("\r\n--", 131072/4),
	}
	for name, body := range bodies {
		bnd := B
		if strings.HasPrefix(name, "short") {
			bnd = "-"
		}
		start := time.Now()
		for i := 0; i < 10; i++ {
			Check([]byte(body), bnd, true)
		}
		if d := time.Since(start) / 10; d > 20*time.Millisecond {
			t.Errorf("%s: %v per check", name, d)
		}
	}
}

// The guard is registered in front of Coraza's multipart processor.
func TestGuardRegistered(t *testing.T) {
	if !Active() {
		t.Fatal("multipart body processor is not the guard")
	}
}

func TestParseStrict(t *testing.T) {
	for in, want := range map[string]StrictMode{"": StrictOff, "0": StrictOff, "no": StrictOff, "maybe": StrictOff,
		"log": StrictLog, " LOG ": StrictLog, "Log": StrictLog,
		"1": StrictDeny, "true": StrictDeny, "YES": StrictDeny, "on": StrictDeny} {
		if got := ParseStrict(in); got != want {
			t.Errorf("ParseStrict(%q) = %v, want %v", in, got, want)
		}
	}
}
