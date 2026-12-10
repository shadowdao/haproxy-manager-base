package waftests

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// CORAZA_MULTIPART_STRICT=log under the image's config (SecRuleEngine
// DetectionOnly, SecAuditEngine RelevantOnly): a gated hit must reach the
// audit log (that is how a host's log hits are counted before switching to
// =1), carry its own rule id, and not be recorded as interrupted (WHP's
// rollup counts is_interrupted records as blocks). AUDIT_KEEP=<path> keeps
// the file (used to check the README's counting command).
func TestMultipartStrictLogModeAudited(t *testing.T) {
	audit := filepath.Join(t.TempDir(), "audit.log")
	if p := os.Getenv("AUDIT_KEEP"); p != "" {
		audit = p
	}
	d := strings.Replace(directives(true, false), "SecAuditEngine Off",
		"SecAuditEngine RelevantOnly\nSecAuditLogParts ABIJDEFHKZ\nSecAuditLogFormat JSON\nSecAuditLogType Serial\nSecAuditLog "+audit, 1)
	if !strings.Contains(d, "SecAuditLog "+audit) {
		t.Fatal("audit directives not injected")
	}
	for _, mode := range []string{"log", "1"} {
		w := buildWAFWithStrictDirectives(t, mode, false, d)
		body := mpPart(`Content-Disposition: form-data; name=file; filename=report.txt; filename*=utf-8''report.txt`, "hi") + "--XB--\r\n"
		tx := w.NewTransaction()
		tx.ProcessConnection("203.0.113.9", 5555, "10.0.0.1", 443)
		tx.ProcessURI("/upload.php", "POST", "HTTP/1.1")
		tx.AddRequestHeader("Host", "Shop.Example.com:443")
		tx.AddRequestHeader("User-Agent", "strict-"+mode)
		tx.AddRequestHeader("Content-Type", mpType)
		tx.AddRequestHeader("Content-Length", fmt.Sprint(len(body)))
		tx.ProcessRequestHeaders()
		if _, _, err := tx.WriteRequestBody([]byte(body)); err != nil {
			t.Fatal(err)
		}
		it, _ := tx.ProcessRequestBody()
		if (it != nil) != (mode == "1") {
			t.Errorf("mode %s: interruption %+v", mode, it)
		}
		tx.ProcessLogging()
		tx.Close()
	}
	f, err := os.Open(audit)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	got := map[string]bool{} // user agent -> is_interrupted, for records carrying 209633
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for sc.Scan() {
		var rec struct {
			Transaction struct {
				IsInterrupted bool `json:"is_interrupted"`
				Request       struct {
					Headers map[string][]string `json:"headers"`
				} `json:"request"`
			} `json:"transaction"`
			Messages []struct {
				Data struct {
					ID int `json:"id"`
				} `json:"data"`
			} `json:"messages"`
		}
		if err := json.Unmarshal(sc.Bytes(), &rec); err != nil {
			t.Fatalf("audit line: %v", err)
		}
		for _, m := range rec.Messages {
			if m.Data.ID == 209633 {
				for k, v := range rec.Transaction.Request.Headers {
					if strings.EqualFold(k, "user-agent") && len(v) > 0 {
						got[v[0]] = rec.Transaction.IsInterrupted
					}
				}
			}
		}
	}
	if intr, ok := got["strict-log"]; !ok || intr {
		t.Errorf("log mode: 209633 audited=%v is_interrupted=%v, want audited and not interrupted (%v)", ok, intr, got)
	}
	if intr, ok := got["strict-1"]; !ok || !intr {
		t.Errorf("deny mode: 209633 audited=%v is_interrupted=%v, want audited and interrupted (%v)", ok, intr, got)
	}
}
