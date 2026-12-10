package waftests

import (
	"sync"
	"testing"

	coreruleset "github.com/corazawaf/coraza-coreruleset/v4"
	"github.com/corazawaf/coraza/v3"
	"github.com/jcchavezs/mergefs"
	"github.com/jcchavezs/mergefs/io"
)

// The mpguard switch tx.whp_mpguard (overrides.conf 209646-209650): the image
// ships it OFF, because coraza-spoa is shared with non-WHP deployments.
//
//	unset  off: no raw-body rule ever matches (the pre-#36 behaviour)
//	1      209650 follows SecRuleEngine: deny when On, log only in DetectionOnly
//	2      209646-209649 deny in every engine mode (WHP)

var (
	modeMu   sync.Mutex
	modeWAFs = map[string]coraza.WAF{}
)

func modeWAF(t *testing.T, mode, engine string) coraza.WAF {
	t.Helper()
	local := ""
	if mode != "" {
		local = `SecAction "id:991900028,phase:1,pass,nolog,t:none,setvar:tx.whp_mpguard=` + mode + `"`
	}
	key := mode + "/" + engine
	modeMu.Lock()
	defer modeMu.Unlock()
	if w, ok := modeWAFs[key]; ok {
		return w
	}
	w, err := coraza.NewWAF(coraza.NewWAFConfig().
		WithDirectives(directivesWith(true, false, local, engine)).
		WithRootFS(mergefs.Merge(coreruleset.FS, io.OSFS)))
	if err != nil {
		t.Fatalf("WAF build failed: %v", err)
	}
	modeWAFs[key] = w
	return w
}

func TestMpguardModes(t *testing.T) {
	// Payload "hello world": nothing but the raw-body rules can deny it.
	bypasses := rawBypasses("hello world")
	for _, tc := range []struct {
		mode, engine string
		deny         bool // want a 403
		logID        int  // 0: the per-kind rule (209646-209649); -1: none of 209646-209650 may match
	}{
		{"", "DetectionOnly", false, -1},
		{"", "On", false, -1},
		{"0", "On", false, -1},
		{"off", "On", false, -1},
		{"1", "DetectionOnly", false, 209650},
		{"1", "On", true, 209650},
		{"2", "DetectionOnly", true, 0},
		{"2", "On", true, 0},
	} {
		w := modeWAF(t, tc.mode, tc.engine)
		for name, c := range bypasses {
			r := req{host: "www.example.com", uri: "/x.php", ctype: mpType, body: c.body,
				headers: map[string]string{"X-WHP-WAF-Body": "complete"}}
			v := run(w, r)
			tag := "mode=" + tc.mode + "/" + tc.engine + " " + name
			// 209640 (Go parse error on a complete body) is independent of the
			// switch and may deny first; it is not what this test is about.
			if v.blocked && v.rule == 209640 {
				continue
			}
			want := tc.logID
			if want == 0 {
				want = c.rule
			}
			guardDeny := v.blocked && v.rule >= 209646 && v.rule <= 209650
			switch {
			case want < 0:
				// Off: no raw-body rule matches. With SecRuleEngine On the
				// stock rules (200002 REQBODY_ERROR, 949110) may still deny some
				// of these bodies, exactly as they did before mpguard existed.
				for id := 209646; id <= 209650; id++ {
					if v.matched[id] {
						t.Errorf("%s: rule %d matched with the guard off", tag, id)
					}
				}
			case !tc.deny:
				// Mode 1 in DetectionOnly: logged, never denied.
				if v.blocked || !v.matched[want] {
					t.Errorf("%s: blocked=%v (rule %d), %d matched=%v; want logged only", tag, v.blocked, v.rule, want, v.matched[want])
				}
			case tc.engine == "DetectionOnly":
				// Mode 2: the raw-body rule itself forces the deny.
				if v.rule != want {
					t.Errorf("%s: blocked=%v by %d, want %d; matched %v", tag, v.blocked, v.rule, want, v.ids())
				}
			default:
				// Engine On: denied; an earlier stock rule may get there first.
				if !v.blocked || (guardDeny && v.rule != want) {
					t.Errorf("%s: blocked=%v by %d, want %d; matched %v", tag, v.blocked, v.rule, want, v.ids())
				}
			}
			for id := 209646; id <= 209650; id++ {
				if id != want && v.matched[id] {
					t.Errorf("%s: rule %d matched too (want only %d)", tag, id, want)
				}
			}
		}
	}
}

// Mode 2 must not leave the engine forced On for anything else: a legit
// upload with an ordinary CRS hit stays detect-only in a DetectionOnly config.
func TestMpguardModeTwoDoesNotForceEngineOnCleanBodies(t *testing.T) {
	w := modeWAF(t, "2", "DetectionOnly")
	for name, r := range clientBodies() {
		r.headers = map[string]string{"X-WHP-WAF-Body": "complete"}
		if v := run(w, r); v.blocked {
			t.Errorf("%s: blocked by %d (%v)", name, v.rule, v.ids())
		}
	}
}
