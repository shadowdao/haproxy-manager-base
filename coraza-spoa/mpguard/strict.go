package mpguard

import (
	"errors"
	"os"
	"reflect"
	"strings"
	_ "unsafe" // go:linkname

	"github.com/corazawaf/coraza/v3/experimental/plugins"
	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
	"github.com/corazawaf/coraza/v3/types"
)

// CORAZA_MULTIPART_STRICT selects what the multipart parser-differential
// rules (209630-209640, 209646-209649 in overrides.conf) do:
//
//	unset / 0 / anything unrecognised  off: rule 992909630 removes them
//	log                                they match and are logged with their
//	                                   own ids, never deny (whatever the
//	                                   engine mode, even SecRuleEngine On)
//	1 / true / yes / on                they deny with 403 in every engine mode
//
// It is read when a rule using @whpMultipartStrict or whpmpdeny is parsed
// (process start / reload), like @whpEnvFlag: a container env var cannot
// change under a running process.
const StrictEnv = "CORAZA_MULTIPART_STRICT"

// StrictMode is the parsed value of StrictEnv.
type StrictMode uint8

const (
	StrictOff StrictMode = iota
	StrictLog
	StrictDeny
)

func (m StrictMode) String() string {
	switch m {
	case StrictLog:
		return "log"
	case StrictDeny:
		return "deny"
	}
	return "off"
}

// ParseStrict maps a StrictEnv value to its mode (exported for tests).
func ParseStrict(v string) StrictMode {
	v = strings.ToLower(strings.TrimSpace(v))
	if v == "log" {
		return StrictLog
	}
	if EnvTruthy(v) {
		return StrictDeny
	}
	return StrictOff
}

// CurrentStrict reads StrictEnv now.
func CurrentStrict() StrictMode { return ParseStrict(os.Getenv(StrictEnv)) }

// @whpMultipartStrict off|log|deny -- true when CORAZA_MULTIPART_STRICT is in
// that mode. The input variable is ignored. Rule 992909630 uses `off`.
type strictOp struct{ on bool }

func (s strictOp) Evaluate(plugintypes.TransactionState, string) bool { return s.on }

// The gated rules carry two actions in place of `deny` + `ctl:ruleEngine=On`:
//
//	whpmpengine  non-disruptive, exactly where the ctl:ruleEngine=On was (the
//	             last chain link, or the end of an unchained rule's actions),
//	             so a later appended action such as WHP's per-rule
//	             `SecRuleUpdateActionById <id> "ctl:ruleEngine=DetectionOnly"`
//	             still runs after it, as before. Deny mode: that ctl. Any
//	             other mode: nothing.
//	whpmpdeny    the disruptive action. Deny mode: Coraza's own deny (the
//	             rule's status, 403 by default). Log mode under DetectionOnly:
//	             the same deny, which there only records a would-be 403 (a
//	             detection-only interruption: nothing is blocked, the audit
//	             record has is_interrupted false) so SecAuditEngine
//	             RelevantOnly writes the hit. Log mode under SecRuleEngine On:
//	             nothing, so such a hit is audited only if something else made
//	             the request relevant. Off: nothing.
//
// Neither ever blocks or changes the engine unless the env is 1. Coraza runs a
// disruptive action only once the whole chain matched.
type mpEngine struct{ ctl plugintypes.Action }

func (a *mpEngine) Init(r plugintypes.RuleMetadata, data string) error {
	if data != "" {
		return errors.New("whpmpengine: takes no argument")
	}
	if CurrentStrict() != StrictDeny {
		return nil
	}
	ctl, err := getAction("ctl")
	if err != nil {
		return err
	}
	if err := ctl.Init(r, "ruleEngine=On"); err != nil {
		return err
	}
	a.ctl = ctl
	return nil
}

func (a *mpEngine) Evaluate(r plugintypes.RuleMetadata, tx plugintypes.TransactionState) {
	if a.ctl != nil {
		a.ctl.Evaluate(r, tx)
	}
}

func (a *mpEngine) Type() plugintypes.ActionType { return plugintypes.ActionTypeNondisruptive }

type mpDeny struct {
	deny    plugintypes.Action
	logOnly bool // log mode: deny only under DetectionOnly
}

//go:linkname getAction github.com/corazawaf/coraza/v3/internal/actions.Get
func getAction(name string) (plugintypes.Action, error)

func (a *mpDeny) Init(r plugintypes.RuleMetadata, data string) error {
	if data != "" {
		return errors.New("whpmpdeny: takes no argument")
	}
	m := CurrentStrict()
	if m == StrictOff {
		return nil
	}
	deny, err := getAction("deny")
	if err != nil {
		return err
	}
	if err := deny.Init(r, ""); err != nil {
		return err
	}
	a.deny, a.logOnly = deny, m == StrictLog
	return nil
}

func (a *mpDeny) Evaluate(r plugintypes.RuleMetadata, tx plugintypes.TransactionState) {
	if a.deny == nil || (a.logOnly && !engineIs(tx, types.RuleEngineDetectionOnly)) {
		return
	}
	a.deny.Evaluate(r, tx)
}

// engineIs reads the transaction's current engine mode. Coraza exposes it only
// as the exported RuleEngine field of its internal transaction type, so it is
// read by reflection; if that ever stops working it answers false (log mode
// then never interrupts, i.e. it fails toward "no block", and waf-tests'
// TestMultipartStrictLogModeAudited fails).
func engineIs(tx plugintypes.TransactionState, want types.RuleEngineStatus) bool {
	v := reflect.ValueOf(tx)
	if v.Kind() != reflect.Pointer || v.IsNil() || v.Elem().Kind() != reflect.Struct {
		return false
	}
	f := v.Elem().FieldByName("RuleEngine")
	if !f.IsValid() || !f.CanInterface() {
		return false
	}
	got, ok := f.Interface().(types.RuleEngineStatus)
	return ok && got == want
}

func (a *mpDeny) Type() plugintypes.ActionType { return plugintypes.ActionTypeDisruptive }

func init() {
	plugins.RegisterOperator("whpMultipartStrict", func(o plugintypes.OperatorOptions) (plugintypes.Operator, error) {
		want := strings.TrimSpace(o.Arguments)
		if want != "off" && want != "log" && want != "deny" {
			return nil, errors.New("@whpMultipartStrict: expected off, log or deny, got " + o.Arguments)
		}
		return strictOp{on: CurrentStrict().String() == want}, nil
	})
	plugins.RegisterAction("whpmpdeny", func() plugintypes.Action { return &mpDeny{} })
	plugins.RegisterAction("whpmpengine", func() plugintypes.Action { return &mpEngine{} })
}
