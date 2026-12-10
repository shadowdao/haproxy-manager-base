package mpguard

import (
	"errors"
	"os"
	"regexp"
	"strings"

	"github.com/corazawaf/coraza/v3/experimental/plugins"
	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
)

// @whpEnvFlag NAME -- true when the coraza-spoa PROCESS environment has NAME
// set to a truthy value (1, true, yes, on; case-insensitive), false otherwise
// (unset included). The input variable is ignored. Coraza's own ENV collection
// is filled only by setenv actions, never from the process, so rules cannot
// read a container env var without this.
//
// The value is read once, when the rule is parsed (process start / reload),
// not per request: a container env var cannot change under a running process.
//
// Used by overrides.conf to make the multipart parser-differential denies
// (209630-209640, 209646-209649) OPT-IN via CORAZA_MULTIPART_STRICT=1, which
// WHP sets on its sidecar; a standalone (non-WHP) deployment keeps the
// pre-2026.11.12 behaviour unless it opts in.
var envName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

type envFlag struct{ on bool }

func (e envFlag) Evaluate(plugintypes.TransactionState, string) bool { return e.on }

// EnvTruthy is the shared parse (exported for tests).
func EnvTruthy(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "1", "true", "yes", "on":
		return true
	}
	return false
}

func init() {
	plugins.RegisterOperator("whpEnvFlag", func(o plugintypes.OperatorOptions) (plugintypes.Operator, error) {
		name := strings.TrimSpace(o.Arguments)
		if !envName.MatchString(name) {
			return nil, errors.New("@whpEnvFlag: expected one environment variable name, got " + o.Arguments)
		}
		return envFlag{on: EnvTruthy(os.Getenv(name))}, nil
	})
}
