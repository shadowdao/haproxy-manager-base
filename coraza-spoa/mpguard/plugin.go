package mpguard

import (
	"bytes"
	"io"
	"mime"
	"strconv"
	"sync"
	_ "unsafe" // go:linkname

	"github.com/corazawaf/coraza/v3/experimental/plugins"
	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
)

// TX variables the guard sets (rules 209646-209649 in overrides.conf read
// them). Lowercase: Coraza's TX keys are case-insensitive, setvar lowercases.
const (
	TXAfterClose       = "whp_mp_after_close"
	TXBareLF           = "whp_mp_bare_lf"
	TXTransferEncoding = "whp_mp_cte"
	TXUnterminated     = "whp_mp_unterminated"
	TXLongLine         = "whp_mp_long_line"
	TXDetail           = "whp_mp_raw_detail"
)

// maxScan bounds the bytes the guard copies and scans. Coraza's own
// SecRequestBodyLimit (131072 in config.yaml) is far below it, so in practice
// the whole buffered body is scanned; past it the rest is streamed to the
// parser unscanned (treated like the edge's truncation window).
const maxScan = 1 << 20

// Coraza keeps its built-in multipart processor in an internal package and
// exposes only RegisterBodyProcessor (which overwrites). The guard has to run
// IN FRONT of that processor, not instead of it, so it takes the original out
// of the registry before replacing it. A rename or removal upstream fails the
// link (never silently skips the guard); waf-tests asserts the guard is active.
//
//go:linkname getBodyProcessor github.com/corazawaf/coraza/v3/internal/bodyprocessors.GetBodyProcessor
func getBodyProcessor(name string) (plugintypes.BodyProcessor, error)

var bufPool = sync.Pool{New: func() any { return new(bytes.Buffer) }}

type guard struct{ inner plugintypes.BodyProcessor }

// Init order: this package imports experimental/plugins, which imports
// internal/bodyprocessors, so that package's init (which registers the
// built-in "multipart") has run before this one. The linkname adds no init
// dependency of its own; the import edge is what guarantees it.
func init() {
	inner, err := getBodyProcessor("multipart")
	if err != nil || inner == nil {
		panic("mpguard: Coraza has no multipart body processor to wrap: " + errString(err))
	}
	// Coraza's multipart processor is a stateless empty struct; one instance
	// is shared by every transaction, as the registry's own instances would be.
	plugins.RegisterBodyProcessor("multipart", func() plugintypes.BodyProcessor {
		return &guard{inner: inner}
	})
}

func errString(err error) string {
	if err == nil {
		return "nil processor"
	}
	return err.Error()
}

// Active reports whether the registered "multipart" processor is the guard.
func Active() bool {
	bp, err := getBodyProcessor("multipart")
	if err != nil {
		return false
	}
	_, ok := bp.(*guard)
	return ok
}

func (g *guard) ProcessRequest(r io.Reader, v plugintypes.TransactionVariables, o plugintypes.BodyProcessorOptions) error {
	buf := bufPool.Get().(*bytes.Buffer)
	buf.Reset()
	defer func() {
		if buf.Cap() <= 256<<10 {
			bufPool.Put(buf)
		}
	}()
	if _, err := buf.ReadFrom(io.LimitReader(r, maxScan)); err != nil {
		return err
	}
	if _, params, err := mime.ParseMediaType(o.Mime); err == nil {
		// The edge's stamp (client copies are stripped before it is set). An
		// edge that predates it sends none: never "complete" then.
		// A body cut by Coraza's own limit (INBOUND_DATA_ERROR) or by maxScan
		// is not complete either, whatever the stamp says.
		stamp := v.RequestHeaders().Get("x-whp-waf-body")
		complete := len(stamp) == 1 && stamp[0] == "complete" &&
			buf.Len() < maxScan && v.InboundDataError().Get() != "1"
		if f := Check(buf.Bytes(), params["boundary"], complete); f.Kind != None {
			key := TXBareLF
			switch f.Kind {
			case AfterClose:
				key = TXAfterClose
			case TransferEncoding:
				key = TXTransferEncoding
			case Unterminated:
				key = TXUnterminated
			case LongLine:
				key = TXLongLine
			}
			tx := v.TX()
			tx.Set(key, []string{"1"})
			tx.Set(TXDetail, []string{f.Kind.String() + ": " + f.Detail + " (" + strconv.Itoa(buf.Len()) + "-byte body)"})
		}
	}
	// The parser reads the same bytes it would have read without the guard.
	// It copies what it keeps (strings, temp files), so the pooled buffer is
	// free again once it returns.
	body := io.MultiReader(bytes.NewReader(buf.Bytes()), r)
	// The edge hands over only the first window of a large body, so the parser
	// hits EOF inside a part. Since Coraza 3.8 that is a strict error unless
	// Coraza itself cut the body (INBOUND_DATA_ERROR). Say so for a body the
	// edge stamped partial, for the parser only: every other strict check still
	// applies to the bytes it did get.
	stamp := v.RequestHeaders().Get("x-whp-waf-body")
	if cut, ok := v.InboundDataError().(interface{ Set(string) }); ok && len(stamp) == 1 && stamp[0] == "partial" {
		was := v.InboundDataError().Get()
		cut.Set("1")
		defer cut.Set(was)
	}
	return g.inner.ProcessRequest(body, v, o)
}

func (g *guard) ProcessResponse(r io.Reader, v plugintypes.TransactionVariables, o plugintypes.BodyProcessorOptions) error {
	return g.inner.ProcessResponse(r, v, o)
}
