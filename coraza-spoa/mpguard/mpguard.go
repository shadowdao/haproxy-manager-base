// Package mpguard is a raw-body pre-check for multipart request bodies,
// run by Coraza in front of its own (Go mime/multipart) parser.
//
// Coraza's rule language only sees what Go's multipart reader produced
// (ARGS_POST, FILES, MULTIPART_PART_HEADERS); it cannot see the raw body. PHP's
// rfc1867 parser splits the same bytes differently in three places, each
// measured against real PHP 8.3 and 8.5 (waf-tests/php_parity_test.go):
//
//  1. After the closing delimiter. Go stops at `--B--`. PHP does not treat
//     `--B--` as the end: it keeps reading lines and starts a new part at the
//     next line that is exactly `--B`, so a part appended after the close
//     reaches the application with no inspection.
//  2. Bare-LF and other non-canonical delimiter lines. PHP ends a part's data
//     at any "\n--B" and starts a part at any LINE equal to `--B` (one
//     trailing CR stripped). Go, once the first delimiter ended in CRLF, only
//     splits on "\r\n--B" followed by optional whitespace and CRLF. So
//     "\n--B\r\n" or "\r\n--B\n" inside a file part is file content (never
//     inspected) to Go and a new form field to PHP; "\r\n--Bxyz" cuts a PHP
//     field value short where Go keeps it whole. Check therefore requires
//     every line that starts with `--B` to be exactly `--B` CRLF (or the
//     closing line), which makes the two parsers' split points identical.
//  3. Content-Transfer-Encoding. Go's NextPart decodes quoted-printable (and
//     deletes the header); PHP ignores the header and hands the raw bytes on.
//  4. Long lines. PHP reads part headers and preamble lines through a
//     5120-byte buffer and splits a longer line at the seam: padding can
//     push a hidden Content-Disposition into a header of its own (PHP only).
//  5. No closing delimiter at all (complete bodies only). Go hits EOF inside
//     the last part and drops what it had buffered; PHP keeps the part.
//
// Check reports the first such shape. The Coraza plugin (plugin.go) records
// the result in TX variables, and four deny rules in overrides.conf
// (209646-209649) turn it into a 403, exactly like the rest of the 2096xx
// multipart rules.
//
// TRUNCATION. The edge hands Coraza only the first 16 KB of a large body
// (X-WHP-WAF-Body: partial). Check never judges bytes it cannot see: a line
// is only classified once its terminating LF is inside the window, and a part
// header block only once its blank line is. A body cut anywhere, at any byte,
// therefore never produces a finding from the cut itself (pinned by
// TestTruncationNeverFlagsLegit).
//
// COST. One forward pass: bytes.Index over the body for the delimiter, plus a
// header scan per part start. Header scans stop at the first line Go would
// reject (no colon), and every delimiter line has no colon, so the header
// scans are disjoint and the whole check is linear in the body. It allocates
// only the delimiter pattern and, on a finding, the detail string.
package mpguard

import (
	"bytes"
	"strconv"
)

// Kind identifies which differential shape Check found.
type Kind uint8

const (
	// None: nothing found.
	None Kind = iota
	// AfterClose: non-whitespace bytes after the closing delimiter that Go
	// stops at (rule 209646).
	AfterClose
	// BareLF: a line starting with `--B` that is not exactly `--B` CRLF after
	// a CRLF (or the closing line): preceded or terminated by a bare LF,
	// padded, or followed by other bytes. Every such line is a split point
	// for one parser and not the other (rule 209647).
	BareLF
	// TransferEncoding: a part Content-Transfer-Encoding other than 7bit, 8bit
	// or binary (rule 209648).
	TransferEncoding
	// LongLine: a part header line, or a line before the first delimiter, of
	// MaxLine bytes or more. PHP reads headers and preamble lines through a
	// 5120-byte buffer (FILLUNIT) and splits a longer line at the buffer
	// seam, so a header hidden after padding becomes a header of its own for
	// PHP only (or a preamble line ends in a delimiter only PHP sees).
	// Shares rule 209648 with TransferEncoding (part headers PHP reads
	// differently).
	LongLine
	// Unterminated: a body the edge stamped complete that has no closing
	// delimiter. Go hits EOF inside the last part and drops what it had not
	// yet released (Coraza 3.7 ignores the io.ErrUnexpectedEOF); PHP keeps
	// the part (rule 209649). Found by the random-body PHP parity test.
	Unterminated
)

func (k Kind) String() string {
	switch k {
	case AfterClose:
		return "after-close"
	case BareLF:
		return "bare-lf"
	case TransferEncoding:
		return "transfer-encoding"
	case Unterminated:
		return "unterminated"
	case LongLine:
		return "long-line"
	}
	return "none"
}

// MaxLine bounds part header and preamble lines, well under PHP's 5120-byte
// FILLUNIT (browsers and common clients send part headers far under 1 KB).
const MaxLine = 4096

// Finding is the first differential shape in a body.
type Finding struct {
	Kind   Kind
	Offset int    // byte offset of the offending line in the body
	Detail string // short, log-safe (no body bytes except a sanitised CTE value)
}

// Check scans a multipart body (or the first window of one) for the shapes
// described in the package comment. boundary is the Content-Type boundary
// parameter as Go's mime.ParseMediaType returns it. complete says the edge
// stamped the body complete (X-WHP-WAF-Body: complete); only then is a
// missing closing delimiter a finding.
func Check(body []byte, boundary string, complete bool) Finding {
	if boundary == "" || len(body) == 0 {
		return Finding{}
	}
	dash := make([]byte, 0, 2+len(boundary))
	dash = append(append(dash, '-', '-'), boundary...)

	first := true
	for pos := 0; pos < len(body); {
		k := bytes.Index(body[pos:], dash)
		if k < 0 {
			if first {
				if off := longRun(body); off >= 0 {
					return found(LongLine, off, "line before the first boundary of "+strconv.Itoa(MaxLine)+"+ bytes")
				}
			}
			break
		}
		i := pos + k
		pos = i + 1
		if i > 0 && body[i-1] != '\n' {
			continue // not at the start of a line: neither parser cares
		}
		if first {
			first = false
			if off := longRun(body[:i]); off >= 0 {
				return found(LongLine, off, "line before the first boundary of "+strconv.Itoa(MaxLine)+"+ bytes")
			}
		}
		// Go's delimiter is "\r\n--B" (or "--B" at the very start of the body).
		crlfBefore := i == 0 || (i >= 2 && body[i-2] == '\r')
		rest := body[i+len(dash):]

		if !crlfBefore {
			// PHP ends the previous part's data at ANY "\n--B" and opens a
			// part at a line equal to `--B`; Go (CRLF mode) sees content.
			return found(BareLF, i, "boundary at a line start after a bare LF")
		}
		if len(rest) >= 2 && rest[0] == '-' && rest[1] == '-' {
			// The close Go stops at. Only whitespace may follow (browsers
			// send CRLF, some clients nothing). This also covers
			// "--B--junk": Go stops there with an error, PHP reads on.
			tail := rest[2:]
			for j, c := range tail {
				switch c {
				case ' ', '\t', '\r', '\n':
					continue
				}
				return found(AfterClose, i+len(dash)+2+j, strconv.Itoa(len(tail)-j)+" bytes after the closing boundary")
			}
			if lws := skipLWSP(tail); len(lws) > 0 && lws[0] == '\n' {
				return found(BareLF, i, "closing boundary line ends in a bare LF")
			}
			return Finding{} // Go is done; nothing but whitespace follows
		}
		nl := bytes.IndexByte(rest, '\n')
		if nl < 0 {
			break // the window ends inside this line: cannot judge it
		}
		// The only delimiter line both parsers split identically is exactly
		// "--B" CRLF. Anything else at a line start is a split point for one
		// parser only: "--B" LF (PHP opens a part, Go does not), "--B" LWSP
		// CRLF (Go opens a part, PHP skips it), "--Bxyz" (PHP cuts the field
		// value short there, Go keeps it whole), "--B junk" (Go stops parsing).
		if nl != 1 || rest[0] != '\r' {
			return found(BareLF, i, "boundary line not exactly --boundary CRLF")
		}
		f, end := checkHeaders(body, i+len(dash)+nl+1)
		if f.Kind != None {
			return f
		}
		// An empty part whose delimiter follows the header block's blank line
		// directly ("\r\n\r\n--B"): Go ends the part there, PHP (whose
		// search needs the "\n" the blank line consumed) does not, and the
		// next part's headers and value become this field's value. Browsers
		// and Go's writer send "\r\n\r\n\r\n--B" for an empty value.
		if end >= 0 && bytes.HasPrefix(body[end:], dash) {
			return found(BareLF, end, "boundary directly after a part's header block")
		}
	}
	if complete {
		return found(Unterminated, len(body), "no closing boundary in a complete body")
	}
	return Finding{}
}

// checkHeaders reads one part header block starting at s, the way Go's
// textproto does, and reports a Content-Transfer-Encoding Go would decode
// differently from PHP. It returns nothing when the block is not complete
// inside the window (Go cannot parse it then either) or when Go would reject
// a line (no colon), because Go stops parsing the body there. end is the
// offset just past the block's blank line, or -1 when there was none.
func checkHeaders(body []byte, s int) (f Finding, end int) {
	var (
		val   [64]byte
		n     int
		inCTE bool
		start int
		over  bool
	)
	flush := func() Finding {
		if !inCTE {
			return Finding{}
		}
		inCTE = false
		v := val[:n]
		if !over && (bytes.EqualFold(v, []byte("7bit")) || bytes.EqualFold(v, []byte("8bit")) || bytes.EqualFold(v, []byte("binary"))) {
			return Finding{}
		}
		return found(TransferEncoding, start, "Content-Transfer-Encoding: "+sanitize(v, over))
	}
	appendVal := func(b []byte) {
		b = trimLWSP(b)
		if len(b) == 0 {
			return
		}
		if n > 0 {
			b = append([]byte{' '}, b...)
		}
		if n+len(b) > len(val) {
			over = true
			b = b[:len(val)-n]
		}
		n += copy(val[n:], b)
	}
	for p := s; p < len(body); {
		nl := bytes.IndexByte(body[p:], '\n')
		if nl < 0 {
			if len(body)-p >= MaxLine {
				return found(LongLine, p, "part header line of "+strconv.Itoa(MaxLine)+"+ bytes"), -1
			}
			return Finding{}, -1 // header block cut by the window
		}
		if nl >= MaxLine {
			return found(LongLine, p, "part header line of "+strconv.Itoa(MaxLine)+"+ bytes"), -1
		}
		lineStart := p
		line := body[p : p+nl]
		p += nl + 1
		if len(line) > 0 && line[len(line)-1] == '\r' {
			line = line[:len(line)-1]
		}
		if len(line) == 0 {
			return flush(), p // end of the header block
		}
		if line[0] == ' ' || line[0] == '\t' {
			if inCTE {
				appendVal(line) // obs-fold continuation, joined with one space
			}
			continue
		}
		if f := flush(); f.Kind != None {
			return f, -1
		}
		c := bytes.IndexByte(line, ':')
		if c < 0 {
			return Finding{}, -1 // Go: "malformed MIME header line", parsing stops
		}
		if bytes.EqualFold(trimLWSP(line[:c]), []byte("Content-Transfer-Encoding")) {
			inCTE, n, over, start = true, 0, false, lineStart
			appendVal(line[c+1:])
		}
	}
	return Finding{}, -1
}

// longRun returns the offset of the first run of MaxLine or more bytes without
// an LF in b (complete or not: PHP splits it either way), or -1.
func longRun(b []byte) int {
	start := 0
	for start < len(b) {
		nl := bytes.IndexByte(b[start:], '\n')
		if nl < 0 {
			nl = len(b) - start
		}
		if nl >= MaxLine {
			return start
		}
		start += nl + 1
	}
	return -1
}

func found(k Kind, off int, detail string) Finding {
	return Finding{Kind: k, Offset: off, Detail: detail + " at offset " + strconv.Itoa(off)}
}

func skipLWSP(b []byte) []byte {
	for len(b) > 0 && (b[0] == ' ' || b[0] == '\t') {
		b = b[1:]
	}
	return b
}

func trimLWSP(b []byte) []byte {
	b = skipLWSP(b)
	for len(b) > 0 && (b[len(b)-1] == ' ' || b[len(b)-1] == '\t') {
		b = b[:len(b)-1]
	}
	return b
}

// sanitize renders an attacker-controlled header value for the audit log:
// printable ASCII only, at most 64 bytes.
func sanitize(v []byte, over bool) string {
	out := make([]byte, 0, len(v)+3)
	for _, c := range v {
		if c < 0x20 || c > 0x7e || c == '\'' || c == '"' || c == '\\' {
			c = '?'
		}
		out = append(out, c)
	}
	if over {
		out = append(out, "..."...)
	}
	return string(out)
}
