package wire

import (
	"bufio"
	"context"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"

	"github.com/Virgula0/app-listener/internal/forensics"
)

// Handler serves one decoded request; the daemon routes dataset ops to the collector and the rest
// to the analysis service.
type Handler interface {
	Handle(ctx context.Context, req *Request) (*Response, error)
}

// End closes the forensics phase of a connection.
const End = "END"

// maxHeader bounds a header line ("FORENSICS 33554432", "OK 33554432") before its body is read.
const maxHeader = 64

// maxErrLine bounds an ERR line; WriteError truncates a longer reason to fit.
const maxErrLine = 1024

var (
	// ErrEnd: the client sent END instead of a frame.
	ErrEnd = errors.New("forensics: end of session")
	// ErrFrame: a malformed header or body; the connection must be dropped, not resynced.
	ErrFrame = errors.New("forensics: malformed frame")
)

// RemoteError is an ERR line from the daemon.
type RemoteError struct{ Reason string }

func (e *RemoteError) Error() string { return "daemon refused: " + e.Reason }

// Paths are attacker-named and need not be UTF-8: replace, never fail the frame (a name that
// breaks encoding would hide a finding).
var marshalOpts = json.JoinOptions(jsontext.AllowInvalidUTF8(true), json.Deterministic(true))

// WriteRequest sends "FORENSICS <n>\n" and the JSON body.
func WriteRequest(w io.Writer, req *Request) error {
	return writeFrame(w, Verb, req)
}

// WriteResponse sends "OK <m>\n" and the JSON body.
func WriteResponse(w io.Writer, resp *Response) error {
	return writeFrame(w, "OK", resp)
}

// WriteProgress sends "PROGRESS <k>\n" and the JSON body, before the answer to a request that
// set Progress.
func WriteProgress(w io.Writer, p forensics.Progress) error {
	return writeFrame(w, progressVerb, p)
}

const progressVerb = "PROGRESS"

// WriteError sends "ERR <reason>\n", line breaks flattened, cut to maxErrLine.
func WriteError(w io.Writer, reason string) error {
	reason = strings.NewReplacer("\r", " ", "\n", " ").Replace(reason)
	if limit := maxErrLine - len("ERR "); len(reason) > limit {
		reason = strings.ToValidUTF8(reason[:limit], "")
	}
	_, err := io.WriteString(w, "ERR "+reason+"\n")
	return err
}

// WriteEnd sends END.
func WriteEnd(w io.Writer) error {
	_, err := io.WriteString(w, End+"\n")
	return err
}

func writeFrame(w io.Writer, verb string, v any) error {
	body, err := json.Marshal(v, marshalOpts)
	if err != nil {
		return err
	}
	if len(body) > MaxFrame {
		return fmt.Errorf("%w: %d-byte body exceeds %d", ErrFrame, len(body), MaxFrame)
	}
	buf := make([]byte, 0, len(verb)+12+len(body))
	buf = append(buf, verb...)
	buf = append(buf, ' ')
	buf = strconv.AppendInt(buf, int64(len(body)), 10)
	buf = append(buf, '\n')
	buf = append(buf, body...)
	_, err = w.Write(buf)
	return err
}

// ReadRequest reads one client frame; ErrEnd on END.
func ReadRequest(r *bufio.Reader) (*Request, error) {
	line, err := ReadHeader(r)
	if err != nil {
		return nil, err
	}
	return RequestAfterHeader(r, line)
}

// RequestAfterHeader reads the body of a frame whose header line (newline stripped) the caller
// already consumed; ErrEnd if it was END. Unknown members are refused.
func RequestAfterHeader(r *bufio.Reader, header string) (*Request, error) {
	if header == End {
		return nil, ErrEnd
	}
	n, err := frameLen(header, Verb)
	if err != nil {
		return nil, err
	}
	var req Request
	if err := readBody(r, n, &req, json.RejectUnknownMembers(true)); err != nil {
		return nil, err
	}
	return &req, nil
}

// ReadResponse reads one daemon frame; an ERR line comes back as *RemoteError. A PROGRESS frame
// is malformed here: only ReadResponseProgress, for a request that set Progress, accepts them.
func ReadResponse(r *bufio.Reader) (*Response, error) {
	return readResponse(r, nil)
}

// ReadResponseProgress is ReadResponse that first hands each PROGRESS frame to onProgress.
func ReadResponseProgress(r *bufio.Reader, onProgress func(forensics.Progress)) (*Response, error) {
	if onProgress == nil {
		onProgress = func(forensics.Progress) {}
	}
	return readResponse(r, onProgress)
}

func readResponse(r *bufio.Reader, onProgress func(forensics.Progress)) (*Response, error) {
	line, err := readLine(r, maxErrLine)
	if err != nil {
		return nil, err
	}
	for onProgress != nil && strings.HasPrefix(line, progressVerb+" ") {
		if line, err = readProgress(r, line, onProgress); err != nil {
			return nil, err
		}
	}
	if line == "ERR" {
		return nil, &RemoteError{Reason: "refused"}
	}
	if reason, ok := strings.CutPrefix(line, "ERR "); ok {
		return nil, &RemoteError{Reason: reason}
	}
	if len(line) > maxHeader {
		return nil, fmt.Errorf("%w: header longer than %d bytes", ErrFrame, maxHeader)
	}
	n, err := frameLen(line, "OK")
	if err != nil {
		return nil, err
	}
	var resp Response
	if err := readBody(r, n, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

// readProgress reads the body of the PROGRESS frame header opened, hands it to onProgress and
// returns the next line.
func readProgress(r *bufio.Reader, header string, onProgress func(forensics.Progress)) (string, error) {
	if len(header) > maxHeader {
		return "", fmt.Errorf("%w: header longer than %d bytes", ErrFrame, maxHeader)
	}
	n, err := frameLen(header, progressVerb)
	if err != nil {
		return "", err
	}
	var p forensics.Progress
	if err := readBody(r, n, &p); err != nil {
		return "", err
	}
	onProgress(p)
	return readLine(r, maxErrLine)
}

// ReadHeader reads one header line of at most maxHeader bytes, newline stripped.
func ReadHeader(r *bufio.Reader) (string, error) { return readLine(r, maxHeader) }

func readLine(r *bufio.Reader, limit int) (string, error) {
	var b []byte
	for {
		c, err := r.ReadByte()
		if err != nil {
			if errors.Is(err, io.EOF) && len(b) > 0 {
				return "", fmt.Errorf("%w: truncated header", ErrFrame)
			}
			return "", err
		}
		if c == '\n' {
			return string(b), nil
		}
		if len(b) == limit {
			return "", fmt.Errorf("%w: header longer than %d bytes", ErrFrame, limit)
		}
		b = append(b, c)
	}
}

// frameLen parses "<verb> <n>": n plain decimal (no sign, no leading zero), 1..MaxFrame.
func frameLen(header, verb string) (int, error) {
	digits, ok := strings.CutPrefix(header, verb+" ")
	if !ok || digits == "" || len(digits) > 9 || digits[0] == '0' {
		return 0, fmt.Errorf("%w: bad header %q", ErrFrame, header)
	}
	for i := range len(digits) {
		if digits[i] < '0' || digits[i] > '9' {
			return 0, fmt.Errorf("%w: bad header %q", ErrFrame, header)
		}
	}
	n, err := strconv.Atoi(digits)
	if err != nil || n > MaxFrame {
		return 0, fmt.Errorf("%w: frame length %s exceeds %d", ErrFrame, digits, MaxFrame)
	}
	return n, nil
}

func readBody(r *bufio.Reader, n int, v any, opts ...json.Options) error {
	body := make([]byte, n)
	if _, err := io.ReadFull(r, body); err != nil {
		return fmt.Errorf("%w: truncated body: %w", ErrFrame, err)
	}
	opts = append(opts, jsontext.AllowInvalidUTF8(true))
	if err := json.Unmarshal(body, v, opts...); err != nil {
		return fmt.Errorf("%w: %w", ErrFrame, err)
	}
	return nil
}
