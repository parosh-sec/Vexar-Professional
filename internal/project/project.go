// Package project persists and restores a working session — captured flows,
// match-and-replace rules, scanner findings and scope — as a single JSON file
// so an assessment can be saved and reopened later.
package project

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/vexar/vexar/internal/history"
	"github.com/vexar/vexar/internal/oast"
	"github.com/vexar/vexar/internal/organizer"
	"github.com/vexar/vexar/internal/proxy"
	"github.com/vexar/vexar/internal/rules"
	"github.com/vexar/vexar/internal/scanner"
	"github.com/vexar/vexar/internal/scope"
	"github.com/vexar/vexar/internal/session"
	"github.com/vexar/vexar/internal/tamper"
)

// ProjectVersion is stamped into every new file by Save.
const ProjectVersion = "2"

// maxProjectBytes caps how much of a project file is read before
// parsing and how much Save will write, so a runaway session cannot create a
// file that this application can no longer open.
const maxProjectBytes int64 = 512 << 20

// versionRe accepts the 0.x/1.x/2.x lineage VEXAR writes (empty for very old
// files, "1.0", app versions like "0.3.1", "2.0.0", "2" for new files). A newer major
// ("3", "10.0") fails loudly so a foreign or future format never loads
// half-wrong.
var versionRe = regexp.MustCompile(`^(0|1|2)(\.[0-9]+)*$`)

// File is the on-disk project structure. Byte fields (raw messages, bodies)
// marshal as base64 strings via encoding/json, so the file is plain JSON.
type File struct {
	Version          string                 `json:"version"`
	SavedAt          time.Time              `json:"savedAt"`
	Flows            []FlowDTO              `json:"flows"`
	Rules            []rules.Rule           `json:"rules"`
	Findings         []scanner.Finding      `json:"findings"`
	Repeater         []RepeaterDTO          `json:"repeater,omitempty"`
	ScopeOn          bool                   `json:"scopeEnabled"`
	ScopeAdvanced    bool                   `json:"scopeAdvanced,omitempty"`
	ScopeHosts       []string               `json:"scopeHosts"`
	ScopeInclude     []scope.Rule           `json:"scopeInclude,omitempty"`
	ScopeExclude     []scope.Rule           `json:"scopeExclude,omitempty"`
	Organizer        []organizer.Item       `json:"organizer,omitempty"`
	InterceptRules   []proxy.InterceptRule  `json:"interceptRules,omitempty"`
	CustomScanRules  []scanner.CustomRule   `json:"customScanRules,omitempty"`
	BambdaRules      []history.BambdaRule   `json:"bambdaRules,omitempty"`
	TamperLibrary    []tamper.ScriptItem    `json:"tamperLibrary,omitempty"`
	TamperScript     string                 `json:"tamperScript,omitempty"`
	TamperEnabled    bool                   `json:"tamperEnabled,omitempty"`
	SessionRules     []session.Rule         `json:"sessionRules,omitempty"`
	Cookies          []session.StoredCookie `json:"cookies,omitempty"`
	CookieJarEnabled bool                   `json:"cookieJarEnabled,omitempty"`
	OASTPayloads     []oast.PayloadRecord   `json:"oastPayloads,omitempty"`
	WSSessions       []WSSessionDTO         `json:"wsSessions,omitempty"`
}

// WSFrameDTO stores a captured WebSocket frame for project save/load.
type WSFrameDTO struct {
	Direction  string    `json:"direction"`
	Opcode     string    `json:"opcode"`
	Final      bool      `json:"final"`
	Masked     bool      `json:"masked"`
	Length     int       `json:"length"`
	Text       string    `json:"text"`
	IsText     bool      `json:"isText"`
	DataBase64 string    `json:"dataBase64,omitempty"`
	Truncated  bool      `json:"truncated,omitempty"`
	At         time.Time `json:"at"`
}

// WSSessionDTO stores a WebSocket session for project save/load.
type WSSessionDTO struct {
	ID       int64        `json:"id"`
	Host     string       `json:"host"`
	URL      string       `json:"url"`
	Open     bool         `json:"open"`
	OpenedAt time.Time    `json:"openedAt"`
	ClosedAt time.Time    `json:"closedAt,omitzero"`
	Frames   []WSFrameDTO `json:"frames,omitempty"`
}

// RepeaterDTO stores an editable tab and its previous sends in a project.
type RepeaterDTO struct {
	ID              int64     `json:"id"`
	Name            string    `json:"name"`
	Scheme          string    `json:"scheme"`
	Host            string    `json:"host"`
	Raw             []byte    `json:"raw"`
	Group           string    `json:"group,omitempty"`
	Notes           string    `json:"notes,omitempty"`
	Protocol        string    `json:"protocol,omitempty"`
	FollowRedirects bool      `json:"followRedirects,omitempty"`
	RedirectPolicy  string    `json:"redirectPolicy,omitempty"`
	MaxRedirects    int       `json:"maxRedirects,omitempty"`
	PreserveCL      bool      `json:"preserveCL,omitempty"`
	History         []FlowDTO `json:"history,omitempty"`
}

// FlowDTO is a fully serialisable projection of a proxy.Flow (whose raw/body
// fields are excluded from its own JSON encoding).
type FlowDTO struct {
	ID          int64       `json:"id"`
	Scheme      string      `json:"scheme"`
	Method      string      `json:"method"`
	Host        string      `json:"host"`
	Path        string      `json:"path"`
	URL         string      `json:"url"`
	Proto       string      `json:"proto,omitempty"`
	StatusCode  int         `json:"statusCode"`
	DurationMs  int64       `json:"durationMs"`
	Listener    string      `json:"listener,omitempty"`
	Edited      bool        `json:"edited,omitempty"`
	Error       string      `json:"error,omitempty"`
	Started     time.Time   `json:"started"`
	Comment     string      `json:"comment,omitempty"`
	Highlight   string      `json:"highlight,omitempty"`
	ReqHeaders  http.Header `json:"reqHeaders"`
	RespHeaders http.Header `json:"respHeaders"`
	ReqRaw      []byte      `json:"reqRaw"`
	ReqBody     []byte      `json:"reqBody,omitempty"`
	RespRaw     []byte      `json:"respRaw"`
	RespBody    []byte      `json:"respBody,omitempty"`
	// ReqTruncated/RespTruncated mirror proxy.Message.Truncated: the stored
	// snapshot was capped, not the forwarded message.
	ReqTruncated  bool `json:"reqTruncated,omitempty"`
	RespTruncated bool `json:"respTruncated,omitempty"`
}

// FromFlow projects a live flow into a serialisable DTO. A body that is
// already a suffix of Raw is stored once, as raw, and rebuilt by ToFlow; this
// roughly halves the size of a saved session without changing what loads.
func FromFlow(f *proxy.Flow) FlowDTO {
	reqRaw, reqBody := dedupeBody(f.Request.Raw, f.Request.Body)
	respRaw, respBody := dedupeBody(f.Response.Raw, f.Response.Body)
	proto := f.Proto
	if proto == "" {
		proto = f.Response.Proto
	}
	return FlowDTO{
		ID: f.ID, Scheme: f.Scheme, Method: f.Method, Host: f.Host,
		Path: f.Path, URL: f.URL, Proto: proto, StatusCode: f.StatusCode,
		DurationMs: f.Duration, Error: f.Error, Started: f.Started,
		Listener: f.Listener, Edited: f.Edited,
		Comment: f.Comment, Highlight: f.Highlight,
		ReqHeaders: f.Request.Headers, RespHeaders: f.Response.Headers,
		ReqRaw: reqRaw, ReqBody: reqBody,
		RespRaw: respRaw, RespBody: respBody,
		ReqTruncated: f.Request.Truncated, RespTruncated: f.Response.Truncated,
	}
}

// dedupeBody returns body as nil when raw already ends with exactly that
// body, so the file stores the payload once.
func dedupeBody(raw, body []byte) ([]byte, []byte) {
	if len(raw) == 0 || len(body) == 0 {
		return raw, body
	}
	if got, ok := splitBody(raw); ok && bytes.Equal(got, body) {
		return raw, nil
	}
	return raw, body
}

// splitBody returns the payload after the first blank line of a raw HTTP
// message. ok is false when raw has no header terminator.
func splitBody(raw []byte) ([]byte, bool) {
	_, after, ok := bytes.Cut(raw, []byte("\r\n\r\n"))
	if !ok {
		return nil, false
	}
	return after, true
}

// joinBody restores a body omitted by dedupeBody.
func joinBody(raw, body []byte) []byte {
	if body != nil || len(raw) == 0 {
		return body
	}
	if got, ok := splitBody(raw); ok {
		return got
	}
	return body
}

// ToFlow rebuilds a flow suitable for display from a DTO.
func (d FlowDTO) ToFlow() *proxy.Flow {
	reqH := d.ReqHeaders
	if reqH == nil {
		reqH = http.Header{}
	}
	respH := d.RespHeaders
	if respH == nil {
		respH = http.Header{}
	}
	reqBody := joinBody(d.ReqRaw, d.ReqBody)
	respBody := joinBody(d.RespRaw, d.RespBody)
	return &proxy.Flow{
		ID: d.ID, Scheme: d.Scheme, Method: d.Method, Host: d.Host,
		Path: d.Path, URL: d.URL, Proto: d.Proto, StatusCode: d.StatusCode,
		Duration: d.DurationMs, Error: d.Error, Started: d.Started,
		Listener: d.Listener, Edited: d.Edited,
		Comment: d.Comment, Highlight: d.Highlight,
		Request: proxy.Message{
			Raw: d.ReqRaw, Headers: reqH, Body: reqBody,
			ContentLength: int64(len(reqBody)),
			Truncated:     d.ReqTruncated,
		},
		Response: proxy.Message{
			Raw: d.RespRaw, Headers: respH, Body: respBody,
			ContentLength: int64(len(respBody)),
			Truncated:     d.RespTruncated,
			Proto:         d.Proto,
		},
	}
}

// Flows rebuilds every stored flow.
func (f File) FlowList() []*proxy.Flow {
	out := make([]*proxy.Flow, 0, len(f.Flows))
	for _, d := range f.Flows {
		out = append(out, d.ToFlow())
	}
	return out
}

// Save writes f to path as JSON. The file is capped at
// maxProjectBytes and replaced atomically, so a crash mid-write cannot leave
// a half-written session behind.
func Save(path string, f File) error {
	return saveTo(path, f, maxProjectBytes)
}

// saveTo is Save with an explicit cap, so tests can exercise the rejection
// path without allocating a project larger than maxProjectBytes. Paths ending
// in ".gz" or ".vexar" are written gzip-compressed for fast compact saves.
func saveTo(path string, f File, limit int64) error {
	f.SavedAt = time.Now()
	if f.Version == "" {
		f.Version = ProjectVersion
	}
	return writeAtomic(path, func(out io.Writer) error {
		var zw *gzip.Writer
		if strings.HasSuffix(strings.ToLower(path), ".gz") || strings.HasSuffix(strings.ToLower(path), ".vexar") {
			zw, _ = gzip.NewWriterLevel(out, gzip.BestSpeed)
			out = zw
		}
		buffer := bufio.NewWriter(out)
		if err := encodeProject(&limitedOutput{out: buffer, limit: limit}, f); err != nil {
			return err
		}
		if err := buffer.Flush(); err != nil {
			return err
		}
		if zw != nil {
			return zw.Close()
		}
		return nil
	})
}

// Limit the uncompressed document as it is encoded. Do not allocate a
// second copy of every encoded message before discovering the size limit.
type limitedOutput struct {
	out          io.Writer
	total, limit int64
}

func (w *limitedOutput) Write(p []byte) (int, error) {
	if int64(len(p)) > w.limit-w.total {
		return 0, fmt.Errorf("project: session exceeds %d bytes. Save as SQLite or reduce history", w.limit)
	}
	n, err := w.out.Write(p)
	w.total += int64(n)
	return n, err
}

func encodeProject(w io.Writer, f File) error {
	// Shadow the embedded flows field so metadata is encoded independently.
	meta, err := json.MarshalIndent(struct {
		*File
		Flows []FlowDTO `json:"flows,omitempty"`
	}{File: &f}, "", "  ")
	if err != nil {
		return err
	}
	if _, err = w.Write(bytes.TrimSpace(meta[:len(meta)-1])); err != nil {
		return err
	}
	if _, err = io.WriteString(w, ",\n  \"flows\": ["); err != nil {
		return err
	}
	for i := range f.Flows {
		separator := "\n    "
		if i > 0 {
			separator = "," + separator
		}
		if _, err = io.WriteString(w, separator); err != nil {
			return err
		}
		row, err := json.MarshalIndent(&f.Flows[i], "    ", "  ")
		if err != nil {
			return err
		}
		if _, err = w.Write(row); err != nil {
			return err
		}
	}
	if len(f.Flows) != 0 {
		if _, err = io.WriteString(w, "\n  "); err != nil {
			return err
		}
	}
	_, err = io.WriteString(w, "]\n}")
	return err
}

// writeAtomic writes beside the destination and replaces it only on success.
func writeAtomic(path string, write func(io.Writer) error) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".vexar-save-*.tmp")
	if err != nil {
		return fmt.Errorf("project: write %s: %w", path, err)
	}
	name := tmp.Name()
	defer func() {
		_ = tmp.Close()
		_ = os.Remove(name) // no-op after a successful rename
	}()
	if err := write(tmp); err != nil {
		return fmt.Errorf("project: write %s: %w", path, err)
	}
	if err := tmp.Sync(); err != nil {
		return fmt.Errorf("project: write %s: %w", path, err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("project: write %s: %w", path, err)
	}
	if err := os.Chmod(name, 0o600); err != nil {
		return fmt.Errorf("project: write %s: %w", path, err)
	}
	if err := os.Rename(name, path); err != nil {
		return fmt.Errorf("project: write %s: %w", path, err)
	}
	return nil
}

// Older files may have no version. A flows field distinguishes an empty
// project from an unrelated JSON object. Save can encode a nil list as null.
type projectFlows struct {
	present bool
	rows    []FlowDTO
}

func (v *projectFlows) UnmarshalJSON(data []byte) error {
	v.present = true
	return json.Unmarshal(data, &v.rows)
}

func (f File) ValidateVersion() error {
	if f.Version != "" && !versionRe.MatchString(f.Version) {
		return fmt.Errorf("project: unsupported version %q", f.Version)
	}
	return nil
}

// Load reads and parses a project file from path. Files larger than
// maxProjectBytes are rejected instead of partially parsed.
func Load(path string) (File, error) {
	var f File
	info, err := os.Stat(path)
	if err != nil {
		return f, fmt.Errorf("project: read %s: %w", path, err)
	}
	if info.Size() > maxProjectBytes {
		return f, fmt.Errorf("project: %s is %d bytes, exceeds %d", path, info.Size(), maxProjectBytes)
	}
	fh, err := os.Open(path)
	if err != nil {
		return f, fmt.Errorf("project: read %s: %w", path, err)
	}
	defer fh.Close()
	var magic [2]byte
	n, _ := io.ReadFull(fh, magic[:])
	if _, err := fh.Seek(0, io.SeekStart); err != nil {
		return f, fmt.Errorf("project: read %s: %w", path, err)
	}
	var src io.Reader = fh
	if n == 2 && magic[0] == 0x1f && magic[1] == 0x8b {
		gz, err := gzip.NewReader(fh)
		if err != nil {
			return f, fmt.Errorf("project: open gzip %s: %w", path, err)
		}
		defer gz.Close()
		src = gz
	}
	counting := &countReader{r: io.LimitReader(src, maxProjectBytes+1)}
	dec := json.NewDecoder(counting)
	envelope := struct {
		*File
		Flows projectFlows `json:"flows"`
	}{File: &f}
	if err := dec.Decode(&envelope); err != nil {
		return f, fmt.Errorf("project: parse %s: %w", path, err)
	}
	if !envelope.Flows.present || (envelope.Flows.rows == nil && f.SavedAt.IsZero() && f.Version == "") {
		return File{}, fmt.Errorf("project: missing project history")
	}
	f.Flows = envelope.Flows.rows
	if _, err := dec.Token(); err != io.EOF {
		return File{}, fmt.Errorf("project: invalid trailing content or incomplete archive")
	}
	if counting.n > maxProjectBytes {
		return f, fmt.Errorf("project: %s exceeds %d bytes", path, maxProjectBytes)
	}
	return f, f.ValidateVersion()
}

// countReader counts the bytes read through it.
type countReader struct {
	r io.Reader
	n int64
}

func (c *countReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	return n, err
}
