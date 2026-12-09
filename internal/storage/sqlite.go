// Package storage provides an embedded, crash-safe SQLite (WAL + FTS5)
// workspace engine for VEXAR flows, compressed payloads, full-text search,
// Intruder results, and legacy .vexar.gz project migration.
package storage

import (
	"bytes"
	"compress/gzip"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/vexar/vexar/internal/project"
	"github.com/vexar/vexar/internal/proxy"
	_ "modernc.org/sqlite"
)

const (
	SchemaVersion    = 1
	MinFreeDiskBytes = 256 << 20 // 256 MiB safety floor for database writes & migration
	MaxWALBytes      = 64 << 20  // 64 MiB auto-checkpoint trigger
)

const maxFTSTextBytes = 512 << 10

type flushReq struct {
	errCh chan error
}

// IntruderResultRow mirrors a lightweight Intruder summary persisted in SQLite.
type IntruderResultRow struct {
	RunID        int64    `json:"runId"`
	Idx          int      `json:"index"`
	Payloads     []string `json:"payloads"`
	SentPayloads []string `json:"sentPayloads,omitempty"`
	StatusCode   int      `json:"statusCode"`
	Length       int      `json:"length"`
	DurationMs   int64    `json:"durationMs"`
	Matched      bool     `json:"matched"`
	Extracted    string   `json:"extracted,omitempty"`
	ExtractedM   []string `json:"extractedValues,omitempty"`
	SignalsJSON  string   `json:"signalsJson,omitempty"`
	Confidence   string   `json:"confidence,omitempty"`
	Confirmed    bool     `json:"confirmed,omitempty"`
	Error        string   `json:"error,omitempty"`
}

// DB manages one SQLite WAL workspace file.
type DB struct {
	path string
	sql  *sql.DB

	mu         sync.Mutex
	closed     bool
	inflight   sync.WaitGroup
	ftsReady   bool
	lastErr    error
	onWriteErr func(error)

	writeCh chan *proxy.Flow
	flushCh chan flushReq
	doneCh  chan struct{}
}

// Open opens or creates a SQLite WAL workspace at path. If an existing file fails
// PRAGMA quick_check, it is quarantined aside as <path>.corrupt-<ts> and an error returned.
func Open(path string) (*DB, error) {
	if strings.TrimSpace(path) == "" {
		return nil, errors.New("storage: empty sqlite path")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, fmt.Errorf("storage: mkdir: %w", err)
	}
	if err := checkDiskSpace(path, MinFreeDiskBytes); err != nil {
		return nil, err
	}
	// Clean up any aborted migration leftovers beside the workspace.
	if matches, err := filepath.Glob(path + ".migrating*"); err == nil {
		for _, m := range matches {
			_ = os.Remove(m)
		}
	}
	if _, err := os.Stat(path); os.IsNotExist(err) {
		if f, createErr := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600); createErr == nil {
			_ = f.Close()
		}
	}

	sqldb, err := sql.Open("sqlite", path)
	if err != nil {
		return nil, fmt.Errorf("storage: open sqlite: %w", err)
	}
	sqldb.SetMaxOpenConns(1)
	sqldb.SetMaxIdleConns(1)

	for _, pragma := range []string{
		"PRAGMA busy_timeout = 5000;",
		"PRAGMA journal_mode = WAL;",
		"PRAGMA synchronous = NORMAL;",
		"PRAGMA temp_store = MEMORY;",
		"PRAGMA foreign_keys = ON;",
		"PRAGMA mmap_size = 134217728;",
	} {
		if _, err := sqldb.Exec(pragma); err != nil {
			_ = sqldb.Close()
			if isSQLiteBusyErr(err) {
				return nil, fmt.Errorf("storage: database busy/locked (%s): %w", path, err)
			}
			if isSQLiteCorruptionErr(err) {
				if corruptPath := quarantineIfFileExists(path); corruptPath != "" {
					return nil, fmt.Errorf("storage: %s: %w (quarantined to %s)", pragma, err, corruptPath)
				}
			}
			return nil, fmt.Errorf("storage: %s: %w", pragma, err)
		}
	}

	var check string
	if err := sqldb.QueryRow("PRAGMA quick_check(1);").Scan(&check); err != nil || check != "ok" {
		_ = sqldb.Close()
		if isSQLiteBusyErr(err) {
			return nil, fmt.Errorf("storage: database busy/locked during integrity check (%s): %w", path, err)
		}
		if err == nil || isSQLiteCorruptionErr(err) {
			corruptPath := quarantineIfFileExists(path)
			return nil, fmt.Errorf("storage: database failed integrity check (%v, %q); quarantined to %s", err, check, corruptPath)
		}
		return nil, fmt.Errorf("storage: quick_check failed: %w", err)
	}

	d := &DB{
		path:    path,
		sql:     sqldb,
		writeCh: make(chan *proxy.Flow, 512),
		flushCh: make(chan flushReq, 16),
		doneCh:  make(chan struct{}),
	}
	if err := d.initSchema(); err != nil {
		_ = sqldb.Close()
		return nil, err
	}
	enforcePrivateDBPerms(path)
	go d.writerLoop()
	return d, nil
}

func (d *DB) initSchema() error {
	baseDDL := `
CREATE TABLE IF NOT EXISTS meta (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS flows (
  id INTEGER PRIMARY KEY,
  started_ns INTEGER NOT NULL,
  scheme TEXT NOT NULL,
  method TEXT NOT NULL,
  host TEXT NOT NULL,
  path TEXT NOT NULL,
  url TEXT NOT NULL,
  status_code INTEGER NOT NULL,
  duration_ms INTEGER NOT NULL,
  req_len INTEGER NOT NULL,
  resp_len INTEGER NOT NULL,
  mime TEXT NOT NULL,
  listener TEXT NOT NULL DEFAULT '',
  has_params INTEGER NOT NULL DEFAULT 0,
  edited INTEGER NOT NULL DEFAULT 0,
  comment TEXT NOT NULL DEFAULT '',
  highlight TEXT NOT NULL DEFAULT '',
  error TEXT NOT NULL DEFAULT '',
  req_truncated INTEGER NOT NULL DEFAULT 0,
  resp_truncated INTEGER NOT NULL DEFAULT 0,
  fts_truncated INTEGER NOT NULL DEFAULT 0,
  proto TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_flows_host_status ON flows(host, status_code, id DESC);
CREATE INDEX IF NOT EXISTS idx_flows_method_id ON flows(method, id DESC);
CREATE TABLE IF NOT EXISTS flow_payloads (
  flow_id INTEGER PRIMARY KEY REFERENCES flows(id) ON DELETE CASCADE,
  codec TEXT NOT NULL,
  req_headers BLOB NOT NULL,
  resp_headers BLOB NOT NULL,
  req_raw BLOB NOT NULL,
  req_body BLOB,
  resp_raw BLOB NOT NULL,
  resp_body BLOB
);
CREATE TABLE IF NOT EXISTS intruder_results (
  run_id INTEGER NOT NULL,
  idx INTEGER NOT NULL,
  payloads_json TEXT NOT NULL,
  status_code INTEGER NOT NULL,
  length INTEGER NOT NULL,
  duration_ms INTEGER NOT NULL,
  matched INTEGER NOT NULL DEFAULT 0,
  extracted TEXT NOT NULL DEFAULT '',
  extracted_json TEXT NOT NULL DEFAULT '[]',
  signals_json TEXT NOT NULL DEFAULT '[]',
  confidence TEXT NOT NULL DEFAULT '',
  confirmed INTEGER NOT NULL DEFAULT 0,
  sent_payloads_json TEXT NOT NULL DEFAULT '[]',
  error TEXT NOT NULL DEFAULT '',
  PRIMARY KEY (run_id, idx)
);
CREATE INDEX IF NOT EXISTS idx_intruder_run_status ON intruder_results(run_id, status_code, length);
CREATE TABLE IF NOT EXISTS workspace_blobs (
  name TEXT PRIMARY KEY,
  data BLOB NOT NULL,
  updated_at INTEGER NOT NULL
);
`
	if _, err := d.sql.Exec(baseDDL); err != nil {
		return fmt.Errorf("storage: init schema: %w", err)
	}
	// Migrate older workspaces cleanly (ignore error when column already exists).
	_, _ = d.sql.Exec(`ALTER TABLE flows ADD COLUMN fts_truncated INTEGER NOT NULL DEFAULT 0;`)
	_, _ = d.sql.Exec(`ALTER TABLE flows ADD COLUMN proto TEXT NOT NULL DEFAULT '';`)
	_, _ = d.sql.Exec(`ALTER TABLE intruder_results ADD COLUMN signals_json TEXT NOT NULL DEFAULT '[]';`)
	_, _ = d.sql.Exec(`ALTER TABLE intruder_results ADD COLUMN confidence TEXT NOT NULL DEFAULT '';`)
	_, _ = d.sql.Exec(`ALTER TABLE intruder_results ADD COLUMN confirmed INTEGER NOT NULL DEFAULT 0;`)
	_, _ = d.sql.Exec(`ALTER TABLE intruder_results ADD COLUMN sent_payloads_json TEXT NOT NULL DEFAULT '[]';`)
	if _, err := d.sql.Exec(fmt.Sprintf("PRAGMA user_version = %d;", SchemaVersion)); err != nil {
		return fmt.Errorf("storage: set user_version: %w", err)
	}
	// Enable FTS5 trigram search (fallback cleanly to standard FTS5 if trigram unavailable).
	if _, err := d.sql.Exec(`CREATE VIRTUAL TABLE IF NOT EXISTS flows_fts USING fts5(url, req_text, resp_text, comment, tokenize='trigram');`); err == nil {
		d.ftsReady = true
	} else if _, err2 := d.sql.Exec(`CREATE VIRTUAL TABLE IF NOT EXISTS flows_fts USING fts5(url, req_text, resp_text, comment);`); err2 == nil {
		d.ftsReady = true
	}
	return nil
}

// SetOnWriteError registers a callback invoked when background WAL persistence fails.
func (d *DB) SetOnWriteError(fn func(error)) {
	if d == nil {
		return
	}
	d.mu.Lock()
	d.onWriteErr = fn
	d.mu.Unlock()
}

// LastWriteError returns the most recent unrecovered persistence error.
func (d *DB) LastWriteError() error {
	if d == nil {
		return nil
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.lastErr
}

func (d *DB) recordWriteErr(err error) {
	d.mu.Lock()
	d.lastErr = err
	cb := d.onWriteErr
	d.mu.Unlock()
	if err != nil && cb != nil {
		cb(err)
	}
}

func (d *DB) writerLoop() {
	defer close(d.doneCh)
	ticker := time.NewTicker(150 * time.Millisecond)
	defer ticker.Stop()

	const maxRetainedFailed = 4096
	const maxPoisonRetries = 5
	var failedPending []*proxy.Flow
	failCounts := make(map[int64]int)
	batch := make([]*proxy.Flow, 0, 64)
	flushBatch := func() error {
		if len(failedPending) == 0 && len(batch) == 0 {
			return d.LastWriteError()
		}
		combined := make([]*proxy.Flow, 0, len(failedPending)+len(batch))
		combined = append(combined, failedPending...)
		combined = append(combined, batch...)
		batch = batch[:0]
		if err := d.insertFlowsBatch(combined); err != nil {
			// Isolate single-flow failures when batching multiple flows so one bad row
			// never blocks healthy traffic from flushing to WAL.
			if !isSQLiteBusyErr(err) {
				var stillFailed []*proxy.Flow
				var lastErr error
				for _, item := range combined {
					if len(combined) > 1 {
						if itemErr := d.insertFlowsBatch([]*proxy.Flow{item}); itemErr != nil {
							lastErr = itemErr
							failCounts[item.ID]++
							if failCounts[item.ID] < maxPoisonRetries {
								stillFailed = append(stillFailed, item)
							} else {
								delete(failCounts, item.ID)
							}
						} else {
							delete(failCounts, item.ID)
						}
					} else {
						lastErr = err
						failCounts[item.ID]++
						if failCounts[item.ID] < maxPoisonRetries {
							stillFailed = append(stillFailed, item)
						} else {
							delete(failCounts, item.ID)
						}
					}
				}
				if len(stillFailed) > maxRetainedFailed {
					stillFailed = stillFailed[len(stillFailed)-maxRetainedFailed:]
				}
				failedPending = stillFailed
				d.recordWriteErr(lastErr)
				return lastErr
			}
			if len(combined) > maxRetainedFailed {
				combined = combined[len(combined)-maxRetainedFailed:]
			}
			failedPending = combined
			d.recordWriteErr(err)
			return err
		}
		failedPending = nil
		clear(failCounts)
		d.recordWriteErr(nil)
		_, _ = d.CheckpointWALIfOver(MaxWALBytes)
		return nil
	}

	for {
		select {
		case f, ok := <-d.writeCh:
			if !ok {
				_ = flushBatch()
				return
			}
			if f != nil {
				batch = append(batch, f)
				if len(batch) >= 64 {
					_ = flushBatch()
				}
			}
		case req := <-d.flushCh:
			// Drain any already-queued flows first.
		drainLoop:
			for {
				select {
				case f, ok := <-d.writeCh:
					if !ok {
						req.errCh <- flushBatch()
						return
					}
					if f != nil {
						batch = append(batch, f)
					}
				default:
					break drainLoop
				}
			}
			req.errCh <- flushBatch()
		case <-ticker.C:
			_ = flushBatch()
		}
	}
}

// EnqueueFlow schedules a flow snapshot for batched WAL persistence.
func (d *DB) EnqueueFlow(f *proxy.Flow) {
	if d == nil || f == nil {
		return
	}
	d.mu.Lock()
	if d.closed {
		d.mu.Unlock()
		return
	}
	d.inflight.Add(1)
	d.mu.Unlock()
	defer d.inflight.Done()

	select {
	case d.writeCh <- f:
	default:
		// Channel saturated under extreme burst: persist directly cleanly after flushing.
		_ = d.Flush()
		if err := d.insertFlowsBatch([]*proxy.Flow{f}); err != nil {
			d.recordWriteErr(err)
		}
	}
}

// Flush waits until all previously enqueued flows are committed to SQLite WAL, returning any write error.
func (d *DB) Flush() error {
	if d == nil {
		return nil
	}
	d.mu.Lock()
	closed := d.closed
	d.mu.Unlock()
	if closed {
		<-d.doneCh
		return d.LastWriteError()
	}
	req := flushReq{errCh: make(chan error, 1)}
	select {
	case d.flushCh <- req:
		select {
		case err := <-req.errCh:
			return err
		case <-d.doneCh:
			return d.LastWriteError()
		}
	case <-d.doneCh:
		return d.LastWriteError()
	}
}

// Checkpoint flushes queued flows and checkpoints the WAL cleanly into the main database file.
func (d *DB) Checkpoint() error {
	if d == nil {
		return nil
	}
	if err := d.Flush(); err != nil {
		return err
	}
	_, err := d.sql.Exec("PRAGMA wal_checkpoint(TRUNCATE);")
	enforcePrivateDBPerms(d.path)
	return err
}

// Close flushes pending writes, checkpoints WAL cleanly, and closes SQLite.
func (d *DB) Close() error {
	if d == nil {
		return nil
	}
	d.mu.Lock()
	if d.closed {
		d.mu.Unlock()
		<-d.doneCh
		return nil
	}
	d.closed = true
	d.mu.Unlock()

	d.inflight.Wait()
	close(d.writeCh)

	<-d.doneCh
	_, _ = d.sql.Exec("PRAGMA wal_checkpoint(TRUNCATE);")
	err := d.sql.Close()
	enforcePrivateDBPerms(d.path)
	return err
}

func (d *DB) insertFlowsBatch(flows []*proxy.Flow) error {
	if len(flows) == 0 {
		return nil
	}
	tx, err := d.sql.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	stmtFlow, err := tx.Prepare(`INSERT OR REPLACE INTO flows
		(id, started_ns, scheme, method, host, path, url, status_code, duration_ms, req_len, resp_len, mime, listener, has_params, edited, comment, highlight, error, req_truncated, resp_truncated, fts_truncated, proto)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`)
	if err != nil {
		return err
	}
	defer stmtFlow.Close()

	stmtPayload, err := tx.Prepare(`INSERT OR REPLACE INTO flow_payloads
		(flow_id, codec, req_headers, resp_headers, req_raw, req_body, resp_raw, resp_body)
		VALUES (?, 'gzip', ?, ?, ?, ?, ?, ?)`)
	if err != nil {
		return err
	}
	defer stmtPayload.Close()

	var stmtFTS *sql.Stmt
	if d.ftsReady {
		stmtFTS, _ = tx.Prepare(`INSERT OR REPLACE INTO flows_fts(rowid, url, req_text, resp_text, comment) VALUES (?, ?, ?, ?, ?)`)
		if stmtFTS != nil {
			defer stmtFTS.Close()
		}
	}

	for _, f := range flows {
		if f == nil {
			continue
		}
		dto := project.FromFlow(f)
		reqHdrJSON, _ := json.Marshal(f.Request.Headers)
		respHdrJSON, _ := json.Marshal(f.Response.Headers)

		respHead := ""
		if idx := bytes.Index(f.Response.Raw, []byte("\r\n\r\n")); idx > 0 {
			respHead = string(f.Response.Raw[:idx]) + "\r\n"
		}
		fullRespText := respHead + string(f.Response.DecodedBody())
		ftsTrunc := len(f.Request.Raw) > maxFTSTextBytes || len(fullRespText) > maxFTSTextBytes

		if _, err := stmtFlow.Exec(
			f.ID, f.Started.UnixNano(), f.Scheme, f.Method, f.Host, f.Path, f.URL,
			f.StatusCode, f.Duration, len(f.Request.Body), len(f.Response.Body),
			mimeOf(f), f.Listener, boolInt(hasParams(f)), boolInt(f.Edited),
			f.Comment, f.Highlight, f.Error, boolInt(f.Request.Truncated), boolInt(f.Response.Truncated), boolInt(ftsTrunc), dto.Proto,
		); err != nil {
			return err
		}
		if _, err := stmtPayload.Exec(
			f.ID,
			gzipBytes(reqHdrJSON), gzipBytes(respHdrJSON),
			gzipBytes(dto.ReqRaw), gzipBytes(dto.ReqBody),
			gzipBytes(dto.RespRaw), gzipBytes(dto.RespBody),
		); err != nil {
			return err
		}
		if stmtFTS != nil {
			reqT := clipText(string(f.Request.Raw), maxFTSTextBytes)
			respT := clipText(fullRespText, maxFTSTextBytes)
			ftsMeta := strings.TrimSpace(f.Method+" "+f.Host+" "+f.Path) + "\n" + f.URL
			_, _ = stmtFTS.Exec(f.ID, ftsMeta, reqT, respT, f.Comment)
		}
	}
	return tx.Commit()
}

// Path returns the workspace database file path.
func (d *DB) Path() string {
	if d == nil {
		return ""
	}
	return d.path
}

// CheckpointWALIfOver checkpoints and truncates the SQLite WAL file when its byte size
// exceeds thresholdBytes, preventing unbounded WAL growth during sustained capture.
func (d *DB) CheckpointWALIfOver(thresholdBytes int64) (bool, error) {
	if d == nil || thresholdBytes < 0 {
		return false, nil
	}
	info, err := os.Stat(d.path + "-wal")
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, err
	}
	if info.Size() <= thresholdBytes {
		return false, nil
	}
	if _, err := d.sql.Exec("PRAGMA wal_checkpoint(TRUNCATE);"); err != nil {
		return false, fmt.Errorf("storage: wal_checkpoint: %w", err)
	}
	return true, nil
}

func isSQLiteBusyErr(err error) bool {
	if err == nil {
		return false
	}
	low := strings.ToLower(err.Error())
	return strings.Contains(low, "database is locked") ||
		strings.Contains(low, "database table is locked") ||
		strings.Contains(low, "sqlite_busy") ||
		strings.Contains(low, "sqlite_locked")
}

func isSQLiteCorruptionErr(err error) bool {
	if err == nil {
		return false
	}
	low := strings.ToLower(err.Error())
	return strings.Contains(low, "file is not a database") ||
		strings.Contains(low, "database disk image is malformed") ||
		strings.Contains(low, "sqlite_corrupt") ||
		strings.Contains(low, "sqlite_notadb") ||
		strings.Contains(low, "malformed")
}

func quarantineIfFileExists(path string) string {
	if _, err := os.Stat(path); err != nil {
		return ""
	}
	corruptPath := fmt.Sprintf("%s.corrupt-%d", path, time.Now().UnixNano())
	_ = os.Rename(path, corruptPath)
	for _, suffix := range []string{"-wal", "-shm"} {
		_ = os.Remove(path + suffix)
	}
	return corruptPath
}

func enforcePrivateDBPerms(path string) {
	if strings.TrimSpace(path) == "" {
		return
	}
	for _, p := range []string{path, path + "-wal", path + "-shm"} {
		if _, err := os.Stat(p); err == nil {
			_ = os.Chmod(p, 0o600)
		}
	}
}

func checkDiskSpace(path string, minBytes uint64) error {
	if minBytes == 0 {
		return nil
	}
	dir := filepath.Dir(filepath.Clean(path))
	for {
		if st, err := os.Stat(dir); err == nil && st.IsDir() {
			break
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			break
		}
		dir = parent
	}
	avail, err := availableDiskBytes(dir)
	if err != nil {
		return nil
	}
	if avail < minBytes {
		return fmt.Errorf("storage: insufficient free disk space at %s (%d MiB free, need %d MiB)", dir, avail/(1<<20), minBytes/(1<<20))
	}
	return nil
}

// ListFlowSummaries loads lightweight metadata for all persisted flows plus full
// payloads only for the most recent recentFull flows, keeping reopen memory bounded.
func (d *DB) ListFlowSummaries(recentFull int) ([]*proxy.Flow, error) {
	if d == nil {
		return nil, nil
	}
	if err := d.Flush(); err != nil {
		return nil, err
	}
	total, err := d.CountFlows()
	if err != nil {
		return nil, err
	}
	if recentFull < 0 {
		recentFull = 0
	}
	cutoffIdx := max(0, total-recentFull)
	rows, err := d.sql.Query(`SELECT
		f.id, f.started_ns, f.scheme, f.method, f.host, f.path, f.url, f.status_code, f.duration_ms,
		f.req_len, f.resp_len, f.mime, f.listener, f.edited, f.comment, f.highlight, f.error, f.req_truncated, f.resp_truncated, f.proto
		FROM flows f ORDER BY f.id ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]*proxy.Flow, 0, total)
	for rows.Next() {
		var f proxy.Flow
		var startedNs int64
		var reqLen, respLen int64
		var mime string
		var editedInt, reqTrunc, respTrunc int
		if err := rows.Scan(
			&f.ID, &startedNs, &f.Scheme, &f.Method, &f.Host, &f.Path, &f.URL,
			&f.StatusCode, &f.Duration, &reqLen, &respLen, &mime,
			&f.Listener, &editedInt, &f.Comment, &f.Highlight, &f.Error,
			&reqTrunc, &respTrunc, &f.Proto,
		); err != nil {
			return nil, err
		}
		f.Started = time.Unix(0, startedNs)
		f.Edited = editedInt != 0
		f.Request.ContentLength = reqLen
		f.Request.Truncated = reqTrunc != 0
		f.Response.ContentLength = respLen
		f.Response.Truncated = respTrunc != 0
		if mime != "" {
			f.Response.Headers = http.Header{"Content-Type": []string{mime}}
		}
		out = append(out, &f)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for i := cutoffIdx; i < len(out); i++ {
		if full, ok := d.GetFlow(out[i].ID); ok && full != nil {
			out[i] = full
		}
	}
	return out, nil
}

// ListFlows loads all persisted flows from SQLite in ascending ID order.
func (d *DB) ListFlows() ([]*proxy.Flow, error) {
	if d == nil {
		return nil, nil
	}
	if err := d.Flush(); err != nil {
		return nil, fmt.Errorf("storage: pre-list flush: %w", err)
	}
	rows, err := d.sql.Query(`SELECT
		f.id, f.started_ns, f.scheme, f.method, f.host, f.path, f.url, f.status_code, f.duration_ms,
		f.listener, f.edited, f.comment, f.highlight, f.error, f.req_truncated, f.resp_truncated, f.proto,
		p.req_headers, p.resp_headers, p.req_raw, p.req_body, p.resp_raw, p.resp_body
		FROM flows f JOIN flow_payloads p ON p.flow_id = f.id ORDER BY f.id ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*proxy.Flow
	for rows.Next() {
		var dto project.FlowDTO
		var startedNs int64
		var editedInt, reqTrunc, respTrunc int
		var reqHdrGZ, respHdrGZ, reqRawGZ, reqBodyGZ, respRawGZ, respBodyGZ []byte
		if err := rows.Scan(
			&dto.ID, &startedNs, &dto.Scheme, &dto.Method, &dto.Host, &dto.Path, &dto.URL,
			&dto.StatusCode, &dto.DurationMs, &dto.Listener, &editedInt, &dto.Comment, &dto.Highlight, &dto.Error,
			&reqTrunc, &respTrunc, &dto.Proto, &reqHdrGZ, &respHdrGZ, &reqRawGZ, &reqBodyGZ, &respRawGZ, &respBodyGZ,
		); err != nil {
			return nil, err
		}
		dto.Started = time.Unix(0, startedNs)
		dto.Edited = editedInt != 0
		dto.ReqTruncated = reqTrunc != 0
		dto.RespTruncated = respTrunc != 0
		_ = json.Unmarshal(gunzipBytes(reqHdrGZ), &dto.ReqHeaders)
		_ = json.Unmarshal(gunzipBytes(respHdrGZ), &dto.RespHeaders)
		dto.ReqRaw = gunzipBytes(reqRawGZ)
		dto.ReqBody = gunzipBytes(reqBodyGZ)
		dto.RespRaw = gunzipBytes(respRawGZ)
		dto.RespBody = gunzipBytes(respBodyGZ)
		out = append(out, dto.ToFlow())
	}
	return out, rows.Err()
}

// ExportSnapshot creates an atomic, consistent copy of this SQLite workspace at dstPath.
func (d *DB) ExportSnapshot(dstPath string) error {
	if d == nil {
		return errors.New("storage: nil db")
	}
	if err := os.MkdirAll(filepath.Dir(dstPath), 0o700); err != nil {
		return err
	}
	if err := d.Flush(); err != nil {
		return fmt.Errorf("storage: pre-export flush: %w", err)
	}
	tmp := fmt.Sprintf("%s.export-%d", dstPath, time.Now().UnixNano())
	defer func() { _ = os.Remove(tmp) }()
	escaped := strings.ReplaceAll(tmp, "'", "''")
	if _, err := d.sql.Exec(fmt.Sprintf("VACUUM INTO '%s';", escaped)); err != nil {
		return fmt.Errorf("storage: export snapshot: %w", err)
	}
	_ = os.Chmod(tmp, 0o600)
	return os.Rename(tmp, dstPath)
}

// GetFlow loads a single flow from SQLite by ID after flushing pending writes.
func (d *DB) GetFlow(id int64) (*proxy.Flow, bool) {
	if d == nil {
		return nil, false
	}
	_ = d.Flush()
	var dto project.FlowDTO
	var startedNs int64
	var editedInt, reqTrunc, respTrunc int
	var reqHdrGZ, respHdrGZ, reqRawGZ, reqBodyGZ, respRawGZ, respBodyGZ []byte
	row := d.sql.QueryRow(`SELECT
		f.id, f.started_ns, f.scheme, f.method, f.host, f.path, f.url, f.status_code, f.duration_ms,
		f.listener, f.edited, f.comment, f.highlight, f.error, f.req_truncated, f.resp_truncated, f.proto,
		p.req_headers, p.resp_headers, p.req_raw, p.req_body, p.resp_raw, p.resp_body
		FROM flows f JOIN flow_payloads p ON p.flow_id = f.id WHERE f.id = ?`, id)
	if err := row.Scan(
		&dto.ID, &startedNs, &dto.Scheme, &dto.Method, &dto.Host, &dto.Path, &dto.URL,
		&dto.StatusCode, &dto.DurationMs, &dto.Listener, &editedInt, &dto.Comment, &dto.Highlight, &dto.Error,
		&reqTrunc, &respTrunc, &dto.Proto, &reqHdrGZ, &respHdrGZ, &reqRawGZ, &reqBodyGZ, &respRawGZ, &respBodyGZ,
	); err != nil {
		return nil, false
	}
	dto.Started = time.Unix(0, startedNs)
	dto.Edited = editedInt != 0
	dto.ReqTruncated = reqTrunc != 0
	dto.RespTruncated = respTrunc != 0
	_ = json.Unmarshal(gunzipBytes(reqHdrGZ), &dto.ReqHeaders)
	_ = json.Unmarshal(gunzipBytes(respHdrGZ), &dto.RespHeaders)
	dto.ReqRaw = gunzipBytes(reqRawGZ)
	dto.ReqBody = gunzipBytes(reqBodyGZ)
	dto.RespRaw = gunzipBytes(respRawGZ)
	dto.RespBody = gunzipBytes(respBodyGZ)
	return dto.ToFlow(), true
}

// GetFlows loads multiple flows by ID in bounded batched queries with a single Flush.
func (d *DB) GetFlows(ids []int64) map[int64]*proxy.Flow {
	out := make(map[int64]*proxy.Flow, len(ids))
	if d == nil || len(ids) == 0 {
		return out
	}
	_ = d.Flush()
	const batchSize = 400
	for start := 0; start < len(ids); start += batchSize {
		end := min(start+batchSize, len(ids))
		chunk := ids[start:end]
		args := make([]any, len(chunk))
		var ph strings.Builder
		for i, id := range chunk {
			if i > 0 {
				ph.WriteByte(',')
			}
			ph.WriteByte('?')
			args[i] = id
		}
		q := `SELECT
			f.id, f.started_ns, f.scheme, f.method, f.host, f.path, f.url, f.status_code, f.duration_ms,
			f.listener, f.edited, f.comment, f.highlight, f.error, f.req_truncated, f.resp_truncated, f.proto,
			p.req_headers, p.resp_headers, p.req_raw, p.req_body, p.resp_raw, p.resp_body
			FROM flows f JOIN flow_payloads p ON p.flow_id = f.id WHERE f.id IN (` + ph.String() + `)`
		rows, err := d.sql.Query(q, args...)
		if err != nil {
			continue
		}
		for rows.Next() {
			var dto project.FlowDTO
			var startedNs int64
			var editedInt, reqTrunc, respTrunc int
			var reqHdrGZ, respHdrGZ, reqRawGZ, reqBodyGZ, respRawGZ, respBodyGZ []byte
			if err := rows.Scan(
				&dto.ID, &startedNs, &dto.Scheme, &dto.Method, &dto.Host, &dto.Path, &dto.URL,
				&dto.StatusCode, &dto.DurationMs, &dto.Listener, &editedInt, &dto.Comment, &dto.Highlight, &dto.Error,
				&reqTrunc, &respTrunc, &dto.Proto, &reqHdrGZ, &respHdrGZ, &reqRawGZ, &reqBodyGZ, &respRawGZ, &respBodyGZ,
			); err != nil {
				continue
			}
			dto.Started = time.Unix(0, startedNs)
			dto.Edited = editedInt != 0
			dto.ReqTruncated = reqTrunc != 0
			dto.RespTruncated = respTrunc != 0
			_ = json.Unmarshal(gunzipBytes(reqHdrGZ), &dto.ReqHeaders)
			_ = json.Unmarshal(gunzipBytes(respHdrGZ), &dto.RespHeaders)
			dto.ReqRaw = gunzipBytes(reqRawGZ)
			dto.ReqBody = gunzipBytes(reqBodyGZ)
			dto.RespRaw = gunzipBytes(respRawGZ)
			dto.RespBody = gunzipBytes(respBodyGZ)
			fl := dto.ToFlow()
			out[fl.ID] = fl
		}
		_ = rows.Err()
		_ = rows.Close()
	}
	return out
}

// UpdateAnnotation updates comment & highlight on an already-persisted flow.
func (d *DB) UpdateAnnotation(id int64, comment, highlight string) {
	if d == nil {
		return
	}
	_ = d.Flush()
	_, _ = d.sql.Exec(`UPDATE flows SET comment = ?, highlight = ? WHERE id = ?`, comment, highlight, id)
	if d.ftsReady {
		_, _ = d.sql.Exec(`UPDATE flows_fts SET comment = ? WHERE rowid = ?`, comment, id)
	}
}

// SearchFlowIDsFTS returns flow IDs matching needle via FTS5 (newest first).
// Passing limit <= 0 returns all matching IDs without truncation.
func (d *DB) SearchFlowIDsFTS(needle string, limit int) ([]int64, error) {
	if d == nil || !d.ftsReady || len([]rune(strings.TrimSpace(needle))) < 3 {
		return nil, nil
	}
	if err := d.Flush(); err != nil {
		return nil, fmt.Errorf("storage: pre-search flush: %w", err)
	}
	escaped := `"` + strings.ReplaceAll(needle, `"`, `""`) + `"`
	var (
		rows *sql.Rows
		err  error
	)
	if limit <= 0 {
		rows, err = d.sql.Query(`SELECT rowid FROM flows_fts WHERE flows_fts MATCH ? ORDER BY rowid DESC`, escaped)
	} else {
		rows, err = d.sql.Query(`SELECT rowid FROM flows_fts WHERE flows_fts MATCH ? ORDER BY rowid DESC LIMIT ?`, escaped, limit)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	ids := make([]int64, 0)
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err == nil {
			ids = append(ids, id)
		}
	}
	return ids, rows.Err()
}

// TruncatedFTSFlowIDs returns all flow IDs whose body exceeded maxFTSTextBytes
// so body searches evaluate their full tails cleanly instead of missing matches.
func (d *DB) TruncatedFTSFlowIDs() ([]int64, error) {
	if d == nil {
		return nil, nil
	}
	if err := d.Flush(); err != nil {
		return nil, err
	}
	rows, err := d.sql.Query(`SELECT id FROM flows WHERE fts_truncated = 1 ORDER BY id DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ids []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err == nil {
			ids = append(ids, id)
		}
	}
	return ids, rows.Err()
}

// PruneOldest deletes oldest flows exceeding keepMax (cascading payloads + cleaning FTS).
func (d *DB) PruneOldest(keepMax int) error {
	if d == nil || keepMax <= 0 {
		return nil
	}
	if err := d.Flush(); err != nil {
		return fmt.Errorf("storage: pre-export flush: %w", err)
	}
	tx, err := d.sql.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if d.ftsReady {
		_, _ = tx.Exec(`DELETE FROM flows_fts WHERE rowid IN (SELECT id FROM flows ORDER BY id DESC LIMIT -1 OFFSET ?)`, keepMax)
	}
	if _, err := tx.Exec(`DELETE FROM flows WHERE id IN (SELECT id FROM flows ORDER BY id DESC LIMIT -1 OFFSET ?)`, keepMax); err != nil {
		return err
	}
	return tx.Commit()
}

// CountFlows returns the total rows in the flows table.
func (d *DB) CountFlows() (int, error) {
	if d == nil {
		return 0, nil
	}
	if err := d.Flush(); err != nil {
		return 0, fmt.Errorf("storage: pre-count flush: %w", err)
	}
	var n int
	err := d.sql.QueryRow(`SELECT COUNT(*) FROM flows`).Scan(&n)
	return n, err
}

// ClearFlows removes all flows, payloads, and FTS index rows.
func (d *DB) ClearFlows() error {
	if d == nil {
		return nil
	}
	if err := d.Flush(); err != nil {
		return fmt.Errorf("storage: pre-export flush: %w", err)
	}
	tx, err := d.sql.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if d.ftsReady {
		_, _ = tx.Exec(`DELETE FROM flows_fts;`)
	}
	if _, err := tx.Exec(`DELETE FROM flows;`); err != nil {
		return err
	}
	return tx.Commit()
}

// AppendIntruderResults persists a batch of Intruder results into SQLite cleanly.
func (d *DB) AppendIntruderResults(rows []IntruderResultRow) error {
	if d == nil || len(rows) == 0 {
		return nil
	}
	tx, err := d.sql.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	stmt, err := tx.Prepare(`INSERT OR REPLACE INTO intruder_results
		(run_id, idx, payloads_json, sent_payloads_json, status_code, length, duration_ms, matched, extracted, extracted_json, signals_json, confidence, confirmed, error)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`)
	if err != nil {
		return err
	}
	defer stmt.Close()
	for _, r := range rows {
		pj, _ := json.Marshal(r.Payloads)
		spj, _ := json.Marshal(r.SentPayloads)
		ej, _ := json.Marshal(r.ExtractedM)
		sj := r.SignalsJSON
		if sj == "" {
			sj = "[]"
		}
		if _, err := stmt.Exec(r.RunID, r.Idx, string(pj), string(spj), r.StatusCode, r.Length, r.DurationMs, boolInt(r.Matched), r.Extracted, string(ej), sj, r.Confidence, boolInt(r.Confirmed), r.Error); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func scanIntruderRow(sc interface{ Scan(...any) error }) (IntruderResultRow, error) {
	var r IntruderResultRow
	var pj, spj, ej string
	var matched, confirmed int
	if err := sc.Scan(&r.RunID, &r.Idx, &pj, &spj, &r.StatusCode, &r.Length, &r.DurationMs, &matched, &r.Extracted, &ej, &r.SignalsJSON, &r.Confidence, &confirmed, &r.Error); err != nil {
		return r, err
	}
	r.Matched = matched != 0
	r.Confirmed = confirmed != 0
	_ = json.Unmarshal([]byte(pj), &r.Payloads)
	_ = json.Unmarshal([]byte(spj), &r.SentPayloads)
	_ = json.Unmarshal([]byte(ej), &r.ExtractedM)
	return r, nil
}

// GetIntruderResult fetches a single persisted Intruder summary row by run ID and index.
func (d *DB) GetIntruderResult(runID int64, idx int) (IntruderResultRow, bool, error) {
	if d == nil {
		return IntruderResultRow{}, false, nil
	}
	row := d.sql.QueryRow(`SELECT run_id, idx, payloads_json, sent_payloads_json, status_code, length, duration_ms, matched, extracted, extracted_json, signals_json, confidence, confirmed, error
		FROM intruder_results WHERE run_id = ? AND idx = ?`, runID, idx)
	r, err := scanIntruderRow(row)
	if err == sql.ErrNoRows {
		return IntruderResultRow{}, false, nil
	}
	if err != nil {
		return IntruderResultRow{}, false, err
	}
	return r, true, nil
}

// ListIntruderResultsAfter returns a keyset-paged batch of persisted Intruder rows with idx > afterIdx.
func (d *DB) ListIntruderResultsAfter(runID int64, afterIdx, limit int) ([]IntruderResultRow, error) {
	if d == nil {
		return nil, nil
	}
	if limit <= 0 {
		limit = 2000
	}
	rows, err := d.sql.Query(`SELECT run_id, idx, payloads_json, sent_payloads_json, status_code, length, duration_ms, matched, extracted, extracted_json, signals_json, confidence, confirmed, error
		FROM intruder_results WHERE run_id = ? AND idx > ? ORDER BY idx ASC LIMIT ?`, runID, afterIdx, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]IntruderResultRow, 0, min(limit, 256))
	for rows.Next() {
		r, err := scanIntruderRow(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// ListIntruderResultsPage queries one sorted page of Intruder results from SQLite.
func (d *DB) ListIntruderResultsPage(runID int64, offset, limit int) ([]IntruderResultRow, int, error) {
	if d == nil {
		return nil, 0, nil
	}
	var total int
	if err := d.sql.QueryRow(`SELECT COUNT(*) FROM intruder_results WHERE run_id = ?`, runID).Scan(&total); err != nil {
		return nil, 0, err
	}
	if limit <= 0 {
		limit = 200
	}
	if offset < 0 {
		offset = 0
	}
	rows, err := d.sql.Query(`SELECT run_id, idx, payloads_json, sent_payloads_json, status_code, length, duration_ms, matched, extracted, extracted_json, signals_json, confidence, confirmed, error
		FROM intruder_results WHERE run_id = ? ORDER BY idx ASC LIMIT ? OFFSET ?`, runID, limit, offset)
	if err != nil {
		return nil, total, err
	}
	defer rows.Close()
	out := make([]IntruderResultRow, 0, limit)
	for rows.Next() {
		r, err := scanIntruderRow(rows)
		if err != nil {
			return nil, total, err
		}
		out = append(out, r)
	}
	return out, total, rows.Err()
}

// SaveWorkspaceJSON stores named workspace state JSON (rules, findings, tabs, etc.) compressed.
func (d *DB) SaveWorkspaceJSON(name string, v any) error {
	if d == nil {
		return nil
	}
	raw, err := json.Marshal(v)
	if err != nil {
		return err
	}
	_, err = d.sql.Exec(`INSERT OR REPLACE INTO workspace_blobs(name, data, updated_at) VALUES (?, ?, ?)`, name, gzipBytes(raw), time.Now().Unix())
	return err
}

// LoadWorkspaceJSON restores named workspace state JSON. Returns false if absent.
func (d *DB) LoadWorkspaceJSON(name string, dst any) (bool, error) {
	if d == nil {
		return false, nil
	}
	var gz []byte
	err := d.sql.QueryRow(`SELECT data FROM workspace_blobs WHERE name = ?`, name).Scan(&gz)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	raw := gunzipBytes(gz)
	if len(raw) == 0 {
		return false, nil
	}
	if err := json.Unmarshal(raw, dst); err != nil {
		return true, err
	}
	return true, nil
}

// MigrateLegacyProject safely imports a legacy .vexar.gz/.vexar/.json file into
// a new atomic SQLite workspace dbPath, creating a backup beside legacyPath first.
func MigrateLegacyProject(legacyPath, dbPath string) (project.File, string, error) {
	if err := checkDiskSpace(dbPath, MinFreeDiskBytes); err != nil {
		return project.File{}, "", err
	}
	f, err := project.Load(legacyPath)
	if err != nil {
		return project.File{}, "", err
	}

	backupPath := fmt.Sprintf("%s.v2-backup-%d.bak", legacyPath, time.Now().Unix())
	if err := copyFileAtomic(legacyPath, backupPath); err != nil {
		return project.File{}, "", fmt.Errorf("storage: create backup %s: %w", backupPath, err)
	}

	tmpDB := fmt.Sprintf("%s.migrating-%d", dbPath, time.Now().UnixNano())
	defer func() { _ = os.Remove(tmpDB) }()

	db, err := Open(tmpDB)
	if err != nil {
		return project.File{}, backupPath, err
	}

	flows := f.FlowList()
	const chunkSize = 200
	for i := 0; i < len(flows); i += chunkSize {
		end := min(i+chunkSize, len(flows))
		if err := db.insertFlowsBatch(flows[i:end]); err != nil {
			_ = db.Close()
			return project.File{}, backupPath, err
		}
	}

	// Strip Flows slice before saving metadata snapshot in workspace_blobs so flows aren't stored twice.
	metaProj := f
	metaProj.Flows = nil
	if err := db.SaveWorkspaceJSON("project_meta", metaProj); err != nil {
		_ = db.Close()
		return project.File{}, backupPath, err
	}

	gotCount, err := db.CountFlows()
	if err != nil || gotCount != len(flows) {
		_ = db.Close()
		return project.File{}, backupPath, fmt.Errorf("storage: migration flow count mismatch (got %d, want %d, err=%v)", gotCount, len(flows), err)
	}
	var integrity string
	if err := db.sql.QueryRow("PRAGMA integrity_check;").Scan(&integrity); err != nil || integrity != "ok" {
		_ = db.Close()
		return project.File{}, backupPath, fmt.Errorf("storage: migrated DB failed integrity_check: %v %q", err, integrity)
	}
	if err := db.Close(); err != nil {
		return project.File{}, backupPath, err
	}

	for _, suffix := range []string{"-wal", "-shm"} {
		_ = os.Remove(dbPath + suffix)
	}
	if err := os.Rename(tmpDB, dbPath); err != nil {
		return project.File{}, backupPath, fmt.Errorf("storage: promote migrated db: %w", err)
	}
	enforcePrivateDBPerms(dbPath)
	return f, backupPath, nil
}

func copyFileAtomic(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	tmp := dst + ".tmp"
	out, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := out.Sync(); err != nil {
		_ = out.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := out.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, dst)
}

func gzipBytes(b []byte) []byte {
	if len(b) == 0 {
		// Return non-nil empty slice so NOT NULL BLOB columns bind as empty BLOB
		// instead of SQL NULL in database/sql.
		return []byte{}
	}
	var buf bytes.Buffer
	zw, _ := gzip.NewWriterLevel(&buf, gzip.BestSpeed)
	_, _ = zw.Write(b)
	_ = zw.Close()
	return buf.Bytes()
}

func gunzipBytes(b []byte) []byte {
	if len(b) == 0 {
		return nil
	}
	zr, err := gzip.NewReader(bytes.NewReader(b))
	if err != nil {
		return nil
	}
	defer zr.Close()
	out, err := io.ReadAll(zr)
	if err != nil {
		return nil
	}
	return out
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

func clipText(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	return s[:maxBytes]
}

func mimeOf(f *proxy.Flow) string {
	ct := f.Response.Headers.Get("Content-Type")
	if ct == "" {
		return ""
	}
	if before, _, ok := strings.Cut(ct, ";"); ok {
		return strings.TrimSpace(before)
	}
	return ct
}

func hasParams(f *proxy.Flow) bool {
	if strings.Contains(f.Path, "?") {
		return true
	}
	if len(f.Request.Body) > 0 || f.Request.ContentLength > 0 {
		ct := strings.ToLower(f.Request.Headers.Get("Content-Type"))
		return strings.Contains(ct, "application/x-www-form-urlencoded") || strings.Contains(ct, "application/json")
	}
	return false
}

// ValidateHeaders keeps net/http referenced cleanly across migrations.
func ValidateHeaders(h http.Header) http.Header {
	if h == nil {
		return http.Header{}
	}
	cp := h.Clone()
	for k, vv := range cp {
		if len(vv) == 0 {
			cp[k] = slices.Clone(vv)
		}
	}
	return cp
}
