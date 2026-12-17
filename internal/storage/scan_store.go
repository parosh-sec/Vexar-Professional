package storage

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/vexar/vexar/internal/activescan"
)

func (d *DB) initScanSchema() error {
	const ddl = `
CREATE TABLE IF NOT EXISTS scan_tasks (
  id TEXT PRIMARY KEY,
  status TEXT NOT NULL,
  stage TEXT NOT NULL DEFAULT '',
  preset TEXT NOT NULL DEFAULT '',
  name TEXT NOT NULL DEFAULT '',
  target TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL DEFAULT 0,
  started_at INTEGER NOT NULL DEFAULT 0,
  completed_at INTEGER NOT NULL DEFAULT 0,
  task_json TEXT NOT NULL,
  config_json TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS scan_audit_items (
  task_id TEXT NOT NULL,
  id TEXT NOT NULL,
  flow_id INTEGER NOT NULL DEFAULT 0,
  method TEXT NOT NULL DEFAULT '',
  url TEXT NOT NULL DEFAULT '',
  host TEXT NOT NULL DEFAULT '',
  scheme TEXT NOT NULL DEFAULT '',
  raw_request TEXT NOT NULL DEFAULT '',
  base_status INTEGER NOT NULL DEFAULT 0,
  base_response_raw TEXT NOT NULL DEFAULT '',
  points_json TEXT NOT NULL DEFAULT '[]',
  app_checks_json TEXT NOT NULL DEFAULT '[]',
  skipped_checks_json TEXT NOT NULL DEFAULT '[]',
  points_scanned INTEGER NOT NULL DEFAULT 0,
  checks_completed INTEGER NOT NULL DEFAULT 0,
  status TEXT NOT NULL DEFAULT '',
  err TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (task_id, id)
);
CREATE TABLE IF NOT EXISTS scan_transactions (
  task_id TEXT NOT NULL,
  tx_id INTEGER NOT NULL,
  audit_item_id TEXT NOT NULL DEFAULT '',
  ts INTEGER NOT NULL DEFAULT 0,
  method TEXT NOT NULL DEFAULT '',
  url TEXT NOT NULL DEFAULT '',
  host TEXT NOT NULL DEFAULT '',
  check_id TEXT NOT NULL DEFAULT '',
  check_title TEXT NOT NULL DEFAULT '',
  point_id TEXT NOT NULL DEFAULT '',
  point_type TEXT NOT NULL DEFAULT '',
  point_name TEXT NOT NULL DEFAULT '',
  payload TEXT NOT NULL DEFAULT '',
  phase TEXT NOT NULL DEFAULT '',
  raw_request TEXT NOT NULL DEFAULT '',
  raw_response TEXT NOT NULL DEFAULT '',
  response_truncated INTEGER NOT NULL DEFAULT 0,
  status INTEGER NOT NULL DEFAULT 0,
  duration_ms INTEGER NOT NULL DEFAULT 0,
  err TEXT NOT NULL DEFAULT '',
  retries INTEGER NOT NULL DEFAULT 0,
  state TEXT NOT NULL DEFAULT '',
  bytes_sent INTEGER NOT NULL DEFAULT 0,
  bytes_recv INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (task_id, tx_id)
);
CREATE INDEX IF NOT EXISTS idx_scan_tx_task_ts ON scan_transactions(task_id, tx_id DESC);
CREATE INDEX IF NOT EXISTS idx_scan_tx_filter ON scan_transactions(task_id, check_id, status, state);
CREATE TABLE IF NOT EXISTS scan_events (
  task_id TEXT NOT NULL,
  id INTEGER NOT NULL,
  ts INTEGER NOT NULL DEFAULT 0,
  kind TEXT NOT NULL DEFAULT '',
  level TEXT NOT NULL DEFAULT 'info',
  message TEXT NOT NULL DEFAULT '',
  detail TEXT NOT NULL DEFAULT '',
  check_id TEXT NOT NULL DEFAULT '',
  audit_item_id TEXT NOT NULL DEFAULT '',
  tx_id INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (task_id, id)
);
CREATE TABLE IF NOT EXISTS scan_audit_log (
  task_id TEXT NOT NULL,
  id INTEGER NOT NULL,
  ts INTEGER NOT NULL DEFAULT 0,
  action TEXT NOT NULL DEFAULT '',
  finding_rule_id TEXT NOT NULL DEFAULT '',
  title TEXT NOT NULL DEFAULT '',
  severity TEXT NOT NULL DEFAULT '',
  confidence TEXT NOT NULL DEFAULT '',
  detail TEXT NOT NULL DEFAULT '',
  tx_id INTEGER NOT NULL DEFAULT 0,
  audit_item_id TEXT NOT NULL DEFAULT '',
  PRIMARY KEY (task_id, id)
);
`
	if _, err := d.sql.Exec(ddl); err != nil {
		return fmt.Errorf("storage: init scan schema: %w", err)
	}
	return nil
}

// SaveScanTask upserts a scan task and its immutable config snapshot.
func (d *DB) SaveScanTask(t activescan.Task, cfg activescan.Config) error {
	if d == nil || d.sql == nil {
		return nil
	}
	tb, _ := json.Marshal(t)
	cb, _ := json.Marshal(cfg)
	_, err := d.sql.Exec(`
		INSERT INTO scan_tasks(id, status, stage, preset, name, target, created_at, started_at, completed_at, task_json, config_json)
		VALUES(?,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(id) DO UPDATE SET
			status=excluded.status,
			stage=excluded.stage,
			completed_at=excluded.completed_at,
			task_json=excluded.task_json
	`, t.ID, t.Status, t.Stage, t.Preset, t.Name, t.Target, t.CreatedAt, t.StartedAt, t.CompletedAt, string(tb), string(cb))
	return err
}

// ListScanTasks returns persisted scan task snapshots, newest first.
func (d *DB) ListScanTasks(limit int) ([]activescan.TaskSnapshot, error) {
	if d == nil || d.sql == nil {
		return nil, nil
	}
	if limit <= 0 {
		limit = 50
	}
	rows, err := d.sql.Query(`SELECT task_json, config_json FROM scan_tasks ORDER BY started_at DESC, rowid DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []activescan.TaskSnapshot
	for rows.Next() {
		var tj, cj string
		if err := rows.Scan(&tj, &cj); err != nil {
			continue
		}
		var snap activescan.TaskSnapshot
		_ = json.Unmarshal([]byte(tj), &snap.Task)
		_ = json.Unmarshal([]byte(cj), &snap.Config)
		out = append(out, snap)
	}
	return out, rows.Err()
}

// SaveScanAuditItem upserts an audit item for a task.
func (d *DB) SaveScanAuditItem(item activescan.AuditItem) error {
	if d == nil || d.sql == nil {
		return nil
	}
	pts, _ := json.Marshal(item.Points)
	app, _ := json.Marshal(item.ApplicableChecks)
	skp, _ := json.Marshal(item.SkippedChecks)
	_, err := d.sql.Exec(`
		INSERT INTO scan_audit_items(
			task_id, id, flow_id, method, url, host, scheme, raw_request,
			base_status, base_response_raw, points_json, app_checks_json, skipped_checks_json,
			points_scanned, checks_completed, status, err, created_at
		) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(task_id, id) DO UPDATE SET
			base_status=CASE WHEN excluded.base_status != 0 THEN excluded.base_status ELSE scan_audit_items.base_status END,
			base_response_raw=CASE WHEN excluded.base_response_raw != '' THEN excluded.base_response_raw ELSE scan_audit_items.base_response_raw END,
			points_scanned=CASE WHEN excluded.points_scanned > scan_audit_items.points_scanned THEN excluded.points_scanned ELSE scan_audit_items.points_scanned END,
			checks_completed=CASE WHEN excluded.checks_completed > scan_audit_items.checks_completed THEN excluded.checks_completed ELSE scan_audit_items.checks_completed END,
			status=excluded.status,
			err=CASE WHEN excluded.err != '' THEN excluded.err ELSE scan_audit_items.err END
	`, item.TaskID, item.ID, item.FlowID, item.Method, item.URL, item.Host, item.Scheme, item.RawRequest,
		item.BaseStatus, item.BaseResponseRaw, string(pts), string(app), string(skp),
		item.PointsScanned, item.ChecksCompleted, item.Status, item.Error, item.CreatedAt)
	return err
}

// ListScanAuditItems returns all audit items for a task.
func (d *DB) ListScanAuditItems(taskID string) ([]activescan.AuditItem, error) {
	if d == nil || d.sql == nil {
		return nil, nil
	}
	rows, err := d.sql.Query(`
		SELECT task_id, id, flow_id, method, url, host, scheme, raw_request,
		       base_status, base_response_raw, points_json, app_checks_json, skipped_checks_json,
		       points_scanned, checks_completed, status, err, created_at
		FROM scan_audit_items WHERE task_id = ? ORDER BY rowid ASC
	`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []activescan.AuditItem
	for rows.Next() {
		var it activescan.AuditItem
		var pts, app, skp string
		if err := rows.Scan(&it.TaskID, &it.ID, &it.FlowID, &it.Method, &it.URL, &it.Host, &it.Scheme, &it.RawRequest,
			&it.BaseStatus, &it.BaseResponseRaw, &pts, &app, &skp,
			&it.PointsScanned, &it.ChecksCompleted, &it.Status, &it.Error, &it.CreatedAt); err != nil {
			continue
		}
		_ = json.Unmarshal([]byte(pts), &it.Points)
		_ = json.Unmarshal([]byte(app), &it.ApplicableChecks)
		_ = json.Unmarshal([]byte(skp), &it.SkippedChecks)
		out = append(out, it)
	}
	return out, rows.Err()
}

// InsertScanTransaction persists one actual scanner HTTP transaction.
func (d *DB) InsertScanTransaction(tx activescan.ScanTransaction) error {
	if d == nil || d.sql == nil {
		return nil
	}
	trunc := 0
	if tx.ResponseTruncated {
		trunc = 1
	}
	_, err := d.sql.Exec(`
		INSERT OR REPLACE INTO scan_transactions(
			task_id, tx_id, audit_item_id, ts, method, url, host,
			check_id, check_title, point_id, point_type, point_name, payload, phase,
			raw_request, raw_response, response_truncated, status, duration_ms, err, retries, state, bytes_sent, bytes_recv
		) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
	`, tx.TaskID, tx.TxID, tx.AuditItemID, tx.Timestamp, tx.Method, tx.URL, tx.Host,
		tx.CheckID, tx.CheckTitle, tx.PointID, tx.PointType, tx.PointName, tx.Payload, tx.Phase,
		tx.RawRequest, tx.RawResponse, trunc, tx.Status, tx.DurationMs, tx.Error, tx.Retries, tx.State, tx.BytesSent, tx.BytesRecv)
	return err
}

// ListScanTransactions queries persisted transactions for a task with filtering.
func (d *DB) ListScanTransactions(taskID, search, host, method, checkID, phase, state string, statusCode, limit, offset int) ([]activescan.ScanTransaction, int, error) {
	if d == nil || d.sql == nil {
		return nil, 0, nil
	}
	where := []string{"task_id = ?"}
	args := []any{taskID}
	if s := strings.TrimSpace(search); s != "" {
		like := "%" + s + "%"
		where = append(where, "(url LIKE ? OR payload LIKE ? OR check_title LIKE ? OR point_name LIKE ? OR err LIKE ?)")
		args = append(args, like, like, like, like, like)
	}
	if host != "" {
		where = append(where, "host = ?")
		args = append(args, host)
	}
	if method != "" {
		where = append(where, "UPPER(method) = UPPER(?)")
		args = append(args, method)
	}
	if checkID != "" {
		where = append(where, "check_id = ?")
		args = append(args, checkID)
	}
	if phase != "" {
		where = append(where, "phase = ?")
		args = append(args, phase)
	}
	if state != "" {
		where = append(where, "state = ?")
		args = append(args, state)
	}
	if statusCode > 0 {
		where = append(where, "status = ?")
		args = append(args, statusCode)
	}
	whereSQL := strings.Join(where, " AND ")

	var total int
	if err := d.sql.QueryRow("SELECT COUNT(*) FROM scan_transactions WHERE "+whereSQL, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	if limit <= 0 {
		limit = 200
	}
	qArgs := append(append([]any{}, args...), limit, offset)
	rows, err := d.sql.Query(`
		SELECT task_id, tx_id, audit_item_id, ts, method, url, host,
		       check_id, check_title, point_id, point_type, point_name, payload, phase,
		       status, duration_ms, err, retries, state, bytes_sent, bytes_recv, response_truncated
		FROM scan_transactions WHERE `+whereSQL+` ORDER BY tx_id DESC LIMIT ? OFFSET ?
	`, qArgs...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	var out []activescan.ScanTransaction
	for rows.Next() {
		var tx activescan.ScanTransaction
		var trunc int
		if err := rows.Scan(&tx.TaskID, &tx.TxID, &tx.AuditItemID, &tx.Timestamp, &tx.Method, &tx.URL, &tx.Host,
			&tx.CheckID, &tx.CheckTitle, &tx.PointID, &tx.PointType, &tx.PointName, &tx.Payload, &tx.Phase,
			&tx.Status, &tx.DurationMs, &tx.Error, &tx.Retries, &tx.State, &tx.BytesSent, &tx.BytesRecv, &trunc); err != nil {
			continue
		}
		tx.ResponseTruncated = trunc != 0
		out = append(out, tx)
	}
	return out, total, rows.Err()
}

// GetScanTransaction fetches one full transaction including raw request and response.
func (d *DB) GetScanTransaction(taskID string, txID int64) (activescan.ScanTransaction, bool, error) {
	if d == nil || d.sql == nil {
		return activescan.ScanTransaction{}, false, nil
	}
	var tx activescan.ScanTransaction
	var trunc int
	err := d.sql.QueryRow(`
		SELECT task_id, tx_id, audit_item_id, ts, method, url, host,
		       check_id, check_title, point_id, point_type, point_name, payload, phase,
		       raw_request, raw_response, response_truncated, status, duration_ms, err, retries, state, bytes_sent, bytes_recv
		FROM scan_transactions WHERE task_id = ? AND tx_id = ?
	`, taskID, txID).Scan(&tx.TaskID, &tx.TxID, &tx.AuditItemID, &tx.Timestamp, &tx.Method, &tx.URL, &tx.Host,
		&tx.CheckID, &tx.CheckTitle, &tx.PointID, &tx.PointType, &tx.PointName, &tx.Payload, &tx.Phase,
		&tx.RawRequest, &tx.RawResponse, &trunc, &tx.Status, &tx.DurationMs, &tx.Error, &tx.Retries, &tx.State, &tx.BytesSent, &tx.BytesRecv)
	if err == sql.ErrNoRows {
		return activescan.ScanTransaction{}, false, nil
	}
	if err != nil {
		return activescan.ScanTransaction{}, false, err
	}
	tx.ResponseTruncated = trunc != 0
	return tx, true, nil
}

// InsertScanEvent persists one scan lifecycle event.
func (d *DB) InsertScanEvent(ev activescan.ScanEvent) error {
	if d == nil || d.sql == nil {
		return nil
	}
	_, err := d.sql.Exec(`
		INSERT OR REPLACE INTO scan_events(task_id, id, ts, kind, level, message, detail, check_id, audit_item_id, tx_id)
		VALUES(?,?,?,?,?,?,?,?,?,?)
	`, ev.TaskID, ev.ID, ev.Timestamp, ev.Kind, ev.Level, ev.Message, ev.Detail, ev.CheckID, ev.AuditItemID, ev.TxID)
	return err
}

// ListScanEvents returns recent events for a task.
func (d *DB) ListScanEvents(taskID string, limit int) ([]activescan.ScanEvent, error) {
	if d == nil || d.sql == nil {
		return nil, nil
	}
	if limit <= 0 {
		limit = 500
	}
	rows, err := d.sql.Query(`
		SELECT task_id, id, ts, kind, level, message, detail, check_id, audit_item_id, tx_id
		FROM scan_events WHERE task_id = ? ORDER BY id DESC LIMIT ?
	`, taskID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []activescan.ScanEvent
	for rows.Next() {
		var ev activescan.ScanEvent
		if err := rows.Scan(&ev.TaskID, &ev.ID, &ev.Timestamp, &ev.Kind, &ev.Level, &ev.Message, &ev.Detail, &ev.CheckID, &ev.AuditItemID, &ev.TxID); err != nil {
			continue
		}
		out = append(out, ev)
	}
	return out, rows.Err()
}

// InsertScanAuditEntry persists one issue-focused audit log entry.
func (d *DB) InsertScanAuditEntry(e activescan.ScanAuditEntry) error {
	if d == nil || d.sql == nil {
		return nil
	}
	_, err := d.sql.Exec(`
		INSERT OR REPLACE INTO scan_audit_log(task_id, id, ts, action, finding_rule_id, title, severity, confidence, detail, tx_id, audit_item_id)
		VALUES(?,?,?,?,?,?,?,?,?,?,?)
	`, e.TaskID, e.ID, e.Timestamp, e.Action, e.FindingRuleID, e.Title, e.Severity, e.Confidence, e.Detail, e.TxID, e.AuditItemID)
	return err
}

// ListScanAuditLog returns issue-focused audit entries for a task.
func (d *DB) ListScanAuditLog(taskID string, limit int) ([]activescan.ScanAuditEntry, error) {
	if d == nil || d.sql == nil {
		return nil, nil
	}
	if limit <= 0 {
		limit = 200
	}
	rows, err := d.sql.Query(`
		SELECT task_id, id, ts, action, finding_rule_id, title, severity, confidence, detail, tx_id, audit_item_id
		FROM scan_audit_log WHERE task_id = ? ORDER BY id DESC LIMIT ?
	`, taskID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []activescan.ScanAuditEntry
	for rows.Next() {
		var e activescan.ScanAuditEntry
		if err := rows.Scan(&e.TaskID, &e.ID, &e.Timestamp, &e.Action, &e.FindingRuleID, &e.Title, &e.Severity, &e.Confidence, &e.Detail, &e.TxID, &e.AuditItemID); err != nil {
			continue
		}
		out = append(out, e)
	}
	return out, rows.Err()
}
