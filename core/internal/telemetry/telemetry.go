package telemetry

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	DefaultMaxFileBytes   = 2 * 1024 * 1024 // 2 MiB per JSONL segment
	DefaultMaxBackups     = 4
	DefaultFlushInterval  = 5 * time.Minute
	DefaultFlushBatchSize = 32
	MaxPendingQueue       = 256
	MaxSingleEventBytes   = 16 * 1024  // cap individual event payload so it can never form an un-uploadable poison pill
	MaxUploadBodyBytes    = 100 * 1024 // keep safely under server's 128 KiB limit
	TimestampLayout       = "2006-01-02T15:04:05.000Z"
)

type pendingEntry struct {
	seq  uint64
	line []byte
}

type ingestHTTPError struct {
	statusCode int
}

func (e *ingestHTTPError) Error() string {
	return fmt.Sprintf("telemetry ingest HTTP %d", e.statusCode)
}

func (e *ingestHTTPError) isPermanentClientRejection() bool {
	return e.statusCode == http.StatusBadRequest ||
		e.statusCode == http.StatusRequestEntityTooLarge ||
		e.statusCode == http.StatusUnprocessableEntity
}

var reSafeNode = regexp.MustCompile(`[^a-zA-Z0-9_-]+`)

// Event represents a single structured, secret-free protocol/switching diagnostic event in JSONL format.
type Event struct {
	TS        string         `json:"ts"`
	Seq       uint64         `json:"seq"`
	Role      string         `json:"role"`                // "visitor", "host", "ui"
	NodeID    string         `json:"nodeId,omitempty"`    // sanitized machine / host id
	AppVer    string         `json:"appVer,omitempty"`
	SessionID string         `json:"sessionId,omitempty"` // per-visitor connection session id
	RunID     string         `json:"runId,omitempty"`     // FRP control-plane run id
	SID       string         `json:"sid,omitempty"`       // FRP nathole sid
	Event     string         `json:"event"`               // e.g. ctrl_dial, ctrl_switch, stun_probe, p2p_attempt, data_path, p2p_takeover
	Level     string         `json:"level,omitempty"`     // "info", "warn", "error"
	Proto     string         `json:"proto,omitempty"`     // "quic", "tcp"
	Path      string         `json:"path,omitempty"`      // "xtcp", "stcp"
	Stage     string         `json:"stage,omitempty"`
	Reason    string         `json:"reason,omitempty"`
	OK        *bool          `json:"ok,omitempty"`
	CostMs    int64          `json:"costMs,omitempty"`
	Error     string         `json:"error,omitempty"`
	Fields    map[string]any `json:"fields,omitempty"`
}

// BoolPtr returns a pointer to b for optional boolean Event fields.
func BoolPtr(b bool) *bool { return &b }

// Config controls bounded local JSONL persistence and optional fail-open HTTPS batch upload.
type Config struct {
	Role           string
	NodeID         string
	AppVersion     string
	SessionID      string
	FilePath       string
	MaxFileBytes   int64
	MaxBackups     int
	OnFileCreated  func(path string) error
	UploadEnabled  bool
	RelayAddr      string
	TelemetryPort  int
	AuthToken      string
	TlsCaCertPem   string
	FlushInterval  time.Duration
	FlushBatchSize int
	Secrets        []string
}

// Recorder writes redacted JSONL telemetry events to a bounded rotating local file
// and optionally uploads batches asynchronously to the relay's write-only HTTPS ingest receiver.
type Recorder struct {
	mu             sync.Mutex
	role           string
	nodeID         string
	appVer         string
	sessionID      string
	runID          string
	sid            string
	seq            uint64
	filePath       string
	maxFileBytes   int64
	maxBackups     int
	onFileCreated  func(string) error
	secrets        []string
	uploadEnabled  bool
	relayAddr      string
	telemetryPort  int
	authToken      string
	tlsCaCertPem   string
	flushInterval  time.Duration
	flushBatchSize int
	httpClient       *http.Client
	pending          []pendingEntry
	flushMu          sync.Mutex
	flushing         atomic.Bool
	droppedCount     atomic.Uint64
	uploadErrorCount atomic.Uint64
	closed           bool
}

// Stats returns diagnostic counters for ring-buffer/poison-pill drops and failed upload attempts.
func (r *Recorder) Stats() (dropped, uploadErrors uint64) {
	if r == nil {
		return 0, 0
	}
	return r.droppedCount.Load(), r.uploadErrorCount.Load()
}

// DefaultVisitorLogPath returns %LocalAppData%\FRDP\logs\visitor-events.jsonl (or temp fallback).
func DefaultVisitorLogPath() string {
	base := strings.TrimSpace(os.Getenv("LOCALAPPDATA"))
	if base == "" {
		if cfgDir, err := os.UserConfigDir(); err == nil && cfgDir != "" {
			base = cfgDir
		} else {
			base = os.TempDir()
		}
	}
	return filepath.Join(base, "FRDP", "logs", "visitor-events.jsonl")
}

// GenerateSessionID produces a compact sortable session id (s-<unixMs>-<4hex>).
func GenerateSessionID() string {
	var b [2]byte
	_, _ = rand.Read(b[:])
	return fmt.Sprintf("s-%d-%s", time.Now().UTC().UnixMilli(), hex.EncodeToString(b[:]))
}

// SanitizeNodeID normalizes a node identifier to [a-zA-Z0-9_-]{1,48}.
// If a non-empty hostname contains only non-ASCII characters (e.g. CJK hostnames),
// it returns a stable short hash ("node-<8hex>") so different hosts never collide.
func SanitizeNodeID(raw string) string {
	orig := strings.TrimSpace(raw)
	if orig == "" {
		h, _ := os.Hostname()
		orig = strings.TrimSpace(h)
	}
	s := reSafeNode.ReplaceAllString(orig, "-")
	s = strings.Trim(s, "-_")
	if s == "" {
		if orig != "" {
			sum := sha256.Sum256([]byte(orig))
			return "node-" + hex.EncodeToString(sum[:4])
		}
		return "node"
	}
	if len(s) > 48 {
		s = s[:48]
	}
	return s
}

// NewRecorder creates a bounded JSONL telemetry recorder. It never fails fatally;
// if file or TLS initialization fails, recording degrades gracefully (fail-open).
func NewRecorder(cfg Config) *Recorder {
	role := strings.ToLower(strings.TrimSpace(cfg.Role))
	if role == "" {
		role = "visitor"
	}
	maxBytes := cfg.MaxFileBytes
	if maxBytes <= 0 {
		maxBytes = DefaultMaxFileBytes
	}
	maxBackups := cfg.MaxBackups
	if maxBackups <= 0 {
		maxBackups = DefaultMaxBackups
	}
	flushInterval := cfg.FlushInterval
	if flushInterval <= 0 {
		flushInterval = DefaultFlushInterval
	}
	batchSize := cfg.FlushBatchSize
	if batchSize <= 0 {
		batchSize = DefaultFlushBatchSize
	}

	uploadOn := cfg.UploadEnabled
	if strings.EqualFold(strings.TrimSpace(os.Getenv("FRDP_TELEMETRY_ENABLED")), "1") ||
		strings.EqualFold(strings.TrimSpace(os.Getenv("FRDP_TELEMETRY_ENABLED")), "true") {
		uploadOn = true
	}

	r := &Recorder{
		role:           role,
		nodeID:         SanitizeNodeID(cfg.NodeID),
		appVer:         strings.TrimSpace(cfg.AppVersion),
		sessionID:      strings.TrimSpace(cfg.SessionID),
		filePath:       strings.TrimSpace(cfg.FilePath),
		maxFileBytes:   maxBytes,
		maxBackups:     maxBackups,
		onFileCreated:  cfg.OnFileCreated,
		uploadEnabled:  uploadOn,
		relayAddr:      strings.TrimSpace(cfg.RelayAddr),
		telemetryPort:  cfg.TelemetryPort,
		authToken:      strings.TrimSpace(cfg.AuthToken),
		tlsCaCertPem:   strings.TrimSpace(cfg.TlsCaCertPem),
		flushInterval:  flushInterval,
		flushBatchSize: batchSize,
	}
	for _, s := range cfg.Secrets {
		r.AddSecret(s)
	}
	r.AddSecret(cfg.AuthToken)
	r.rebuildHTTPClientLocked()
	return r
}

func expandTelemetrySecrets(s string) []string {
	if len(strings.TrimSpace(s)) < 4 {
		return nil
	}
	seen := make(map[string]struct{}, 4)
	out := make([]string, 0, 4)
	add := func(cand string) {
		if len(cand) < 4 {
			return
		}
		if _, ok := seen[cand]; ok {
			return
		}
		seen[cand] = struct{}{}
		out = append(out, cand)
		if jb, err := json.Marshal(cand); err == nil && len(jb) >= 2 {
			esc := string(jb[1 : len(jb)-1])
			if esc != cand && len(esc) >= 4 {
				if _, ok := seen[esc]; !ok {
					seen[esc] = struct{}{}
					out = append(out, esc)
				}
			}
		}
	}
	add(s)
	if strings.ContainsAny(s, "\r\n") {
		for _, rawLine := range strings.Split(s, "\n") {
			line := strings.TrimSpace(strings.TrimRight(rawLine, "\r"))
			if len(line) >= 12 && !strings.HasPrefix(line, "-----") {
				add(line)
			}
		}
	}
	return out
}

func (r *Recorder) addSecretLocked(s string) {
	variants := expandTelemetrySecrets(s)
	if len(variants) == 0 {
		return
	}
	changed := false
	for _, v := range variants {
		exists := false
		for _, existing := range r.secrets {
			if existing == v {
				exists = true
				break
			}
		}
		if !exists {
			r.secrets = append(r.secrets, v)
			changed = true
		}
	}
	if changed {
		sort.SliceStable(r.secrets, func(i, j int) bool {
			return len(r.secrets[i]) > len(r.secrets[j])
		})
	}
}

// AddSecret registers a secret string that will be redacted from all persisted and uploaded events.
func (r *Recorder) AddSecret(s string) {
	if r == nil || len(strings.TrimSpace(s)) < 4 {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.addSecretLocked(s)
}

// SetUploadConfig updates the server upload target & switch at runtime (e.g. host service hot-reload).
func (r *Recorder) SetUploadConfig(enabled bool, relayAddr string, port int, authToken, caCertPEM string) {
	if r == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.uploadEnabled = enabled
	r.relayAddr = strings.TrimSpace(relayAddr)
	r.telemetryPort = port
	r.authToken = strings.TrimSpace(authToken)
	r.tlsCaCertPem = strings.TrimSpace(caCertPEM)
	r.addSecretLocked(r.authToken)
	r.rebuildHTTPClientLocked()
}

func (r *Recorder) rebuildHTTPClientLocked() {
	r.httpClient = nil
	if !r.uploadEnabled || r.relayAddr == "" || r.telemetryPort <= 0 || r.authToken == "" || r.tlsCaCertPem == "" {
		return
	}
	client, err := buildPinnedHTTPClient(r.relayAddr, r.tlsCaCertPem, 4*time.Second)
	if err != nil {
		return
	}
	r.httpClient = client
}

// SetSessionID updates the active session identifier attached to subsequent events.
func (r *Recorder) SetSessionID(id string) {
	if r == nil {
		return
	}
	r.mu.Lock()
	r.sessionID = strings.TrimSpace(id)
	r.mu.Unlock()
}

// SessionID returns the recorder's current session id.
func (r *Recorder) SessionID() string {
	if r == nil {
		return ""
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.sessionID
}

// SetRunID updates the active FRP control-plane run id attached to subsequent events.
func (r *Recorder) SetRunID(id string) {
	if r == nil {
		return
	}
	r.mu.Lock()
	r.runID = strings.TrimSpace(id)
	r.mu.Unlock()
}

// SetSID updates the active FRP nathole sid attached to subsequent events.
func (r *Recorder) SetSID(sid string) {
	if r == nil {
		return
	}
	r.mu.Lock()
	r.sid = strings.TrimSpace(sid)
	r.mu.Unlock()
}

// Record persists one structured event to the local rotating JSONL log and queues it for optional upload.
func (r *Recorder) Record(ev Event) {
	if r == nil {
		return
	}
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return
	}
	r.seq++
	ev.Seq = r.seq
	if ev.TS == "" {
		ev.TS = time.Now().UTC().Format(TimestampLayout)
	}
	if ev.Role == "" {
		ev.Role = r.role
	}
	if ev.NodeID == "" {
		ev.NodeID = r.nodeID
	}
	if ev.AppVer == "" {
		ev.AppVer = r.appVer
	}
	if ev.SessionID == "" {
		ev.SessionID = r.sessionID
	}
	if ev.RunID == "" {
		ev.RunID = r.runID
	}
	if ev.SID == "" {
		ev.SID = r.sid
	}
	if ev.Level == "" {
		ev.Level = "info"
	}

	line, err := r.marshalRedactedLocked(ev)
	if err != nil {
		r.mu.Unlock()
		return
	}

	r.writeLocalLocked(line)

	shouldTriggerBatch := false
	if r.uploadEnabled && r.httpClient != nil {
		entry := pendingEntry{seq: ev.Seq, line: line}
		if len(r.pending) >= MaxPendingQueue {
			// Bounded ring drop-oldest so memory never grows unbounded when relay is offline.
			copy(r.pending, r.pending[1:])
			r.pending[len(r.pending)-1] = entry
			r.droppedCount.Add(1)
		} else {
			r.pending = append(r.pending, entry)
		}
		if len(r.pending) >= r.flushBatchSize {
			shouldTriggerBatch = true
		}
	}
	r.mu.Unlock()

	if shouldTriggerBatch {
		r.TriggerFlushAsync()
	}
}

// RecordRawJSONLine ingests an external pre-formed Event JSON object (e.g. from WPF via stdin `event <json>`),
// normalizes missing metadata, applies redaction, persists locally, and queues for upload.
func (r *Recorder) RecordRawJSONLine(rawJSON string) {
	if r == nil {
		return
	}
	trimmed := strings.TrimSpace(rawJSON)
	if trimmed == "" {
		return
	}
	var ev Event
	if err := json.Unmarshal([]byte(trimmed), &ev); err != nil {
		return
	}
	if strings.TrimSpace(ev.Event) == "" {
		return
	}
	r.Record(ev)
}

func redactTelemetryString(s string, secrets []string) string {
	out := s
	for _, sec := range secrets {
		if sec != "" && strings.Contains(out, sec) {
			out = strings.ReplaceAll(out, sec, "***REDACTED***")
		}
	}
	return out
}

func redactTelemetryValue(v any, secrets []string) any {
	switch val := v.(type) {
	case string:
		return redactTelemetryString(val, secrets)
	case map[string]any:
		cp := make(map[string]any, len(val))
		for k, item := range val {
			cp[k] = redactTelemetryValue(item, secrets)
		}
		return cp
	case []any:
		cp := make([]any, len(val))
		for i, item := range val {
			cp[i] = redactTelemetryValue(item, secrets)
		}
		return cp
	case []string:
		cp := make([]string, len(val))
		for i, item := range val {
			cp[i] = redactTelemetryString(item, secrets)
		}
		return cp
	default:
		return v
	}
}

func (r *Recorder) marshalRedactedLocked(ev Event) ([]byte, error) {
	if len(r.secrets) > 0 {
		// Pre-marshal redaction prevents JSON-escaped characters (\n, \", \\, <, >, &)
		// from bypassing substring checks.
		ev.Stage = redactTelemetryString(ev.Stage, r.secrets)
		ev.Reason = redactTelemetryString(ev.Reason, r.secrets)
		ev.Error = redactTelemetryString(ev.Error, r.secrets)
		if len(ev.Fields) > 0 {
			if m, ok := redactTelemetryValue(ev.Fields, r.secrets).(map[string]any); ok {
				ev.Fields = m
			}
		}
	}
	raw, err := json.Marshal(ev)
	if err != nil {
		return nil, err
	}
	if len(raw) > MaxSingleEventBytes {
		origLen := len(raw)
		if len(ev.Error) > 512 {
			ev.Error = ev.Error[:512] + "...(truncated)"
		}
		ev.Fields = map[string]any{
			"truncated": true,
			"origBytes": origLen,
		}
		raw, err = json.Marshal(ev)
		if err != nil {
			return nil, err
		}
	}
	if len(r.secrets) == 0 {
		return raw, nil
	}
	s := redactTelemetryString(string(raw), r.secrets)
	if s == string(raw) {
		return raw, nil
	}
	return []byte(s), nil
}

func (r *Recorder) writeLocalLocked(line []byte) {
	if r.filePath == "" {
		return
	}
	dir := filepath.Dir(r.filePath)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return
	}

	existed := false
	if info, err := os.Stat(r.filePath); err == nil {
		existed = true
		if info.Size()+int64(len(line))+1 > r.maxFileBytes {
			r.rotateLocked()
			existed = false
		}
	}

	f, err := os.OpenFile(r.filePath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return
	}
	_, _ = f.Write(line)
	_, _ = f.Write([]byte{'\n'})
	_ = f.Close()

	if !existed && r.onFileCreated != nil {
		_ = r.onFileCreated(r.filePath)
	}
}

func (r *Recorder) rotateLocked() {
	if r.filePath == "" || r.maxBackups <= 0 {
		_ = os.Remove(r.filePath)
		return
	}
	oldest := fmt.Sprintf("%s.%d", r.filePath, r.maxBackups)
	_ = os.Remove(oldest)
	for i := r.maxBackups - 1; i >= 1; i-- {
		src := fmt.Sprintf("%s.%d", r.filePath, i)
		dst := fmt.Sprintf("%s.%d", r.filePath, i+1)
		_ = os.Rename(src, dst)
	}
	dst1 := fmt.Sprintf("%s.1", r.filePath)
	if err := os.Rename(r.filePath, dst1); err == nil && r.onFileCreated != nil {
		_ = r.onFileCreated(dst1)
	}
}

// TriggerFlushAsync schedules a non-blocking fail-open background upload of queued events.
func (r *Recorder) TriggerFlushAsync() {
	if r == nil {
		return
	}
	if !r.flushing.CompareAndSwap(false, true) {
		return
	}
	go func() {
		defer r.flushing.Store(false)
		ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
		defer cancel()
		_ = r.flushOnce(ctx)
	}()
}

// StartPeriodicFlush runs a low-overhead periodic flush loop for long-lived host services.
// Zero network requests are sent during idle intervals when no new events are queued.
func (r *Recorder) StartPeriodicFlush(ctx context.Context) {
	if r == nil {
		return
	}
	r.mu.Lock()
	interval := r.flushInterval
	r.mu.Unlock()
	if interval <= 0 {
		interval = DefaultFlushInterval
	}
	go func() {
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				r.TriggerFlushAsync()
			}
		}
	}()
}

// Flush synchronously attempts a best-effort upload of queued events within ctx deadline.
func (r *Recorder) Flush(ctx context.Context) error {
	if r == nil {
		return nil
	}
	return r.flushOnce(ctx)
}

// Close marks the recorder closed immediately and drains queued upload batches best-effort within timeout.
func (r *Recorder) Close(timeout time.Duration) {
	if r == nil {
		return
	}
	if timeout <= 0 {
		timeout = 2 * time.Second
	}
	r.mu.Lock()
	r.closed = true
	r.mu.Unlock()

	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	for ctx.Err() == nil {
		r.mu.Lock()
		hasPending := r.uploadEnabled && r.httpClient != nil && len(r.pending) > 0
		r.mu.Unlock()
		if !hasPending {
			break
		}
		if err := r.flushOnce(ctx); err != nil {
			break
		}
	}

	r.mu.Lock()
	clear(r.pending)
	r.pending = nil
	r.mu.Unlock()
}

func (r *Recorder) prunePendingUpToLocked(maxSeq uint64) {
	dropUntil := 0
	for dropUntil < len(r.pending) && r.pending[dropUntil].seq <= maxSeq {
		dropUntil++
	}
	if dropUntil == 0 {
		return
	}
	remaining := len(r.pending) - dropUntil
	copy(r.pending, r.pending[dropUntil:])
	clear(r.pending[remaining:])
	r.pending = r.pending[:remaining]
}

func (r *Recorder) flushOnce(ctx context.Context) error {
	r.flushMu.Lock()
	defer r.flushMu.Unlock()

	r.mu.Lock()
	if !r.uploadEnabled || r.httpClient == nil || len(r.pending) == 0 {
		r.mu.Unlock()
		return nil
	}

	// Build a single bounded batch <= MaxUploadBodyBytes and record its maxSeq so concurrent
	// ring-buffer shifts during HTTP upload never delete newly recorded events.
	var body bytes.Buffer
	count := 0
	var maxSentSeq uint64
	for _, entry := range r.pending {
		if count > 0 && body.Len()+len(entry.line)+1 > MaxUploadBodyBytes {
			break
		}
		body.Write(entry.line)
		body.WriteByte('\n')
		maxSentSeq = entry.seq
		count++
	}
	client := r.httpClient
	endpoint := fmt.Sprintf("https://%s/v1/ingest", net.JoinHostPort(r.relayAddr, strconv.Itoa(r.telemetryPort)))
	token := r.authToken
	role := r.role
	nodeID := r.nodeID
	r.mu.Unlock()

	if count == 0 {
		return nil
	}

	err := uploadSignedBatch(ctx, client, endpoint, token, role, nodeID, body.Bytes())
	if err != nil {
		r.uploadErrorCount.Add(1)
		var httpErr *ingestHTTPError
		if errors.As(err, &httpErr) && httpErr.isPermanentClientRejection() {
			// Drop poison-pill batch rejected permanently by server (400/413/422) so subsequent events are not blocked.
			r.mu.Lock()
			r.prunePendingUpToLocked(maxSentSeq)
			r.mu.Unlock()
			r.droppedCount.Add(uint64(count))
		}
		return err
	}

	r.mu.Lock()
	r.prunePendingUpToLocked(maxSentSeq)
	r.mu.Unlock()
	return nil
}

// SignPayload computes hex(HMAC-SHA256(authToken, ts + "\n" + body)).
func SignPayload(authToken, timestamp string, body []byte) string {
	mac := hmac.New(sha256.New, []byte(authToken))
	_, _ = mac.Write([]byte(timestamp))
	_, _ = mac.Write([]byte{'\n'})
	_, _ = mac.Write(body)
	return hex.EncodeToString(mac.Sum(nil))
}

func buildPinnedHTTPClient(serverName, caCertPEM string, timeout time.Duration) (*http.Client, error) {
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM([]byte(strings.TrimSpace(caCertPEM))) {
		return nil, fmt.Errorf("invalid pinned TLS CA PEM")
	}
	tr := &http.Transport{
		TLSClientConfig: &tls.Config{
			RootCAs:            pool,
			ServerName:         strings.TrimSpace(serverName),
			InsecureSkipVerify: false,
			MinVersion:         tls.VersionTLS12,
		},
		DisableKeepAlives: true,
		DialContext: (&net.Dialer{
			Timeout: timeout,
		}).DialContext,
		TLSHandshakeTimeout: timeout,
	}
	return &http.Client{
		Transport: tr,
		Timeout:   timeout,
	}, nil
}

func uploadSignedBatch(ctx context.Context, client *http.Client, endpoint, authToken, role, nodeID string, body []byte) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return err
	}
	ts := strconv.FormatInt(time.Now().UTC().Unix(), 10)
	sig := SignPayload(authToken, ts, body)
	req.Header.Set("Content-Type", "application/x-ndjson")
	req.Header.Set("X-FRDP-Timestamp", ts)
	req.Header.Set("X-FRDP-Signature", sig)
	req.Header.Set("X-FRDP-Role", role)
	req.Header.Set("X-FRDP-Node", nodeID)

	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return &ingestHTTPError{statusCode: resp.StatusCode}
	}
	return nil
}

// ProbeIngestEndpoint sends an authenticated empty POST /v1/ingest over pinned TLS
// to verify external reachability, certificate pinning, and AuthToken HMAC acceptance.
func ProbeIngestEndpoint(ctx context.Context, relayAddr string, port int, authToken, caCertPEM string, timeout time.Duration) (ok bool, latencyMs int64, errMsg string) {
	if strings.TrimSpace(relayAddr) == "" || port <= 0 {
		return false, 0, "无效的汇聚端口"
	}
	if timeout <= 0 {
		timeout = 4 * time.Second
	}
	client, err := buildPinnedHTTPClient(relayAddr, caCertPEM, timeout)
	if err != nil {
		return false, 0, err.Error()
	}
	defer client.CloseIdleConnections()

	pctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	endpoint := fmt.Sprintf("https://%s/v1/ingest", net.JoinHostPort(strings.TrimSpace(relayAddr), strconv.Itoa(port)))
	start := time.Now()
	err = uploadSignedBatch(pctx, client, endpoint, strings.TrimSpace(authToken), "probe", "frdp-probe", nil)
	elapsed := time.Since(start).Milliseconds()
	if err != nil {
		return false, elapsed, err.Error()
	}
	return true, elapsed, ""
}
