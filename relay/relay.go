package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"
)

const (
	defaultJanitorInterval  = 5 * time.Second
	minMaxStoredResponses   = 1024
	deviceTokenGracePeriod  = 10 * time.Minute
	maxRotateTokenBodyBytes = 8192
	defaultMaxMirrorEvents  = 120
	defaultMirrorEventTTL   = 10 * time.Second
)

type persistedTokenState struct {
	Version           int    `json:"v"`
	DeviceToken       string `json:"device_token"`
	PreviousToken     string `json:"previous_device_token,omitempty"`
	PreviousExpiresAt int64  `json:"previous_expires_at,omitempty"`
	RotatedAt         int64  `json:"rotated_at"`
}

type rotateDeviceTokenRequest struct {
	NewDeviceToken string `json:"new_device_token"`
}

type queuedEnvelope struct {
	taskID    string
	payload   []byte
	expiresAt time.Time
}

type queuedEvent struct {
	taskID    string
	payload   []byte
	expiresAt time.Time
}

type storedResponse struct {
	payload   []byte
	expiresAt time.Time
}

type taskWaiter struct {
	ch        chan []byte
	expiresAt time.Time
}

type deviceConn struct {
	id        uint64
	deviceID  string
	conn      *websocket.Conn
	ctx       context.Context
	cancel    context.CancelFunc
	sendCh    chan []byte
	closeOnce sync.Once
}

func (dc *deviceConn) enqueueSend(payload []byte) bool {
	select {
	case <-dc.ctx.Done():
		return false
	default:
	}
	select {
	case dc.sendCh <- payload:
		return true
	case <-dc.ctx.Done():
		return false
	default:
		return false
	}
}

func (dc *deviceConn) closeWith(code websocket.StatusCode, reason string) {
	dc.closeOnce.Do(func() {
		dc.cancel()
		_ = dc.conn.Close(code, reason)
	})
}

// RelayServer is a blind in-memory ciphertext relay for Phase 1 phone-executor.
// It routes outer envelopes strictly by metadata, never decrypts payloads,
// never persists to disk, and burns queued envelopes on delivery or TTL expiry.
type RelayServer struct {
	cfg                Config
	logger             *log.Logger
	ttl                time.Duration
	eventTTL           time.Duration
	maxEvents          int
	pingInterval       time.Duration
	pongTimeout        time.Duration
	readTimeout        time.Duration
	writeTimeout       time.Duration
	janitorInterval    time.Duration
	maxStoredResponses int

	now        func() time.Time
	limiter    *rateLimiter
	nextConnID atomic.Uint64
	closedCh   chan struct{}

	tokenMu            sync.RWMutex
	deviceToken        string
	prevDeviceToken    string
	prevTokenExpiresAt time.Time

	mu           sync.Mutex
	closed       bool
	devices      map[string]*deviceConn
	queues       map[string][]*queuedEnvelope
	waiters      map[string]*taskWaiter
	responses    map[string]*storedResponse
	pendingTasks map[string]time.Time
	events             []*queuedEvent
	eventNotify        chan struct{}
	mirrorEvents       []*queuedEvent
	mirrorEventNotify  chan struct{}
}

// NewRelayServer constructs a RelayServer with safe defaults for any unset limits.
func NewRelayServer(cfg Config, logger *log.Logger) *RelayServer {
	if cfg.DeviceToken == "" && cfg.PhoneToken != "" {
		cfg.DeviceToken = cfg.PhoneToken
	}
	cfg.PhoneToken = ""

	if cfg.QueueTTLSeconds <= 0 || cfg.QueueTTLSeconds > maxQueueTTLSeconds {
		cfg.QueueTTLSeconds = defaultQueueTTLSeconds
	}
	if cfg.MaxQueuePerDevice <= 0 {
		cfg.MaxQueuePerDevice = defaultMaxQueuePerDevice
	}
	if cfg.EventQueueTTLSeconds <= 0 || cfg.EventQueueTTLSeconds > maxEventQueueTTLSeconds {
		cfg.EventQueueTTLSeconds = defaultEventQueueTTLSeconds
	}
	if cfg.MaxEventQueue <= 0 {
		cfg.MaxEventQueue = defaultMaxEventQueue
	}
	if cfg.MaxEnvelopeBytes <= 0 {
		cfg.MaxEnvelopeBytes = defaultMaxEnvelopeBytes
	}
	if cfg.MaxConnections <= 0 {
		cfg.MaxConnections = defaultMaxConnections
	}
	if cfg.MaxWaitMS <= 0 || cfg.MaxWaitMS > defaultMaxWaitMS {
		cfg.MaxWaitMS = defaultMaxWaitMS
	}
	if cfg.RateLimitRPS <= 0 {
		cfg.RateLimitRPS = defaultRateLimitRPS
	}
	if cfg.RateLimitBurst <= 0 {
		cfg.RateLimitBurst = defaultRateLimitBurst
	}
	if cfg.PongTimeoutSeconds <= 0 {
		cfg.PongTimeoutSeconds = defaultPongTimeoutSeconds
	}
	if cfg.ReadTimeoutSeconds <= 0 {
		cfg.ReadTimeoutSeconds = defaultReadTimeoutSeconds
	}
	if cfg.WriteTimeoutSeconds <= 0 {
		cfg.WriteTimeoutSeconds = defaultWriteTimeoutSeconds
	}
	if logger == nil {
		logger = log.New(io.Discard, "", 0)
	}

	maxStored := cfg.MaxQueuePerDevice * cfg.MaxConnections
	if maxStored < minMaxStoredResponses {
		maxStored = minMaxStoredResponses
	}

	nowFn := time.Now
	srv := &RelayServer{
		cfg:                cfg,
		logger:             logger,
		ttl:                time.Duration(cfg.QueueTTLSeconds) * time.Second,
		eventTTL:           time.Duration(cfg.EventQueueTTLSeconds) * time.Second,
		maxEvents:          cfg.MaxEventQueue,
		pingInterval:       time.Duration(cfg.PingIntervalSeconds) * time.Second,
		pongTimeout:        time.Duration(cfg.PongTimeoutSeconds) * time.Second,
		readTimeout:        time.Duration(cfg.ReadTimeoutSeconds) * time.Second,
		writeTimeout:       time.Duration(cfg.WriteTimeoutSeconds) * time.Second,
		janitorInterval:    defaultJanitorInterval,
		maxStoredResponses: maxStored,
		now:                nowFn,
		limiter:            newRateLimiter(cfg.RateLimitRPS, cfg.RateLimitBurst, nowFn),
		closedCh:           make(chan struct{}),
		deviceToken:        cfg.DeviceToken,
		devices:            make(map[string]*deviceConn),
		queues:             make(map[string][]*queuedEnvelope),
		waiters:            make(map[string]*taskWaiter),
		responses:          make(map[string]*storedResponse),
		pendingTasks:       make(map[string]time.Time),
		eventNotify:        make(chan struct{}),
		mirrorEventNotify:  make(chan struct{}),
	}
	srv.loadTokenStateFromDisk()
	return srv
}

func (s *RelayServer) setClockForTest(fn func() time.Time) {
	s.mu.Lock()
	s.now = fn
	s.mu.Unlock()

	s.limiter.mu.Lock()
	s.limiter.now = fn
	s.limiter.mu.Unlock()
}

// StartJanitor launches a background goroutine that purges expired envelopes,
// expired response buffers, and idle rate-limiter buckets until ctx is canceled.
func (s *RelayServer) StartJanitor(ctx context.Context) {
	interval := s.janitorInterval
	if interval <= 0 {
		interval = defaultJanitorInterval
	}
	go func() {
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				s.cleanupExpired()
				s.limiter.Cleanup(defaultBucketIdleTTL)
			}
		}
	}()
}

// Close terminates all active device WebSocket connections and wipes in-memory buffers.
func (s *RelayServer) Close() {
	s.mu.Lock()
	active := make([]*deviceConn, 0, len(s.devices))
	for id, dc := range s.devices {
		active = append(active, dc)
		delete(s.devices, id)
	}
	for id, items := range s.queues {
		for _, item := range items {
			clear(item.payload)
		}
		delete(s.queues, id)
	}
	for id, resp := range s.responses {
		clear(resp.payload)
		delete(s.responses, id)
	}
	clear(s.pendingTasks)
	clear(s.waiters)
	for i, ev := range s.events {
		clear(ev.payload)
		s.events[i] = nil
	}
	s.events = nil
	for i, ev := range s.mirrorEvents {
		clear(ev.payload)
		s.mirrorEvents[i] = nil
	}
	s.mirrorEvents = nil
	if !s.closed {
		s.closed = true
		close(s.closedCh)
	}
	s.mu.Unlock()

	for _, dc := range active {
		dc.closeWith(websocket.StatusGoingAway, "server shutting down")
	}
}

func (s *RelayServer) cleanupExpired() {
	now := s.now()
	s.mu.Lock()
	s.cleanupExpiredLocked(now)
	s.mu.Unlock()

	s.tokenMu.Lock()
	if s.prevDeviceToken != "" && !now.Before(s.prevTokenExpiresAt) {
		s.prevDeviceToken = ""
		s.prevTokenExpiresAt = time.Time{}
	}
	s.tokenMu.Unlock()
}

func (s *RelayServer) cleanupExpiredLocked(now time.Time) {
	for deviceID, items := range s.queues {
		kept := items[:0]
		for _, item := range items {
			if now.Before(item.expiresAt) {
				kept = append(kept, item)
			} else {
				clear(item.payload)
			}
		}
		if len(kept) == 0 {
			delete(s.queues, deviceID)
		} else {
			s.queues[deviceID] = kept
		}
	}

	for taskID, resp := range s.responses {
		if !now.Before(resp.expiresAt) {
			clear(resp.payload)
			delete(s.responses, taskID)
		}
	}

	for taskID, exp := range s.pendingTasks {
		if !now.Before(exp) {
			delete(s.pendingTasks, taskID)
		}
	}

	for taskID, w := range s.waiters {
		if !now.Before(w.expiresAt) {
			delete(s.waiters, taskID)
		}
	}

	if len(s.events) > 0 {
		kept := s.events[:0]
		for _, ev := range s.events {
			if now.Before(ev.expiresAt) {
				kept = append(kept, ev)
			} else {
				clear(ev.payload)
			}
		}
		for i := len(kept); i < len(s.events); i++ {
			s.events[i] = nil
		}
		if len(kept) == 0 {
			s.events = nil
		} else {
			s.events = kept
		}
	}

	if len(s.mirrorEvents) > 0 {
		kept := s.mirrorEvents[:0]
		for _, ev := range s.mirrorEvents {
			if now.Before(ev.expiresAt) {
				kept = append(kept, ev)
			} else {
				clear(ev.payload)
			}
		}
		for i := len(kept); i < len(s.mirrorEvents); i++ {
			s.mirrorEvents[i] = nil
		}
		if len(kept) == 0 {
			s.mirrorEvents = nil
		} else {
			s.mirrorEvents = kept
		}
	}
}

// Handler returns the HTTP handler exposing the minimal protocol.md Section 7 surface
// plus Phase 3 APK update and device_token rotation endpoints.
func (s *RelayServer) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", s.handleHealthz)
	mux.HandleFunc("GET /v1/ws", s.handleWS)
	mux.HandleFunc("POST /v1/tasks", s.handlePostTask)
	mux.HandleFunc("GET /v1/tasks/{task_id}/response", s.handleGetTaskResponse)
	mux.HandleFunc("GET /v1/events", s.handleGetEvents)
	mux.HandleFunc("GET /updates/app.apk", s.handleGetUpdateAPK)
	mux.HandleFunc("POST /admin/rotate-device-token", s.handleRotateDeviceToken)
	return mux
}

func (s *RelayServer) handleHealthz(w http.ResponseWriter, r *http.Request) {
	s.writeRawJSON(w, http.StatusOK, []byte(`{"ok":true}`))
}

func (s *RelayServer) authenticateBrainAndLimit(w http.ResponseWriter, r *http.Request) bool {
	return s.authenticateWithValidator(w, r, func(tok string) bool {
		return constantTimeTokenEqual(tok, s.cfg.BrainToken)
	})
}

func (s *RelayServer) authenticateDeviceAndLimit(w http.ResponseWriter, r *http.Request) bool {
	return s.authenticateWithValidator(w, r, s.isValidDeviceToken)
}

func (s *RelayServer) isValidDeviceToken(tok string) bool {
	if tok == "" {
		return false
	}
	now := s.now()
	s.tokenMu.RLock()
	cur := s.deviceToken
	prev := s.prevDeviceToken
	prevExp := s.prevTokenExpiresAt
	s.tokenMu.RUnlock()

	if constantTimeTokenEqual(tok, cur) {
		return true
	}
	if prev != "" && now.Before(prevExp) && constantTimeTokenEqual(tok, prev) {
		return true
	}
	return false
}

func (s *RelayServer) authenticateWithValidator(w http.ResponseWriter, r *http.Request, validFn func(string) bool) bool {
	ip := clientIP(r, s.cfg.TrustProxyHeaders)
	if !s.limiter.Allow("ip:" + ip) {
		w.Header().Set("Retry-After", "1")
		s.writeErrorJSON(w, http.StatusTooManyRequests, "ERR_RATE_LIMITED", "rate limit exceeded")
		return false
	}

	tok, ok := extractBearerToken(r)
	if !ok || !validFn(tok) {
		s.logger.Printf("auth failed path=%s remote=%s", r.URL.Path, ip)
		w.Header().Set("WWW-Authenticate", `Bearer realm="phone-relay"`)
		s.writeErrorJSON(w, http.StatusUnauthorized, "ERR_UNAUTHORIZED", "unauthorized")
		return false
	}

	if !s.limiter.Allow(tokenRateKey(tok)) {
		w.Header().Set("Retry-After", "1")
		s.writeErrorJSON(w, http.StatusTooManyRequests, "ERR_RATE_LIMITED", "rate limit exceeded")
		return false
	}
	return true
}

func (s *RelayServer) handleWS(w http.ResponseWriter, r *http.Request) {
	if !s.authenticateDeviceAndLimit(w, r) {
		return
	}

	deviceID := r.URL.Query().Get("device_id")
	if !isValidSafeID(deviceID, 1, 64) {
		s.writeErrorJSON(w, http.StatusBadRequest, "ERR_INVALID_PARAMS", "invalid or missing device_id")
		return
	}

	s.mu.Lock()
	_, replacing := s.devices[deviceID]
	atLimit := !replacing && len(s.devices) >= s.cfg.MaxConnections
	s.mu.Unlock()
	if atLimit {
		s.writeErrorJSON(w, http.StatusServiceUnavailable, "ERR_MAX_CONNECTIONS", "connection limit reached")
		return
	}

	conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{
		CompressionMode: websocket.CompressionDisabled,
	})
	if err != nil {
		s.logger.Printf("ws accept failed device_id=%s remote=%s", deviceID, clientIP(r, s.cfg.TrustProxyHeaders))
		return
	}
	conn.SetReadLimit(int64(s.cfg.MaxEnvelopeBytes))

	connCtx, cancel := context.WithCancel(r.Context())
	sendCap := s.cfg.MaxQueuePerDevice
	if sendCap < 32 {
		sendCap = 32
	}
	dc := &deviceConn{
		id:       s.nextConnID.Add(1),
		deviceID: deviceID,
		conn:     conn,
		ctx:      connCtx,
		cancel:   cancel,
		sendCh:   make(chan []byte, sendCap),
	}

	s.mu.Lock()
	if _, exists := s.devices[deviceID]; !exists && len(s.devices) >= s.cfg.MaxConnections {
		s.mu.Unlock()
		dc.closeWith(websocket.StatusGoingAway, "connection limit reached")
		return
	}
	old := s.devices[deviceID]
	s.devices[deviceID] = dc

	now := s.now()
	var queuedPayloads [][]byte
	if items := s.queues[deviceID]; len(items) > 0 {
		delete(s.queues, deviceID)
		for _, item := range items {
			if now.Before(item.expiresAt) {
				queuedPayloads = append(queuedPayloads, item.payload)
			} else {
				clear(item.payload)
			}
		}
	}
	s.mu.Unlock()

	if old != nil {
		s.logger.Printf("ws replacing existing connection device_id=%s", deviceID)
		go old.closeWith(websocket.StatusGoingAway, "replaced by new connection")
	} else {
		s.logger.Printf("ws connected device_id=%s", deviceID)
	}

	var wg sync.WaitGroup
	defer wg.Wait()
	defer func() {
		dc.cancel()
		_ = conn.CloseNow()
		s.unregisterDevice(dc)
		s.logger.Printf("ws disconnected device_id=%s", deviceID)
	}()

	wg.Add(1)
	go func() {
		defer wg.Done()
		s.runDeviceWriteLoop(dc)
	}()

	if s.pingInterval > 0 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			s.runDevicePingLoop(dc)
		}()
	}

	// Drain queued requests on connect (burn-after-delivery).
	failedSend := false
	for _, payload := range queuedPayloads {
		if failedSend || !dc.enqueueSend(payload) {
			failedSend = true
			clear(payload)
		}
	}

	for {
		msgType, raw, err := conn.Read(connCtx)
		if err != nil {
			status := websocket.CloseStatus(err)
			if !errors.Is(err, context.Canceled) &&
				status != websocket.StatusNormalClosure &&
				status != websocket.StatusGoingAway {
				s.logger.Printf("ws read error device_id=%s close_status=%d", deviceID, status)
			}
			return
		}
		if msgType != websocket.MessageText {
			s.logger.Printf("ws ignored non-text message device_id=%s bytes=%d", deviceID, len(raw))
			continue
		}
		s.handleDeviceMessage(deviceID, raw)
	}
}

func (s *RelayServer) unregisterDevice(dc *deviceConn) {
	s.mu.Lock()
	if current, ok := s.devices[dc.deviceID]; ok && current == dc {
		delete(s.devices, dc.deviceID)
	}
	s.mu.Unlock()
}

func (s *RelayServer) runDeviceWriteLoop(dc *deviceConn) {
	for {
		select {
		case <-dc.ctx.Done():
			return
		case payload := <-dc.sendCh:
			writeCtx, cancel := context.WithTimeout(dc.ctx, s.writeTimeout)
			err := dc.conn.Write(writeCtx, websocket.MessageText, payload)
			cancel()
			clear(payload)
			if err != nil {
				dc.closeWith(websocket.StatusGoingAway, "write failed")
				return
			}
		}
	}
}

func (s *RelayServer) runDevicePingLoop(dc *deviceConn) {
	ticker := time.NewTicker(s.pingInterval)
	defer ticker.Stop()
	for {
		select {
		case <-dc.ctx.Done():
			return
		case <-ticker.C:
			pingCtx, cancel := context.WithTimeout(dc.ctx, s.pongTimeout)
			err := dc.conn.Ping(pingCtx)
			cancel()
			if err != nil {
				s.logger.Printf("ws ping failed device_id=%s", dc.deviceID)
				dc.closeWith(websocket.StatusGoingAway, "ping timeout")
				return
			}
		}
	}
}

func (s *RelayServer) handleDeviceMessage(deviceID string, raw []byte) {
	meta, err := parseAndValidateEnvelope(raw, msgTypeResponse, msgTypeEventUIChanged, msgTypeEventNotification, msgTypeEventMirrorChunk)
	if err != nil {
		s.logger.Printf("ws dropped invalid envelope device_id=%s bytes=%d reason=%s", deviceID, len(raw), err.Error())
		return
	}
	if meta.SenderID != deviceID {
		s.logger.Printf("ws dropped spoofed sender_id device_id=%s task_id=%s", deviceID, meta.TaskID)
		return
	}

	payload := append([]byte(nil), raw...)

	if meta.MsgType == msgTypeEventMirrorChunk {
		s.enqueueMirrorEvent(meta, payload)
		return
	}
	if meta.MsgType == msgTypeEventUIChanged || meta.MsgType == msgTypeEventNotification {
		s.enqueueEvent(meta, payload)
		return
	}

	s.mu.Lock()
	if w, ok := s.waiters[meta.TaskID]; ok {
		delete(s.waiters, meta.TaskID)
		delete(s.pendingTasks, meta.TaskID)
		select {
		case w.ch <- payload:
		default:
			clear(payload)
		}
		s.mu.Unlock()
		return
	}

	now := s.now()
	if len(s.responses) >= s.maxStoredResponses {
		s.cleanupExpiredLocked(now)
	}
	if len(s.responses) >= s.maxStoredResponses {
		clear(payload)
		s.mu.Unlock()
		s.logger.Printf("ws dropped response buffer full device_id=%s task_id=%s", deviceID, meta.TaskID)
		return
	}

	if prev, exists := s.responses[meta.TaskID]; exists {
		clear(prev.payload)
	}
	s.responses[meta.TaskID] = &storedResponse{
		payload:   payload,
		expiresAt: now.Add(s.ttl),
	}
	delete(s.pendingTasks, meta.TaskID)
	s.mu.Unlock()
}

func (s *RelayServer) handlePostTask(w http.ResponseWriter, r *http.Request) {
	if !s.authenticateBrainAndLimit(w, r) {
		return
	}

	waitMS := 0
	if rawWait := r.URL.Query().Get("wait_ms"); rawWait != "" {
		parsed, err := strconv.Atoi(rawWait)
		if err != nil || parsed < 0 || parsed > s.cfg.MaxWaitMS {
			s.writeErrorJSON(w, http.StatusBadRequest, "ERR_INVALID_PARAMS", "wait_ms must be between 0 and max_wait_ms")
			return
		}
		waitMS = parsed
	}

	rc := http.NewResponseController(w)
	_ = rc.SetReadDeadline(time.Now().Add(s.readTimeout))
	_ = rc.SetWriteDeadline(time.Now().Add(time.Duration(waitMS)*time.Millisecond + s.writeTimeout))

	raw, err := io.ReadAll(io.LimitReader(r.Body, int64(s.cfg.MaxEnvelopeBytes)+1))
	if err != nil {
		s.writeErrorJSON(w, http.StatusBadRequest, "ERR_INVALID_PARAMS", "failed to read request body")
		return
	}
	if len(raw) > s.cfg.MaxEnvelopeBytes {
		clear(raw)
		s.writeErrorJSON(w, http.StatusRequestEntityTooLarge, "ERR_INVALID_PARAMS", "envelope exceeds max_envelope_bytes")
		return
	}

	meta, err := parseAndValidateEnvelope(raw, msgTypeRequest)
	if err != nil {
		clear(raw)
		s.writeErrorJSON(w, http.StatusBadRequest, "ERR_INVALID_PARAMS", err.Error())
		return
	}

	s.mu.Lock()
	now := s.now()
	if exp, ok := s.pendingTasks[meta.TaskID]; ok && !now.Before(exp) {
		delete(s.pendingTasks, meta.TaskID)
	}
	if resp, ok := s.responses[meta.TaskID]; ok && !now.Before(resp.expiresAt) {
		clear(resp.payload)
		delete(s.responses, meta.TaskID)
	}
	if tw, ok := s.waiters[meta.TaskID]; ok && !now.Before(tw.expiresAt) {
		delete(s.waiters, meta.TaskID)
	}

	if _, dupPending := s.pendingTasks[meta.TaskID]; dupPending {
		s.mu.Unlock()
		clear(raw)
		s.writeErrorJSON(w, http.StatusConflict, "ERR_REPLAY_DETECTED", "duplicate active task_id")
		return
	}
	if _, dupResp := s.responses[meta.TaskID]; dupResp {
		s.mu.Unlock()
		clear(raw)
		s.writeErrorJSON(w, http.StatusConflict, "ERR_REPLAY_DETECTED", "duplicate active task_id")
		return
	}
	if _, dupWaiter := s.waiters[meta.TaskID]; dupWaiter {
		s.mu.Unlock()
		clear(raw)
		s.writeErrorJSON(w, http.StatusConflict, "ERR_REPLAY_DETECTED", "duplicate active task_id")
		return
	}

	expiresAt := now.Add(s.ttl)
	s.pendingTasks[meta.TaskID] = expiresAt

	var waiterCh chan []byte
	if waitMS > 0 {
		waiterCh = make(chan []byte, 1)
		s.waiters[meta.TaskID] = &taskWaiter{
			ch:        waiterCh,
			expiresAt: expiresAt,
		}
	}

	dc := s.devices[meta.RecipientID]
	pushed := false
	if dc != nil {
		pushed = dc.enqueueSend(raw)
	}
	if !pushed {
		// Prune expired items in this device's queue before checking cap.
		existing := s.queues[meta.RecipientID]
		kept := existing[:0]
		for _, item := range existing {
			if now.Before(item.expiresAt) {
				kept = append(kept, item)
			} else {
				clear(item.payload)
			}
		}
		if len(kept) >= s.cfg.MaxQueuePerDevice {
			s.queues[meta.RecipientID] = kept
			delete(s.pendingTasks, meta.TaskID)
			delete(s.waiters, meta.TaskID)
			s.mu.Unlock()
			clear(raw)
			s.writeErrorJSON(w, http.StatusServiceUnavailable, "ERR_QUEUE_FULL", "device queue is full")
			return
		}
		s.queues[meta.RecipientID] = append(kept, &queuedEnvelope{
			taskID:    meta.TaskID,
			payload:   raw,
			expiresAt: expiresAt,
		})
	}
	deviceOnline := dc != nil && pushed
	s.mu.Unlock()

	if waitMS == 0 {
		s.writeJSON(w, http.StatusAccepted, map[string]any{
			"status":        "pending",
			"task_id":       meta.TaskID,
			"device_online": deviceOnline,
		})
		return
	}

	timer := time.NewTimer(time.Duration(waitMS) * time.Millisecond)
	defer timer.Stop()

	select {
	case respPayload := <-waiterCh:
		s.writeRawJSON(w, http.StatusOK, respPayload)
		clear(respPayload)
		return

	case <-timer.C:
		s.mu.Lock()
		delete(s.waiters, meta.TaskID)
		select {
		case respPayload := <-waiterCh:
			s.mu.Unlock()
			s.writeRawJSON(w, http.StatusOK, respPayload)
			clear(respPayload)
			return
		default:
		}
		_, onlineNow := s.devices[meta.RecipientID]
		s.mu.Unlock()

		respBody := map[string]any{
			"status":        "pending",
			"task_id":       meta.TaskID,
			"code":          "ERR_RELAY_TIMEOUT",
			"device_online": onlineNow,
		}
		if !onlineNow {
			respBody["reason"] = "device_offline"
		}
		s.writeJSON(w, http.StatusAccepted, respBody)
		return

	case <-r.Context().Done():
		s.mu.Lock()
		delete(s.waiters, meta.TaskID)
		select {
		case respPayload := <-waiterCh:
			if len(s.responses) < s.maxStoredResponses {
				s.responses[meta.TaskID] = &storedResponse{
					payload:   respPayload,
					expiresAt: s.now().Add(s.ttl),
				}
				delete(s.pendingTasks, meta.TaskID)
			} else {
				clear(respPayload)
			}
		default:
		}
		s.mu.Unlock()
		return
	}
}

func (s *RelayServer) handleGetTaskResponse(w http.ResponseWriter, r *http.Request) {
	if !s.authenticateBrainAndLimit(w, r) {
		return
	}

	rc := http.NewResponseController(w)
	_ = rc.SetWriteDeadline(time.Now().Add(s.writeTimeout))

	taskID := r.PathValue("task_id")
	if !isValidSafeID(taskID, 8, 64) {
		s.writeErrorJSON(w, http.StatusBadRequest, "ERR_INVALID_PARAMS", "invalid task_id")
		return
	}

	s.mu.Lock()
	now := s.now()
	if stored, ok := s.responses[taskID]; ok {
		delete(s.responses, taskID)
		delete(s.pendingTasks, taskID)
		if now.Before(stored.expiresAt) {
			s.mu.Unlock()
			s.writeRawJSON(w, http.StatusOK, stored.payload)
			clear(stored.payload)
			return
		}
		clear(stored.payload)
	}
	if exp, ok := s.pendingTasks[taskID]; ok {
		if now.Before(exp) {
			s.mu.Unlock()
			s.writeJSON(w, http.StatusAccepted, map[string]any{
				"status":  "pending",
				"task_id": taskID,
			})
			return
		}
		delete(s.pendingTasks, taskID)
	}
	s.mu.Unlock()

	s.writeErrorJSON(w, http.StatusNotFound, "ERR_RELAY_TIMEOUT", "task not found or expired")
}

func (s *RelayServer) enqueueEvent(meta EnvelopeMeta, payload []byte) {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		clear(payload)
		return
	}

	now := s.now()
	kept := s.events[:0]
	for _, ev := range s.events {
		if now.Before(ev.expiresAt) {
			kept = append(kept, ev)
		} else {
			clear(ev.payload)
		}
	}

	dropped := 0
	if len(kept) >= s.maxEvents {
		dropped = len(kept) - s.maxEvents + 1
		for i := 0; i < dropped; i++ {
			clear(kept[i].payload)
		}
		copy(kept, kept[dropped:])
		for i := len(kept) - dropped; i < len(kept); i++ {
			kept[i] = nil
		}
		kept = kept[:len(kept)-dropped]
	}

	kept = append(kept, &queuedEvent{
		taskID:    meta.TaskID,
		payload:   payload,
		expiresAt: now.Add(s.eventTTL),
	})
	s.events = kept

	if s.eventNotify != nil {
		close(s.eventNotify)
		s.eventNotify = make(chan struct{})
	}
	s.mu.Unlock()

	if dropped > 0 {
		s.logger.Printf("event queue overflow dropped_oldest=%d device_id=%s task_id=%s", dropped, meta.SenderID, meta.TaskID)
	}
}

func (s *RelayServer) enqueueMirrorEvent(meta EnvelopeMeta, payload []byte) {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		clear(payload)
		return
	}
	now := s.now()
	kept := s.mirrorEvents[:0]
	for _, ev := range s.mirrorEvents {
		if now.Before(ev.expiresAt) {
			kept = append(kept, ev)
		} else {
			clear(ev.payload)
		}
	}
	dropped := 0
	if len(kept) >= defaultMaxMirrorEvents {
		dropped = len(kept) - defaultMaxMirrorEvents + 1
		for i := 0; i < dropped; i++ {
			clear(kept[i].payload)
		}
		copy(kept, kept[dropped:])
		for i := len(kept) - dropped; i < len(kept); i++ {
			kept[i] = nil
		}
		kept = kept[:len(kept)-dropped]
	}
	kept = append(kept, &queuedEvent{
		taskID:    meta.TaskID,
		payload:   payload,
		expiresAt: now.Add(defaultMirrorEventTTL),
	})
	s.mirrorEvents = kept
	if s.mirrorEventNotify != nil {
		close(s.mirrorEventNotify)
		s.mirrorEventNotify = make(chan struct{})
	}
	s.mu.Unlock()
	if dropped > 0 {
		s.logger.Printf("mirror queue overflow dropped_oldest=%d device_id=%s", dropped, meta.SenderID)
	}
}

func (s *RelayServer) drainEventsLocked(now time.Time) [][]byte {
	if len(s.events) == 0 {
		return nil
	}
	out := make([][]byte, 0, len(s.events))
	for i, ev := range s.events {
		if now.Before(ev.expiresAt) {
			out = append(out, ev.payload)
		} else {
			clear(ev.payload)
		}
		s.events[i] = nil
	}
	s.events = nil
	return out
}

func (s *RelayServer) drainMirrorEventsLocked(now time.Time) [][]byte {
	if len(s.mirrorEvents) == 0 {
		return nil
	}
	out := make([][]byte, 0, len(s.mirrorEvents))
	for i, ev := range s.mirrorEvents {
		if now.Before(ev.expiresAt) {
			out = append(out, ev.payload)
		} else {
			clear(ev.payload)
		}
		s.mirrorEvents[i] = nil
	}
	s.mirrorEvents = nil
	return out
}

func (s *RelayServer) handleGetEvents(w http.ResponseWriter, r *http.Request) {
	if !s.authenticateBrainAndLimit(w, r) {
		return
	}

	isMirrorStream := r.URL.Query().Get("stream") == "mirror"
	drainFn := func(now time.Time) [][]byte {
		if isMirrorStream {
			return s.drainMirrorEventsLocked(now)
		}
		return s.drainEventsLocked(now)
	}
	notifyChLocked := func() chan struct{} {
		if isMirrorStream {
			return s.mirrorEventNotify
		}
		return s.eventNotify
	}

	waitMS := 0
	if rawWait := r.URL.Query().Get("wait_ms"); rawWait != "" {
		parsed, err := strconv.Atoi(rawWait)
		if err != nil || parsed < 0 || parsed > s.cfg.MaxWaitMS {
			s.writeErrorJSON(w, http.StatusBadRequest, "ERR_INVALID_PARAMS", "wait_ms must be between 0 and max_wait_ms")
			return
		}
		waitMS = parsed
	}

	rc := http.NewResponseController(w)
	_ = rc.SetWriteDeadline(time.Now().Add(time.Duration(waitMS)*time.Millisecond + s.writeTimeout))

	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		s.writeRawJSON(w, http.StatusOK, []byte("[]"))
		return
	}
	out := drainFn(s.now())
	if len(out) > 0 {
		s.mu.Unlock()
		s.writeEventArray(w, out)
		return
	}
	if waitMS == 0 {
		s.mu.Unlock()
		s.writeRawJSON(w, http.StatusOK, []byte("[]"))
		return
	}
	notify := notifyChLocked()
	s.mu.Unlock()

	timer := time.NewTimer(time.Duration(waitMS) * time.Millisecond)
	defer timer.Stop()

	for {
		select {
		case <-notify:
			s.mu.Lock()
			if s.closed {
				s.mu.Unlock()
				s.writeRawJSON(w, http.StatusOK, []byte("[]"))
				return
			}
			out := drainFn(s.now())
			if len(out) > 0 {
				s.mu.Unlock()
				s.writeEventArray(w, out)
				return
			}
			notify = notifyChLocked()
			s.mu.Unlock()

		case <-timer.C:
			s.mu.Lock()
			out := drainFn(s.now())
			s.mu.Unlock()
			if len(out) > 0 {
				s.writeEventArray(w, out)
				return
			}
			s.writeRawJSON(w, http.StatusOK, []byte("[]"))
			return

		case <-r.Context().Done():
			return

		case <-s.closedCh:
			s.writeRawJSON(w, http.StatusOK, []byte("[]"))
			return
		}
	}
}

func (s *RelayServer) writeEventArray(w http.ResponseWriter, payloads [][]byte) {
	totalLen := 2 // '[' and ']'
	for i, p := range payloads {
		trimmed := bytes.TrimSpace(p)
		totalLen += len(trimmed)
		if i > 0 {
			totalLen++
		}
	}
	var buf bytes.Buffer
	buf.Grow(totalLen)
	buf.WriteByte('[')
	for i, p := range payloads {
		if i > 0 {
			buf.WriteByte(',')
		}
		buf.Write(bytes.TrimSpace(p))
		clear(p)
	}
	buf.WriteByte(']')
	raw := buf.Bytes()
	s.writeRawJSON(w, http.StatusOK, raw)
	clear(raw)
}

func (s *RelayServer) handleGetUpdateAPK(w http.ResponseWriter, r *http.Request) {
	if !s.authenticateDeviceAndLimit(w, r) {
		return
	}

	apkPath := strings.TrimSpace(s.cfg.UpdateAPKPath)
	if apkPath == "" {
		s.writeErrorJSON(w, http.StatusNotFound, "ERR_NOT_FOUND", "update apk not found")
		return
	}

	f, err := os.Open(apkPath)
	if err != nil {
		s.writeErrorJSON(w, http.StatusNotFound, "ERR_NOT_FOUND", "update apk not found")
		return
	}
	defer f.Close()

	info, err := f.Stat()
	if err != nil || info.IsDir() || !info.Mode().IsRegular() {
		s.writeErrorJSON(w, http.StatusNotFound, "ERR_NOT_FOUND", "update apk not found")
		return
	}

	rc := http.NewResponseController(w)
	writeDeadline := s.writeTimeout
	if writeDeadline < 2*time.Minute {
		writeDeadline = 2 * time.Minute
	}
	_ = rc.SetWriteDeadline(time.Now().Add(writeDeadline))

	w.Header().Set("Content-Type", "application/vnd.android.package-archive")
	w.Header().Set("Content-Disposition", `attachment; filename="app.apk"`)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")

	s.logger.Printf("serving update apk bytes=%d remote=%s", info.Size(), clientIP(r, s.cfg.TrustProxyHeaders))
	http.ServeContent(w, r, "app.apk", info.ModTime(), f)
}

func (s *RelayServer) handleRotateDeviceToken(w http.ResponseWriter, r *http.Request) {
	if !s.authenticateBrainAndLimit(w, r) {
		return
	}

	rc := http.NewResponseController(w)
	_ = rc.SetReadDeadline(time.Now().Add(s.readTimeout))
	_ = rc.SetWriteDeadline(time.Now().Add(s.writeTimeout))

	raw, err := io.ReadAll(io.LimitReader(r.Body, maxRotateTokenBodyBytes+1))
	if err != nil {
		s.writeErrorJSON(w, http.StatusBadRequest, "ERR_INVALID_PARAMS", "failed to read request body")
		return
	}
	defer clear(raw)
	if len(raw) > maxRotateTokenBodyBytes {
		s.writeErrorJSON(w, http.StatusRequestEntityTooLarge, "ERR_INVALID_PARAMS", "request body too large")
		return
	}

	var req rotateDeviceTokenRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		s.writeErrorJSON(w, http.StatusBadRequest, "ERR_INVALID_PARAMS", "invalid json body")
		return
	}
	if err := validateTokenValue("new_device_token", req.NewDeviceToken); err != nil {
		s.writeErrorJSON(w, http.StatusBadRequest, "ERR_INVALID_PARAMS", err.Error())
		return
	}
	if constantTimeTokenEqual(req.NewDeviceToken, s.cfg.BrainToken) {
		s.writeErrorJSON(w, http.StatusBadRequest, "ERR_INVALID_PARAMS", "new_device_token must be distinct from brain_token")
		return
	}

	s.tokenMu.Lock()
	now := s.now()
	if constantTimeTokenEqual(req.NewDeviceToken, s.deviceToken) {
		var validUntil int64
		if s.prevDeviceToken != "" && now.Before(s.prevTokenExpiresAt) {
			validUntil = s.prevTokenExpiresAt.Unix()
		}
		s.tokenMu.Unlock()
		s.writeJSON(w, http.StatusOK, map[string]any{
			"ok":                         true,
			"rotated":                    false,
			"grace_seconds":              int(deviceTokenGracePeriod.Seconds()),
			"previous_token_valid_until": validUntil,
		})
		return
	}

	graceExp := now.Add(deviceTokenGracePeriod)
	state := persistedTokenState{
		Version:           1,
		DeviceToken:       req.NewDeviceToken,
		PreviousToken:     s.deviceToken,
		PreviousExpiresAt: graceExp.Unix(),
		RotatedAt:         now.Unix(),
	}
	if err := s.saveTokenStateToDisk(state); err != nil {
		s.tokenMu.Unlock()
		s.logger.Printf("failed to persist rotated device_token: %v", err)
		s.writeErrorJSON(w, http.StatusInternalServerError, "ERR_ACTION_FAILED", "failed to persist token state")
		return
	}

	s.prevDeviceToken = s.deviceToken
	s.prevTokenExpiresAt = graceExp
	s.deviceToken = req.NewDeviceToken
	s.tokenMu.Unlock()

	s.logger.Printf("device_token rotated grace_seconds=%d valid_until=%d", int(deviceTokenGracePeriod.Seconds()), graceExp.Unix())
	s.writeJSON(w, http.StatusOK, map[string]any{
		"ok":                         true,
		"rotated":                    true,
		"grace_seconds":              int(deviceTokenGracePeriod.Seconds()),
		"previous_token_valid_until": graceExp.Unix(),
	})
}

func (s *RelayServer) loadTokenStateFromDisk() {
	path := strings.TrimSpace(s.cfg.TokenStateFile)
	if path == "" {
		return
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			s.logger.Printf("warning: failed to read token_state_file: %v", err)
		}
		return
	}
	defer clear(raw)

	var state persistedTokenState
	if err := json.Unmarshal(raw, &state); err != nil {
		s.logger.Printf("warning: failed to parse token_state_file: %v", err)
		return
	}
	if err := validateTokenValue("device_token", state.DeviceToken); err != nil ||
		constantTimeTokenEqual(state.DeviceToken, s.cfg.BrainToken) {
		s.logger.Printf("warning: ignoring invalid persisted device_token")
		return
	}

	now := s.now()
	s.tokenMu.Lock()
	s.deviceToken = state.DeviceToken
	if state.PreviousToken != "" &&
		validateTokenValue("previous_device_token", state.PreviousToken) == nil &&
		!constantTimeTokenEqual(state.PreviousToken, s.cfg.BrainToken) &&
		state.PreviousExpiresAt > 0 {
		exp := time.Unix(state.PreviousExpiresAt, 0).UTC()
		if now.Before(exp) {
			s.prevDeviceToken = state.PreviousToken
			s.prevTokenExpiresAt = exp
		}
	}
	graceActive := s.prevDeviceToken != ""
	s.tokenMu.Unlock()

	s.logger.Printf("loaded persisted device_token state grace_active=%v", graceActive)
}

func (s *RelayServer) saveTokenStateToDisk(state persistedTokenState) error {
	path := strings.TrimSpace(s.cfg.TokenStateFile)
	if path == "" {
		s.logger.Printf("warning: token_state_file is empty; rotated device_token will not persist across restarts")
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(state, "", "  ")
	if err != nil {
		return err
	}
	defer clear(raw)

	tmpPath := path + ".tmp"
	f, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(raw); err != nil {
		_ = f.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	return nil
}

func (s *RelayServer) writeJSON(w http.ResponseWriter, status int, v any) {
	body, err := json.Marshal(v)
	if err != nil {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(`{"error":"internal error"}`))
		return
	}
	s.writeRawJSON(w, status, body)
}

func (s *RelayServer) writeErrorJSON(w http.ResponseWriter, status int, code, msg string) {
	s.writeJSON(w, status, map[string]any{
		"ok":      false,
		"code":    code,
		"error":   msg,
		"message": msg,
	})
}

func (s *RelayServer) writeRawJSON(w http.ResponseWriter, status int, raw []byte) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	_, _ = w.Write(raw)
}
