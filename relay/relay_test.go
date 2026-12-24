package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"
)

const (
	testBrainToken  = "brain-unit-test-token-0123456789"
	testDeviceToken = "device-unit-test-token-9876543210"
	testDeviceID    = "test-device-01"
	testBrainID     = "brain-main"
)

func newTestConfig() Config {
	cfg := DefaultConfig()
	cfg.ListenAddr = "127.0.0.1:0"
	cfg.BrainToken = testBrainToken
	cfg.DeviceToken = testDeviceToken
	cfg.AllowInsecureHTTP = true
	cfg.PingIntervalSeconds = 0 // disable periodic pings in fast unit tests
	cfg.RateLimitRPS = 100.0
	cfg.RateLimitBurst = 100
	return cfg
}

func makeEnvelopeJSON(t *testing.T, msgType, taskID, senderID, recipientID string, seq int64, now time.Time) []byte {
	t.Helper()
	env := map[string]any{
		"v":                1,
		"msg_type":         msgType,
		"task_id":          taskID,
		"seq":              seq,
		"sender_id":        senderID,
		"recipient_id":     recipientID,
		"issued_at":        now.Unix(),
		"expires_at":       now.Add(60 * time.Second).Unix(),
		"ephemeral_pubkey": "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEAAAAAAAAAAAAAAAAAAAAAA==",
		"nonce":            "MTIzNDU2Nzg5MDEy",
		"ciphertext":       "Y2lwaGVydGV4dC1wYXlsb2FkLWJsaW5kLXJlbGF5",
		"signature":        "MEUCIQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==",
	}
	raw, err := json.Marshal(env)
	if err != nil {
		t.Fatalf("marshal envelope: %v", err)
	}
	return raw
}

func dialDeviceWS(t *testing.T, baseURL, deviceID, token string) (*websocket.Conn, *http.Response, error) {
	t.Helper()
	wsURL := strings.Replace(baseURL, "http://", "ws://", 1) + "/v1/ws?device_id=" + deviceID
	hdr := http.Header{}
	if token != "" {
		hdr.Set("Authorization", "Bearer "+token)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	return websocket.Dial(ctx, wsURL, &websocket.DialOptions{
		HTTPHeader: hdr,
	})
}

func waitForDeviceOnline(t *testing.T, relay *RelayServer, deviceID string) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		relay.mu.Lock()
		_, ok := relay.devices[deviceID]
		relay.mu.Unlock()
		if ok {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for device %s to register", deviceID)
}

func TestConfigValidationAndEnvOverrides(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	rawJSON := `{
		"listen_addr": "127.0.0.1:9443",
		"brain_token": "brain-config-file-token-0123456789",
		"phone_token": "phone-config-file-token-9876543210",
		"allow_insecure_http": true
	}`
	if err := os.WriteFile(cfgPath, []byte(rawJSON), 0o600); err != nil {
		t.Fatalf("write temp config: %v", err)
	}

	t.Setenv("RELAY_QUEUE_TTL_SECONDS", "45")
	cfg, err := LoadConfig(cfgPath)
	if err != nil {
		t.Fatalf("LoadConfig failed: %v", err)
	}
	if cfg.DeviceToken != "phone-config-file-token-9876543210" {
		t.Fatalf("expected phone_token alias to populate DeviceToken")
	}
	if cfg.QueueTTLSeconds != 45 {
		t.Fatalf("expected env override QueueTTLSeconds=45, got %d", cfg.QueueTTLSeconds)
	}

	// Reject placeholder tokens.
	bad := newTestConfig()
	bad.BrainToken = "<PLACEHOLDER_BRAIN_BEARER_TOKEN_MIN_32_CHARS>"
	if err := ValidateConfig(&bad); err == nil {
		t.Fatalf("expected error for placeholder token")
	}

	// Reject identical brain and device tokens.
	same := newTestConfig()
	same.DeviceToken = same.BrainToken
	if err := ValidateConfig(&same); err == nil {
		t.Fatalf("expected error when brain_token equals device_token")
	}

	// Reject missing TLS files when allow_insecure_http=false.
	noTLS := newTestConfig()
	noTLS.AllowInsecureHTTP = false
	noTLS.TLSCertFile = ""
	noTLS.TLSKeyFile = ""
	if err := ValidateConfig(&noTLS); err == nil {
		t.Fatalf("expected error when TLS files missing and allow_insecure_http=false")
	}

	// Reject mTLS combined with allow_insecure_http=true.
	badMTLS := newTestConfig()
	badMTLS.AllowInsecureHTTP = true
	badMTLS.MTLSEnabled = true
	if err := ValidateConfig(&badMTLS); err == nil {
		t.Fatalf("expected error when mtls_enabled=true and allow_insecure_http=true")
	}
}

func TestHealthzNoLeak(t *testing.T) {
	relay := NewRelayServer(newTestConfig(), log.New(io.Discard, "", 0))
	defer relay.Close()

	srv := httptest.NewServer(relay.Handler())
	defer srv.Close()

	resp, err := http.Get(srv.URL + "/healthz")
	if err != nil {
		t.Fatalf("GET /healthz failed: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d", resp.StatusCode)
	}
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	if string(body) != `{"ok":true}` {
		t.Fatalf("unexpected healthz body: %q", string(body))
	}
}

func TestAuthFailures(t *testing.T) {
	relay := NewRelayServer(newTestConfig(), log.New(io.Discard, "", 0))
	defer relay.Close()

	srv := httptest.NewServer(relay.Handler())
	defer srv.Close()

	client := srv.Client()
	taskBody := makeEnvelopeJSON(t, msgTypeRequest, "task-auth-000001", testBrainID, testDeviceID, 1, time.Now())

	// 1. WS without token -> 401
	conn, wsResp, err := dialDeviceWS(t, srv.URL, testDeviceID, "")
	if err == nil {
		_ = conn.CloseNow()
		t.Fatalf("expected WS dial without token to fail")
	}
	if wsResp == nil || wsResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 for missing WS token, got %v", wsResp)
	}

	// 2. WS with brain_token (wrong role) -> 401
	conn, wsResp, err = dialDeviceWS(t, srv.URL, testDeviceID, testBrainToken)
	if err == nil {
		_ = conn.CloseNow()
		t.Fatalf("expected WS dial with brain_token to fail")
	}
	if wsResp == nil || wsResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 for brain_token on WS, got %v", wsResp)
	}

	// 3. POST /v1/tasks with device_token (wrong role) -> 401
	req, err := http.NewRequest(http.MethodPost, srv.URL+"/v1/tasks", bytes.NewReader(taskBody))
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	req.Header.Set("Authorization", "Bearer "+testDeviceToken)
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("do POST /v1/tasks: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 for device_token on POST /v1/tasks, got %d", resp.StatusCode)
	}

	// 4. GET /v1/tasks/{id}/response with wrong token -> 401
	pollReq, err := http.NewRequest(http.MethodGet, srv.URL+"/v1/tasks/task-auth-000001/response", nil)
	if err != nil {
		t.Fatalf("new poll request: %v", err)
	}
	pollReq.Header.Set("Authorization", "Bearer wrong-token-value-1234567890")
	pollResp, err := client.Do(pollReq)
	if err != nil {
		t.Fatalf("do GET response: %v", err)
	}
	_ = pollResp.Body.Close()
	if pollResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 for wrong poll token, got %d", pollResp.StatusCode)
	}
}

func TestOfflineSubmitAndQueueDrainOnReconnect(t *testing.T) {
	relay := NewRelayServer(newTestConfig(), log.New(io.Discard, "", 0))
	defer relay.Close()

	srv := httptest.NewServer(relay.Handler())
	defer srv.Close()

	client := srv.Client()
	taskID := "task-offline-0001"
	reqEnv := makeEnvelopeJSON(t, msgTypeRequest, taskID, testBrainID, testDeviceID, 1, time.Now())

	// Submit while device is offline with short wait_ms -> expect 202 + ERR_RELAY_TIMEOUT + device_offline.
	req, err := http.NewRequest(http.MethodPost, srv.URL+"/v1/tasks?wait_ms=80", bytes.NewReader(reqEnv))
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	req.Header.Set("Authorization", "Bearer "+testBrainToken)
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("POST /v1/tasks: %v", err)
	}
	rawBody, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil {
		t.Fatalf("read POST body: %v", err)
	}
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("expected 202 Accepted on offline timeout, got %d (%s)", resp.StatusCode, string(rawBody))
	}
	var pending map[string]any
	if err := json.Unmarshal(rawBody, &pending); err != nil {
		t.Fatalf("unmarshal pending response: %v", err)
	}
	if pending["status"] != "pending" || pending["code"] != "ERR_RELAY_TIMEOUT" || pending["reason"] != "device_offline" {
		t.Fatalf("unexpected pending body: %v", pending)
	}

	// Polling before device reconnects should return 202 Accepted.
	pollReq, err := http.NewRequest(http.MethodGet, srv.URL+"/v1/tasks/"+taskID+"/response", nil)
	if err != nil {
		t.Fatalf("new poll request: %v", err)
	}
	pollReq.Header.Set("Authorization", "Bearer "+testBrainToken)
	pollResp, err := client.Do(pollReq)
	if err != nil {
		t.Fatalf("poll before reconnect: %v", err)
	}
	_ = pollResp.Body.Close()
	if pollResp.StatusCode != http.StatusAccepted {
		t.Fatalf("expected 202 while pending, got %d", pollResp.StatusCode)
	}

	// Device connects and must receive the queued ciphertext envelope byte-for-byte.
	wsConn, _, err := dialDeviceWS(t, srv.URL, testDeviceID, testDeviceToken)
	if err != nil {
		t.Fatalf("dial device WS: %v", err)
	}
	defer wsConn.CloseNow()

	readCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	msgType, gotEnv, err := wsConn.Read(readCtx)
	if err != nil {
		t.Fatalf("device read queued task: %v", err)
	}
	if msgType != websocket.MessageText {
		t.Fatalf("expected text frame, got %v", msgType)
	}
	if !bytes.Equal(gotEnv, reqEnv) {
		t.Fatalf("blind relay modified envelope bytes")
	}

	// Device replies with encrypted task.response envelope.
	respEnv := makeEnvelopeJSON(t, msgTypeResponse, taskID, testDeviceID, testBrainID, 1, time.Now())
	writeCtx, wCancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer wCancel()
	if err := wsConn.Write(writeCtx, websocket.MessageText, respEnv); err != nil {
		t.Fatalf("device write response: %v", err)
	}

	// Brain polls until response is stored and receives exact ciphertext bytes.
	var gotRespBody []byte
	gotOK := false
	for i := 0; i < 30; i++ {
		pr, err := http.NewRequest(http.MethodGet, srv.URL+"/v1/tasks/"+taskID+"/response", nil)
		if err != nil {
			t.Fatalf("new poll request: %v", err)
		}
		pr.Header.Set("Authorization", "Bearer "+testBrainToken)
		r, err := client.Do(pr)
		if err != nil {
			t.Fatalf("poll response: %v", err)
		}
		b, _ := io.ReadAll(r.Body)
		_ = r.Body.Close()
		if r.StatusCode == http.StatusOK {
			gotRespBody = b
			gotOK = true
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !gotOK {
		t.Fatalf("did not receive 200 OK response after device reply")
	}
	if !bytes.Equal(gotRespBody, respEnv) {
		t.Fatalf("polled response bytes do not match device envelope")
	}

	// Second poll must return 404 (burn-after-reading).
	secondReq, _ := http.NewRequest(http.MethodGet, srv.URL+"/v1/tasks/"+taskID+"/response", nil)
	secondReq.Header.Set("Authorization", "Bearer "+testBrainToken)
	secondResp, err := client.Do(secondReq)
	if err != nil {
		t.Fatalf("second poll: %v", err)
	}
	_ = secondResp.Body.Close()
	if secondResp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 on second poll (burn-after-reading), got %d", secondResp.StatusCode)
	}
}

func TestOnlineTaskForwardAndLongPollResponse(t *testing.T) {
	relay := NewRelayServer(newTestConfig(), log.New(io.Discard, "", 0))
	defer relay.Close()

	srv := httptest.NewServer(relay.Handler())
	defer srv.Close()

	wsConn, _, err := dialDeviceWS(t, srv.URL, testDeviceID, testDeviceToken)
	if err != nil {
		t.Fatalf("dial device WS: %v", err)
	}
	defer wsConn.CloseNow()
	waitForDeviceOnline(t, relay, testDeviceID)

	taskID := "task-online-0001"
	reqEnv := makeEnvelopeJSON(t, msgTypeRequest, taskID, testBrainID, testDeviceID, 2, time.Now())
	respEnv := makeEnvelopeJSON(t, msgTypeResponse, taskID, testDeviceID, testBrainID, 2, time.Now())

	errCh := make(chan error, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_, received, err := wsConn.Read(ctx)
		if err != nil {
			errCh <- err
			return
		}
		if !bytes.Equal(received, reqEnv) {
			errCh <- io.ErrUnexpectedEOF
			return
		}
		errCh <- wsConn.Write(ctx, websocket.MessageText, respEnv)
	}()

	req, err := http.NewRequest(http.MethodPost, srv.URL+"/v1/tasks?wait_ms=3000", bytes.NewReader(reqEnv))
	if err != nil {
		t.Fatalf("new POST request: %v", err)
	}
	req.Header.Set("Authorization", "Bearer "+testBrainToken)
	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatalf("POST /v1/tasks long-poll: %v", err)
	}
	gotBody, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil {
		t.Fatalf("read long-poll body: %v", err)
	}
	if devErr := <-errCh; devErr != nil {
		t.Fatalf("device goroutine error: %v", devErr)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 OK from long-poll, got %d (%s)", resp.StatusCode, string(gotBody))
	}
	if !bytes.Equal(gotBody, respEnv) {
		t.Fatalf("long-poll response bytes mismatch")
	}

	// Verify response was immediately removed from memory.
	pollReq, _ := http.NewRequest(http.MethodGet, srv.URL+"/v1/tasks/"+taskID+"/response", nil)
	pollReq.Header.Set("Authorization", "Bearer "+testBrainToken)
	pollResp, err := srv.Client().Do(pollReq)
	if err != nil {
		t.Fatalf("poll after long-poll: %v", err)
	}
	_ = pollResp.Body.Close()
	if pollResp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 after long-poll consumed response, got %d", pollResp.StatusCode)
	}
}

func TestSingleDeviceConnectionReplacement(t *testing.T) {
	relay := NewRelayServer(newTestConfig(), log.New(io.Discard, "", 0))
	defer relay.Close()

	srv := httptest.NewServer(relay.Handler())
	defer srv.Close()

	conn1, _, err := dialDeviceWS(t, srv.URL, testDeviceID, testDeviceToken)
	if err != nil {
		t.Fatalf("dial conn1: %v", err)
	}
	defer conn1.CloseNow()
	waitForDeviceOnline(t, relay, testDeviceID)

	conn1Closed := make(chan error, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_, _, readErr := conn1.Read(ctx)
		conn1Closed <- readErr
	}()

	conn2, _, err := dialDeviceWS(t, srv.URL, testDeviceID, testDeviceToken)
	if err != nil {
		t.Fatalf("dial conn2: %v", err)
	}
	defer conn2.CloseNow()

	select {
	case readErr := <-conn1Closed:
		if readErr == nil {
			t.Fatalf("expected conn1 to be closed upon replacement")
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for conn1 replacement close")
	}

	taskID := "task-replace-001"
	reqEnv := makeEnvelopeJSON(t, msgTypeRequest, taskID, testBrainID, testDeviceID, 3, time.Now())
	req, _ := http.NewRequest(http.MethodPost, srv.URL+"/v1/tasks?wait_ms=0", bytes.NewReader(reqEnv))
	req.Header.Set("Authorization", "Bearer "+testBrainToken)
	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatalf("submit task after replace: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("expected 202, got %d", resp.StatusCode)
	}

	readCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_, gotEnv, err := conn2.Read(readCtx)
	if err != nil {
		t.Fatalf("conn2 read failed: %v", err)
	}
	if !bytes.Equal(gotEnv, reqEnv) {
		t.Fatalf("conn2 received unexpected payload")
	}
	_ = conn2.Close(websocket.StatusNormalClosure, "done")
}

func TestTTLExpiration(t *testing.T) {
	relay := NewRelayServer(newTestConfig(), log.New(io.Discard, "", 0))
	defer relay.Close()

	var clockMu sync.Mutex
	curTime := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	nowTime := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return curTime
	}
	relay.setClockForTest(nowTime)
	advance := func(d time.Duration) {
		clockMu.Lock()
		curTime = curTime.Add(d)
		clockMu.Unlock()
	}

	srv := httptest.NewServer(relay.Handler())
	defer srv.Close()

	// 1. Offline queued request expires after 60s TTL.
	reqTaskID := "task-ttl-req-001"
	reqEnv := makeEnvelopeJSON(t, msgTypeRequest, reqTaskID, testBrainID, testDeviceID, 4, nowTime())
	req, _ := http.NewRequest(http.MethodPost, srv.URL+"/v1/tasks?wait_ms=0", bytes.NewReader(reqEnv))
	req.Header.Set("Authorization", "Bearer "+testBrainToken)
	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatalf("submit task: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("expected 202, got %d", resp.StatusCode)
	}

	advance(61 * time.Second)
	relay.cleanupExpired()

	pollReq, _ := http.NewRequest(http.MethodGet, srv.URL+"/v1/tasks/"+reqTaskID+"/response", nil)
	pollReq.Header.Set("Authorization", "Bearer "+testBrainToken)
	pollResp, err := srv.Client().Do(pollReq)
	if err != nil {
		t.Fatalf("poll expired task: %v", err)
	}
	_ = pollResp.Body.Close()
	if pollResp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 after TTL expiry, got %d", pollResp.StatusCode)
	}

	// Device connects after expiry and should NOT receive the expired task.
	wsConn, _, err := dialDeviceWS(t, srv.URL, testDeviceID, testDeviceToken)
	if err != nil {
		t.Fatalf("dial WS: %v", err)
	}
	defer wsConn.CloseNow()
	waitForDeviceOnline(t, relay, testDeviceID)

	readCtx, cancel := context.WithTimeout(context.Background(), 120*time.Millisecond)
	_, _, readErr := wsConn.Read(readCtx)
	cancel()
	if readErr == nil {
		t.Fatalf("expected no message for expired queued task")
	}

	// 2. Stored response expires after 60s TTL.
	respTaskID := "task-ttl-resp-01"
	respEnv := makeEnvelopeJSON(t, msgTypeResponse, respTaskID, testDeviceID, testBrainID, 5, nowTime())
	relay.handleDeviceMessage(testDeviceID, respEnv)

	advance(61 * time.Second)
	relay.cleanupExpired()

	pollReq2, _ := http.NewRequest(http.MethodGet, srv.URL+"/v1/tasks/"+respTaskID+"/response", nil)
	pollReq2.Header.Set("Authorization", "Bearer "+testBrainToken)
	pollResp2, err := srv.Client().Do(pollReq2)
	if err != nil {
		t.Fatalf("poll expired response: %v", err)
	}
	_ = pollResp2.Body.Close()
	if pollResp2.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 for expired stored response, got %d", pollResp2.StatusCode)
	}
}

func TestRateLimitAndSizeAndConnectionLimits(t *testing.T) {
	t.Run("RateLimit", func(t *testing.T) {
		cfg := newTestConfig()
		cfg.RateLimitRPS = 1.0
		cfg.RateLimitBurst = 2
		relay := NewRelayServer(cfg, log.New(io.Discard, "", 0))
		defer relay.Close()

		srv := httptest.NewServer(relay.Handler())
		defer srv.Close()

		got429 := false
		for i := 0; i < 4; i++ {
			req, _ := http.NewRequest(http.MethodGet, srv.URL+"/v1/tasks/task-rate-00001/response", nil)
			req.Header.Set("Authorization", "Bearer "+testBrainToken)
			resp, err := srv.Client().Do(req)
			if err != nil {
				t.Fatalf("request %d failed: %v", i, err)
			}
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusTooManyRequests {
				got429 = true
				break
			}
		}
		if !got429 {
			t.Fatalf("expected 429 Too Many Requests after exceeding burst")
		}
	})

	t.Run("EnvelopeSizeLimit", func(t *testing.T) {
		cfg := newTestConfig()
		cfg.MaxEnvelopeBytes = 256
		relay := NewRelayServer(cfg, log.New(io.Discard, "", 0))
		defer relay.Close()

		srv := httptest.NewServer(relay.Handler())
		defer srv.Close()

		oversized := []byte(`{"v":1,"ciphertext":"` + strings.Repeat("A", 300) + `"}`)
		req, _ := http.NewRequest(http.MethodPost, srv.URL+"/v1/tasks", bytes.NewReader(oversized))
		req.Header.Set("Authorization", "Bearer "+testBrainToken)
		resp, err := srv.Client().Do(req)
		if err != nil {
			t.Fatalf("POST oversized failed: %v", err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusRequestEntityTooLarge {
			t.Fatalf("expected 413 Request Entity Too Large, got %d", resp.StatusCode)
		}
	})

	t.Run("MaxConnections", func(t *testing.T) {
		cfg := newTestConfig()
		cfg.MaxConnections = 1
		relay := NewRelayServer(cfg, log.New(io.Discard, "", 0))
		defer relay.Close()

		srv := httptest.NewServer(relay.Handler())
		defer srv.Close()

		conn1, _, err := dialDeviceWS(t, srv.URL, "device-one", testDeviceToken)
		if err != nil {
			t.Fatalf("dial device-one: %v", err)
		}
		defer conn1.CloseNow()
		waitForDeviceOnline(t, relay, "device-one")

		conn2, wsResp, err := dialDeviceWS(t, srv.URL, "device-two", testDeviceToken)
		if err == nil {
			_ = conn2.CloseNow()
			t.Fatalf("expected second distinct device to be rejected at max_connections=1")
		}
		if wsResp == nil || wsResp.StatusCode != http.StatusServiceUnavailable {
			t.Fatalf("expected 503 Service Unavailable at connection limit, got %v", wsResp)
		}
	})
}

func TestGetUpdateAPK(t *testing.T) {
	dir := t.TempDir()
	missingPath := filepath.Join(dir, "missing.apk")
	realAPKPath := filepath.Join(dir, "app.apk")
	apkBytes := []byte("PK\x03\x04fake-signed-apk-binary-payload-v9")
	if err := os.WriteFile(realAPKPath, apkBytes, 0o600); err != nil {
		t.Fatalf("write test apk: %v", err)
	}

	// 1. Missing file / empty path -> 404 after device_token auth
	cfgMissing := newTestConfig()
	cfgMissing.UpdateAPKPath = missingPath
	relayMissing := NewRelayServer(cfgMissing, log.New(io.Discard, "", 0))
	defer relayMissing.Close()

	srvMissing := httptest.NewServer(relayMissing.Handler())
	defer srvMissing.Close()

	// Unauthorized without token -> 401
	unauthResp, err := srvMissing.Client().Get(srvMissing.URL + "/updates/app.apk")
	if err != nil {
		t.Fatalf("GET /updates/app.apk unauth: %v", err)
	}
	_ = unauthResp.Body.Close()
	if unauthResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 without token, got %d", unauthResp.StatusCode)
	}

	// Wrong role (brain_token) -> 401
	brainReq, _ := http.NewRequest(http.MethodGet, srvMissing.URL+"/updates/app.apk", nil)
	brainReq.Header.Set("Authorization", "Bearer "+testBrainToken)
	brainResp, err := srvMissing.Client().Do(brainReq)
	if err != nil {
		t.Fatalf("GET /updates/app.apk with brain_token: %v", err)
	}
	_ = brainResp.Body.Close()
	if brainResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 with brain_token, got %d", brainResp.StatusCode)
	}

	// Valid device_token when APK does not exist -> 404
	devReq, _ := http.NewRequest(http.MethodGet, srvMissing.URL+"/updates/app.apk", nil)
	devReq.Header.Set("Authorization", "Bearer "+testDeviceToken)
	notFoundResp, err := srvMissing.Client().Do(devReq)
	if err != nil {
		t.Fatalf("GET /updates/app.apk missing file: %v", err)
	}
	_ = notFoundResp.Body.Close()
	if notFoundResp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 when apk file missing, got %d", notFoundResp.StatusCode)
	}

	// 2. Existing APK file -> 200 with exact bytes
	cfgOK := newTestConfig()
	cfgOK.UpdateAPKPath = realAPKPath
	relayOK := NewRelayServer(cfgOK, log.New(io.Discard, "", 0))
	defer relayOK.Close()

	srvOK := httptest.NewServer(relayOK.Handler())
	defer srvOK.Close()

	okReq, _ := http.NewRequest(http.MethodGet, srvOK.URL+"/updates/app.apk", nil)
	okReq.Header.Set("Authorization", "Bearer "+testDeviceToken)
	okResp, err := srvOK.Client().Do(okReq)
	if err != nil {
		t.Fatalf("GET /updates/app.apk valid: %v", err)
	}
	gotAPK, err := io.ReadAll(okResp.Body)
	_ = okResp.Body.Close()
	if err != nil {
		t.Fatalf("read apk body: %v", err)
	}
	if okResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 OK, got %d", okResp.StatusCode)
	}
	if !bytes.Equal(gotAPK, apkBytes) {
		t.Fatalf("downloaded APK bytes mismatch")
	}
	if ct := okResp.Header.Get("Content-Type"); !strings.Contains(ct, "application/vnd.android.package-archive") {
		t.Fatalf("unexpected Content-Type: %q", ct)
	}
}

func TestRotateDeviceTokenDualAcceptAndPersistence(t *testing.T) {
	dir := t.TempDir()
	stateFile := filepath.Join(dir, "token-state.json")
	realAPKPath := filepath.Join(dir, "app.apk")
	if err := os.WriteFile(realAPKPath, []byte("apk-v9"), 0o600); err != nil {
		t.Fatalf("write test apk: %v", err)
	}

	var logBuf bytes.Buffer
	cfg := newTestConfig()
	cfg.TokenStateFile = stateFile
	cfg.UpdateAPKPath = realAPKPath

	relay := NewRelayServer(cfg, log.New(&logBuf, "", 0))
	defer relay.Close()

	var clockMu sync.Mutex
	curTime := time.Now().UTC()
	nowTime := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return curTime
	}
	relay.setClockForTest(nowTime)
	advance := func(d time.Duration) {
		clockMu.Lock()
		curTime = curTime.Add(d)
		clockMu.Unlock()
	}

	srv := httptest.NewServer(relay.Handler())
	defer srv.Close()

	newDeviceToken := "new-device-unit-test-token-0123456789abcdef"

	// 1. Device token cannot call admin rotate -> 401
	unauthBody, _ := json.Marshal(map[string]string{"new_device_token": newDeviceToken})
	unauthReq, _ := http.NewRequest(http.MethodPost, srv.URL+"/admin/rotate-device-token", bytes.NewReader(unauthBody))
	unauthReq.Header.Set("Authorization", "Bearer "+testDeviceToken)
	unauthResp, err := srv.Client().Do(unauthReq)
	if err != nil {
		t.Fatalf("POST rotate with device_token: %v", err)
	}
	_ = unauthResp.Body.Close()
	if unauthResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 when rotating with device_token, got %d", unauthResp.StatusCode)
	}

	// 2. Reject invalid short new_device_token -> 400
	badReq, _ := http.NewRequest(http.MethodPost, srv.URL+"/admin/rotate-device-token", strings.NewReader(`{"new_device_token":"short"}`))
	badReq.Header.Set("Authorization", "Bearer "+testBrainToken)
	badResp, err := srv.Client().Do(badReq)
	if err != nil {
		t.Fatalf("POST rotate invalid: %v", err)
	}
	_ = badResp.Body.Close()
	if badResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for short token, got %d", badResp.StatusCode)
	}

	// 3. Rotate with brain_token -> 200
	rotReq, _ := http.NewRequest(http.MethodPost, srv.URL+"/admin/rotate-device-token", bytes.NewReader(unauthBody))
	rotReq.Header.Set("Authorization", "Bearer "+testBrainToken)
	rotResp, err := srv.Client().Do(rotReq)
	if err != nil {
		t.Fatalf("POST rotate valid: %v", err)
	}
	rotRaw, _ := io.ReadAll(rotResp.Body)
	_ = rotResp.Body.Close()
	if rotResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on rotate, got %d (%s)", rotResp.StatusCode, string(rotRaw))
	}

	// 4. Within 10-minute grace window: BOTH old and new tokens work for WS & APK download
	advance(9 * time.Minute)
	for _, tok := range []string{testDeviceToken, newDeviceToken} {
		wsConn, _, err := dialDeviceWS(t, srv.URL, testDeviceID, tok)
		if err != nil {
			t.Fatalf("expected token to be accepted during 10m grace window: %v", err)
		}
		_ = wsConn.Close(websocket.StatusNormalClosure, "ok")

		apkReq, _ := http.NewRequest(http.MethodGet, srv.URL+"/updates/app.apk", nil)
		apkReq.Header.Set("Authorization", "Bearer "+tok)
		apkResp, err := srv.Client().Do(apkReq)
		if err != nil {
			t.Fatalf("GET /updates/app.apk during grace window: %v", err)
		}
		_ = apkResp.Body.Close()
		if apkResp.StatusCode != http.StatusOK {
			t.Fatalf("expected 200 for /updates/app.apk during grace window, got %d", apkResp.StatusCode)
		}
	}

	// 5. Persisted state survives server restart
	relayReloaded := NewRelayServer(cfg, log.New(io.Discard, "", 0))
	defer relayReloaded.Close()
	srvReloaded := httptest.NewServer(relayReloaded.Handler())
	defer srvReloaded.Close()

	wsNew, _, err := dialDeviceWS(t, srvReloaded.URL, testDeviceID, newDeviceToken)
	if err != nil {
		t.Fatalf("expected new_device_token to work after restart: %v", err)
	}
	_ = wsNew.Close(websocket.StatusNormalClosure, "ok")

	wsOldGrace, _, err := dialDeviceWS(t, srvReloaded.URL, testDeviceID, testDeviceToken)
	if err != nil {
		t.Fatalf("expected previous token to work after restart within grace window: %v", err)
	}
	_ = wsOldGrace.Close(websocket.StatusNormalClosure, "ok")

	// 6. After 10-minute grace window expires: old token fails (401), new token succeeds
	advance(2 * time.Minute)
	relay.cleanupExpired()

	wsOldExpired, wsOldResp, err := dialDeviceWS(t, srv.URL, testDeviceID, testDeviceToken)
	if err == nil {
		_ = wsOldExpired.CloseNow()
		t.Fatalf("expected old device_token to be rejected after 10m grace window")
	}
	if wsOldResp == nil || wsOldResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 for expired old device_token, got %v", wsOldResp)
	}

	wsStillOK, _, err := dialDeviceWS(t, srv.URL, testDeviceID, newDeviceToken)
	if err != nil {
		t.Fatalf("expected new_device_token to remain valid after grace expiry: %v", err)
	}
	_ = wsStillOK.Close(websocket.StatusNormalClosure, "ok")

	// 7. Logs must never contain token values
	logs := logBuf.String()
	if strings.Contains(logs, testDeviceToken) || strings.Contains(logs, newDeviceToken) || strings.Contains(logs, testBrainToken) {
		t.Fatalf("relay logs leaked secret token material")
	}
}

func TestEventsAuthAndWaitValidation(t *testing.T) {
	relay := NewRelayServer(newTestConfig(), log.New(io.Discard, "", 0))
	defer relay.Close()

	srv := httptest.NewServer(relay.Handler())
	defer srv.Close()

	// 1. Missing token -> 401
	resp, err := srv.Client().Get(srv.URL + "/v1/events")
	if err != nil {
		t.Fatalf("GET /v1/events unauth: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 without token, got %d", resp.StatusCode)
	}

	// 2. Wrong role (device_token) -> 401
	devReq, _ := http.NewRequest(http.MethodGet, srv.URL+"/v1/events?wait_ms=0", nil)
	devReq.Header.Set("Authorization", "Bearer "+testDeviceToken)
	devResp, err := srv.Client().Do(devReq)
	if err != nil {
		t.Fatalf("GET /v1/events with device_token: %v", err)
	}
	_ = devResp.Body.Close()
	if devResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 with device_token, got %d", devResp.StatusCode)
	}

	// 3. Invalid wait_ms values -> 400
	for _, badWait := range []string{"-1", "30001", "abc"} {
		badReq, _ := http.NewRequest(http.MethodGet, srv.URL+"/v1/events?wait_ms="+badWait, nil)
		badReq.Header.Set("Authorization", "Bearer "+testBrainToken)
		badResp, err := srv.Client().Do(badReq)
		if err != nil {
			t.Fatalf("GET /v1/events?wait_ms=%s: %v", badWait, err)
		}
		_ = badResp.Body.Close()
		if badResp.StatusCode != http.StatusBadRequest {
			t.Fatalf("expected 400 for wait_ms=%s, got %d", badWait, badResp.StatusCode)
		}
	}
}

func TestEventQueueBlindForwardAndDrain(t *testing.T) {
	relay := NewRelayServer(newTestConfig(), log.New(io.Discard, "", 0))
	defer relay.Close()

	srv := httptest.NewServer(relay.Handler())
	defer srv.Close()

	wsConn, _, err := dialDeviceWS(t, srv.URL, testDeviceID, testDeviceToken)
	if err != nil {
		t.Fatalf("dial device WS: %v", err)
	}
	defer wsConn.CloseNow()
	waitForDeviceOnline(t, relay, testDeviceID)

	now := time.Now()
	ev1 := makeEnvelopeJSON(t, msgTypeEventUIChanged, "evt-ui-000001", testDeviceID, testBrainID, 1, now)
	ev2 := makeEnvelopeJSON(t, msgTypeEventUIChanged, "evt-ui-000002", testDeviceID, testBrainID, 2, now)
	spoofed := makeEnvelopeJSON(t, msgTypeEventUIChanged, "evt-ui-spoof1", "other-device-99", testBrainID, 3, now)

	writeCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	for _, msg := range [][]byte{ev1, spoofed, ev2} {
		if err := wsConn.Write(writeCtx, websocket.MessageText, msg); err != nil {
			t.Fatalf("ws write event: %v", err)
		}
	}

	// Poll briefly until both valid events are enqueued in memory.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		relay.mu.Lock()
		n := len(relay.events)
		relay.mu.Unlock()
		if n == 2 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}

	req, _ := http.NewRequest(http.MethodGet, srv.URL+"/v1/events?wait_ms=0", nil)
	req.Header.Set("Authorization", "Bearer "+testBrainToken)
	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatalf("GET /v1/events: %v", err)
	}
	body, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil {
		t.Fatalf("read /v1/events body: %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 OK, got %d (%s)", resp.StatusCode, string(body))
	}

	var got []json.RawMessage
	if err := json.Unmarshal(body, &got); err != nil {
		t.Fatalf("unmarshal events array: %v (%s)", err, string(body))
	}
	if len(got) != 2 {
		t.Fatalf("expected 2 events (spoofed dropped), got %d", len(got))
	}
	if !bytes.Equal(got[0], ev1) || !bytes.Equal(got[1], ev2) {
		t.Fatalf("blind relay modified or reordered event envelopes")
	}

	// Queue must be cleared after fetching.
	req2, _ := http.NewRequest(http.MethodGet, srv.URL+"/v1/events?wait_ms=0", nil)
	req2.Header.Set("Authorization", "Bearer "+testBrainToken)
	resp2, err := srv.Client().Do(req2)
	if err != nil {
		t.Fatalf("second GET /v1/events: %v", err)
	}
	body2, _ := io.ReadAll(resp2.Body)
	_ = resp2.Body.Close()
	if resp2.StatusCode != http.StatusOK || string(body2) != "[]" {
		t.Fatalf("expected 200 [] after drain, got %d %q", resp2.StatusCode, string(body2))
	}
}

func TestEventQueueLongPoll(t *testing.T) {
	relay := NewRelayServer(newTestConfig(), log.New(io.Discard, "", 0))
	defer relay.Close()

	srv := httptest.NewServer(relay.Handler())
	defer srv.Close()

	// 1. Timeout returns 200 [] when no events arrive.
	timeoutReq, _ := http.NewRequest(http.MethodGet, srv.URL+"/v1/events?wait_ms=50", nil)
	timeoutReq.Header.Set("Authorization", "Bearer "+testBrainToken)
	timeoutResp, err := srv.Client().Do(timeoutReq)
	if err != nil {
		t.Fatalf("GET /v1/events timeout: %v", err)
	}
	timeoutBody, _ := io.ReadAll(timeoutResp.Body)
	_ = timeoutResp.Body.Close()
	if timeoutResp.StatusCode != http.StatusOK || string(timeoutBody) != "[]" {
		t.Fatalf("expected 200 [] on timeout, got %d %q", timeoutResp.StatusCode, string(timeoutBody))
	}

	// 2. Long-poll wakes up immediately when device sends event.ui_changed over WSS.
	wsConn, _, err := dialDeviceWS(t, srv.URL, testDeviceID, testDeviceToken)
	if err != nil {
		t.Fatalf("dial device WS: %v", err)
	}
	defer wsConn.CloseNow()
	waitForDeviceOnline(t, relay, testDeviceID)

	ev := makeEnvelopeJSON(t, msgTypeEventUIChanged, "evt-ui-longpoll-01", testDeviceID, testBrainID, 1, time.Now())
	errCh := make(chan error, 1)
	go func() {
		time.Sleep(40 * time.Millisecond)
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		errCh <- wsConn.Write(ctx, websocket.MessageText, ev)
	}()

	start := time.Now()
	lpReq, _ := http.NewRequest(http.MethodGet, srv.URL+"/v1/events?wait_ms=5000", nil)
	lpReq.Header.Set("Authorization", "Bearer "+testBrainToken)
	lpResp, err := srv.Client().Do(lpReq)
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("GET /v1/events long-poll: %v", err)
	}
	lpBody, _ := io.ReadAll(lpResp.Body)
	_ = lpResp.Body.Close()
	if wsErr := <-errCh; wsErr != nil {
		t.Fatalf("ws write failed: %v", wsErr)
	}
	if lpResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 OK, got %d (%s)", lpResp.StatusCode, string(lpBody))
	}
	if elapsed > 2*time.Second {
		t.Fatalf("long-poll did not wake up promptly: elapsed=%v", elapsed)
	}

	var got []json.RawMessage
	if err := json.Unmarshal(lpBody, &got); err != nil {
		t.Fatalf("unmarshal long-poll body: %v", err)
	}
	if len(got) != 1 || !bytes.Equal(got[0], ev) {
		t.Fatalf("unexpected long-poll payload: %s", string(lpBody))
	}

	// Verify cleared after long-poll return.
	afterReq, _ := http.NewRequest(http.MethodGet, srv.URL+"/v1/events?wait_ms=0", nil)
	afterReq.Header.Set("Authorization", "Bearer "+testBrainToken)
	afterResp, err := srv.Client().Do(afterReq)
	if err != nil {
		t.Fatalf("GET /v1/events after long-poll: %v", err)
	}
	afterBody, _ := io.ReadAll(afterResp.Body)
	_ = afterResp.Body.Close()
	if afterResp.StatusCode != http.StatusOK || string(afterBody) != "[]" {
		t.Fatalf("expected 200 [] after long-poll drain, got %d %q", afterResp.StatusCode, string(afterBody))
	}
}

func TestEventQueueMaxCapacityDropsOldest(t *testing.T) {
	cfg := newTestConfig()
	if cfg.MaxEventQueue != 200 || cfg.EventQueueTTLSeconds != 600 {
		t.Fatalf("unexpected event queue defaults: max=%d ttl=%ds", cfg.MaxEventQueue, cfg.EventQueueTTLSeconds)
	}
	relay := NewRelayServer(cfg, log.New(io.Discard, "", 0))
	defer relay.Close()

	srv := httptest.NewServer(relay.Handler())
	defer srv.Close()

	now := time.Now()
	const totalSent = 205
	for i := 1; i <= totalSent; i++ {
		taskID := fmt.Sprintf("evt-ui-cap-%04d", i)
		ev := makeEnvelopeJSON(t, msgTypeEventUIChanged, taskID, testDeviceID, testBrainID, int64(i), now)
		relay.handleDeviceMessage(testDeviceID, ev)
	}

	req, _ := http.NewRequest(http.MethodGet, srv.URL+"/v1/events?wait_ms=0", nil)
	req.Header.Set("Authorization", "Bearer "+testBrainToken)
	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatalf("GET /v1/events: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 OK, got %d", resp.StatusCode)
	}

	var got []EnvelopeMeta
	if err := json.Unmarshal(body, &got); err != nil {
		t.Fatalf("unmarshal events: %v", err)
	}
	if len(got) != 200 {
		t.Fatalf("expected 200 events kept, got %d", len(got))
	}
	if got[0].TaskID != "evt-ui-cap-0006" || got[0].Seq != 6 {
		t.Fatalf("expected oldest kept event to be seq=6, got task_id=%s seq=%d", got[0].TaskID, got[0].Seq)
	}
	if got[199].TaskID != "evt-ui-cap-0205" || got[199].Seq != 205 {
		t.Fatalf("expected newest event to be seq=205, got task_id=%s seq=%d", got[199].TaskID, got[199].Seq)
	}
}

func TestEventQueueTTLExpiration(t *testing.T) {
	relay := NewRelayServer(newTestConfig(), log.New(io.Discard, "", 0))
	defer relay.Close()

	var clockMu sync.Mutex
	curTime := time.Date(2026, 12, 16, 2, 0, 0, 0, time.UTC)
	nowTime := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return curTime
	}
	relay.setClockForTest(nowTime)
	advance := func(d time.Duration) {
		clockMu.Lock()
		curTime = curTime.Add(d)
		clockMu.Unlock()
	}

	srv := httptest.NewServer(relay.Handler())
	defer srv.Close()

	ev1 := makeEnvelopeJSON(t, msgTypeEventUIChanged, "evt-ui-ttl-0001", testDeviceID, testBrainID, 1, nowTime())
	relay.handleDeviceMessage(testDeviceID, ev1)

	// At +9m, ev1 is still valid (< 10m TTL). Add ev2.
	advance(9 * time.Minute)
	relay.cleanupExpired()
	ev2 := makeEnvelopeJSON(t, msgTypeEventUIChanged, "evt-ui-ttl-0002", testDeviceID, testBrainID, 2, nowTime())
	relay.handleDeviceMessage(testDeviceID, ev2)

	// At +11m, ev1 expired (> 10m TTL), ev2 is 2m old (valid).
	advance(2 * time.Minute)
	relay.cleanupExpired()

	req, _ := http.NewRequest(http.MethodGet, srv.URL+"/v1/events?wait_ms=0", nil)
	req.Header.Set("Authorization", "Bearer "+testBrainToken)
	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatalf("GET /v1/events: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 OK, got %d", resp.StatusCode)
	}

	var got []json.RawMessage
	if err := json.Unmarshal(body, &got); err != nil {
		t.Fatalf("unmarshal events: %v", err)
	}
	if len(got) != 1 || !bytes.Equal(got[0], ev2) {
		t.Fatalf("expected only ev2 after ev1 expired, got %s", string(body))
	}

	// Also verify expired event is purged directly on GET even before janitor runs.
	ev3 := makeEnvelopeJSON(t, msgTypeEventUIChanged, "evt-ui-ttl-0003", testDeviceID, testBrainID, 3, nowTime())
	relay.handleDeviceMessage(testDeviceID, ev3)
	advance(10*time.Minute + time.Second)

	req2, _ := http.NewRequest(http.MethodGet, srv.URL+"/v1/events?wait_ms=0", nil)
	req2.Header.Set("Authorization", "Bearer "+testBrainToken)
	resp2, err := srv.Client().Do(req2)
	if err != nil {
		t.Fatalf("GET /v1/events after expiry: %v", err)
	}
	body2, _ := io.ReadAll(resp2.Body)
	_ = resp2.Body.Close()
	if resp2.StatusCode != http.StatusOK || string(body2) != "[]" {
		t.Fatalf("expected 200 [] when all queued events expired, got %d %q", resp2.StatusCode, string(body2))
	}
}

func TestEventNotificationEnvelopeQueuedAndDrained(t *testing.T) {
	relay := NewRelayServer(newTestConfig(), log.New(io.Discard, "", 0))
	defer relay.Close()

	srv := httptest.NewServer(relay.Handler())
	defer srv.Close()

	wsConn, _, err := dialDeviceWS(t, srv.URL, testDeviceID, testDeviceToken)
	if err != nil {
		t.Fatalf("dial device WS: %v", err)
	}
	defer wsConn.CloseNow()
	waitForDeviceOnline(t, relay, testDeviceID)

	now := time.Now()
	evUI := makeEnvelopeJSON(t, msgTypeEventUIChanged, "evt-ui-mix-0001", testDeviceID, testBrainID, 1, now)
	evNotif := makeEnvelopeJSON(t, msgTypeEventNotification, "evt-notif-mix-0002", testDeviceID, testBrainID, 2, now)

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := wsConn.Write(ctx, websocket.MessageText, evUI); err != nil {
		t.Fatalf("ws write ui event: %v", err)
	}
	if err := wsConn.Write(ctx, websocket.MessageText, evNotif); err != nil {
		t.Fatalf("ws write notification event: %v", err)
	}

	deadline := time.Now().Add(2 * time.Second)
	var got []json.RawMessage
	for time.Now().Before(deadline) {
		req, _ := http.NewRequest(http.MethodGet, srv.URL+"/v1/events?wait_ms=100", nil)
		req.Header.Set("Authorization", "Bearer "+testBrainToken)
		resp, err := srv.Client().Do(req)
		if err != nil {
			t.Fatalf("GET /v1/events: %v", err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("expected 200 OK, got %d", resp.StatusCode)
		}
		var batch []json.RawMessage
		if err := json.Unmarshal(body, &batch); err != nil {
			t.Fatalf("unmarshal events: %v", err)
		}
		got = append(got, batch...)
		if len(got) >= 2 {
			break
		}
	}

	if len(got) != 2 {
		t.Fatalf("expected 2 events (ui_changed + notification), got %d", len(got))
	}
	if !bytes.Equal(got[0], evUI) || !bytes.Equal(got[1], evNotif) {
		t.Fatalf("blind relay modified or reordered mixed event envelopes")
	}
}

func TestMirrorEventQueueIsolatedAndDropsOldest(t *testing.T) {
	relay := NewRelayServer(newTestConfig(), log.New(io.Discard, "", 0))
	defer relay.Close()

	srv := httptest.NewServer(relay.Handler())
	defer srv.Close()

	now := time.Now()
	evUI := makeEnvelopeJSON(t, msgTypeEventUIChanged, "evt-ui-keep-0001", testDeviceID, testBrainID, 1, now)
	relay.handleDeviceMessage(testDeviceID, evUI)

	// Send 130 mirror chunks (exceeds defaultMaxMirrorEvents=120)
	for i := 1; i <= 130; i++ {
		taskID := fmt.Sprintf("evt-mr-cap-%04d", i)
		ev := makeEnvelopeJSON(t, msgTypeEventMirrorChunk, taskID, testDeviceID, testBrainID, int64(i+1), now)
		relay.handleDeviceMessage(testDeviceID, ev)
	}

	// Default control event queue must still contain only the UI event untouched.
	reqCtrl, _ := http.NewRequest(http.MethodGet, srv.URL+"/v1/events?wait_ms=0", nil)
	reqCtrl.Header.Set("Authorization", "Bearer "+testBrainToken)
	respCtrl, err := srv.Client().Do(reqCtrl)
	if err != nil {
		t.Fatalf("GET /v1/events: %v", err)
	}
	ctrlBody, _ := io.ReadAll(respCtrl.Body)
	_ = respCtrl.Body.Close()
	if respCtrl.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 OK, got %d", respCtrl.StatusCode)
	}
	var ctrlGot []json.RawMessage
	if err := json.Unmarshal(ctrlBody, &ctrlGot); err != nil {
		t.Fatalf("unmarshal control events: %v", err)
	}
	if len(ctrlGot) != 1 || !bytes.Equal(ctrlGot[0], evUI) {
		t.Fatalf("mirror burst polluted control events queue: len=%d", len(ctrlGot))
	}

	// Mirror stream must keep newest 120 chunks (11..130)
	reqMir, _ := http.NewRequest(http.MethodGet, srv.URL+"/v1/events?stream=mirror&wait_ms=0", nil)
	reqMir.Header.Set("Authorization", "Bearer "+testBrainToken)
	respMir, err := srv.Client().Do(reqMir)
	if err != nil {
		t.Fatalf("GET /v1/events?stream=mirror: %v", err)
	}
	mirBody, _ := io.ReadAll(respMir.Body)
	_ = respMir.Body.Close()
	if respMir.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 OK, got %d", respMir.StatusCode)
	}
	var mirGot []EnvelopeMeta
	if err := json.Unmarshal(mirBody, &mirGot); err != nil {
		t.Fatalf("unmarshal mirror events: %v", err)
	}
	if len(mirGot) != defaultMaxMirrorEvents {
		t.Fatalf("expected %d mirror events, got %d", defaultMaxMirrorEvents, len(mirGot))
	}
	if mirGot[0].TaskID != "evt-mr-cap-0011" {
		t.Fatalf("expected oldest kept mirror chunk evt-mr-cap-0011, got %s", mirGot[0].TaskID)
	}
	if mirGot[len(mirGot)-1].TaskID != "evt-mr-cap-0130" {
		t.Fatalf("expected newest mirror chunk evt-mr-cap-0130, got %s", mirGot[len(mirGot)-1].TaskID)
	}
}
