package main

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

const (
	defaultListenAddr           = ":8443"
	defaultQueueTTLSeconds      = 60
	maxQueueTTLSeconds          = 60
	defaultMaxQueuePerDevice    = 32
	maxAllowedQueuePerDevice    = 1024
	defaultEventQueueTTLSeconds = 600 // 10 minutes
	maxEventQueueTTLSeconds     = 600
	defaultMaxEventQueue        = 200
	maxAllowedEventQueue        = 1024
	defaultMaxEnvelopeBytes     = 262144 // 256 KiB per protocol.md
	maxAllowedEnvelopeBytes     = 1 << 20
	defaultMaxConnections       = 64
	defaultMaxWaitMS            = 30000
	defaultRateLimitRPS         = 10.0
	defaultRateLimitBurst       = 20
	defaultPingIntervalSeconds  = 45
	defaultPongTimeoutSeconds   = 15
	defaultReadTimeoutSeconds   = 15
	defaultWriteTimeoutSeconds  = 10
	minTokenLength              = 24
)

// Config holds runtime settings for the blind ciphertext relay.
// DeviceToken ("device_token") matches protocol.md and config.example.json;
// PhoneToken ("phone_token") is accepted as a compatible alias.
type Config struct {
	ListenAddr           string  `json:"listen_addr"`
	BrainToken           string  `json:"brain_token"`
	DeviceToken          string  `json:"device_token"`
	PhoneToken           string  `json:"phone_token,omitempty"`
	TLSCertFile          string  `json:"tls_cert_file"`
	TLSKeyFile           string  `json:"tls_key_file"`
	MTLSEnabled          bool    `json:"mtls_enabled"`
	MTLSClientCAFile     string  `json:"mtls_client_ca_file"`
	AllowInsecureHTTP    bool    `json:"allow_insecure_http"`
	QueueTTLSeconds      int     `json:"queue_ttl_seconds"`
	MaxQueuePerDevice    int     `json:"max_queue_per_device"`
	EventQueueTTLSeconds int     `json:"event_queue_ttl_seconds,omitempty"`
	MaxEventQueue        int     `json:"max_event_queue,omitempty"`
	MaxEnvelopeBytes     int     `json:"max_envelope_bytes"`
	MaxConnections       int     `json:"max_connections"`
	MaxWaitMS            int     `json:"max_wait_ms"`
	RateLimitRPS         float64 `json:"rate_limit_rps"`
	RateLimitBurst       int     `json:"rate_limit_burst"`
	PingIntervalSeconds  int     `json:"ping_interval_seconds"`
	PongTimeoutSeconds   int     `json:"pong_timeout_seconds"`
	ReadTimeoutSeconds   int     `json:"read_timeout_seconds"`
	WriteTimeoutSeconds  int     `json:"write_timeout_seconds"`
	TrustProxyHeaders    bool    `json:"trust_proxy_headers"`
	UpdateAPKPath        string  `json:"update_apk_path,omitempty"`
	TokenStateFile       string  `json:"token_state_file,omitempty"`
}

// DefaultConfig returns a Config populated with safe Phase 1 defaults.
func DefaultConfig() Config {
	return Config{
		ListenAddr:           defaultListenAddr,
		AllowInsecureHTTP:    false,
		MTLSEnabled:          false,
		QueueTTLSeconds:      defaultQueueTTLSeconds,
		MaxQueuePerDevice:    defaultMaxQueuePerDevice,
		EventQueueTTLSeconds: defaultEventQueueTTLSeconds,
		MaxEventQueue:        defaultMaxEventQueue,
		MaxEnvelopeBytes:     defaultMaxEnvelopeBytes,
		MaxConnections:       defaultMaxConnections,
		MaxWaitMS:            defaultMaxWaitMS,
		RateLimitRPS:         defaultRateLimitRPS,
		RateLimitBurst:       defaultRateLimitBurst,
		PingIntervalSeconds:  defaultPingIntervalSeconds,
		PongTimeoutSeconds:   defaultPongTimeoutSeconds,
		ReadTimeoutSeconds:   defaultReadTimeoutSeconds,
		WriteTimeoutSeconds:  defaultWriteTimeoutSeconds,
		TrustProxyHeaders:    false,
	}
}

// LoadConfig loads configuration from an optional JSON file path, applies
// RELAY_* environment variable overrides, and validates the resulting Config.
func LoadConfig(path string) (*Config, error) {
	cfg := DefaultConfig()
	if trimmed := strings.TrimSpace(path); trimmed != "" {
		raw, err := os.ReadFile(trimmed)
		if err != nil {
			return nil, fmt.Errorf("read config: %w", err)
		}
		if err := json.Unmarshal(raw, &cfg); err != nil {
			return nil, fmt.Errorf("parse config json: %w", err)
		}
	}
	if err := applyEnvOverrides(&cfg); err != nil {
		return nil, err
	}
	if cfg.TokenStateFile == "" && strings.TrimSpace(path) != "" {
		cfg.TokenStateFile = filepath.Join(filepath.Dir(strings.TrimSpace(path)), "token-state.json")
	}
	if err := ValidateConfig(&cfg); err != nil {
		return nil, err
	}
	return &cfg, nil
}

func applyEnvOverrides(cfg *Config) error {
	if v, ok := os.LookupEnv("RELAY_LISTEN_ADDR"); ok {
		cfg.ListenAddr = v
	}
	if v, ok := os.LookupEnv("RELAY_BRAIN_TOKEN"); ok {
		cfg.BrainToken = v
	}
	if v, ok := os.LookupEnv("RELAY_DEVICE_TOKEN"); ok {
		cfg.DeviceToken = v
	}
	if v, ok := os.LookupEnv("RELAY_PHONE_TOKEN"); ok {
		cfg.PhoneToken = v
	}
	if v, ok := os.LookupEnv("RELAY_TLS_CERT_FILE"); ok {
		cfg.TLSCertFile = v
	}
	if v, ok := os.LookupEnv("RELAY_TLS_KEY_FILE"); ok {
		cfg.TLSKeyFile = v
	}
	if v, ok := os.LookupEnv("RELAY_MTLS_CLIENT_CA_FILE"); ok {
		cfg.MTLSClientCAFile = v
	}
	if v, ok := os.LookupEnv("RELAY_UPDATE_APK_PATH"); ok {
		cfg.UpdateAPKPath = v
	}
	if v, ok := os.LookupEnv("RELAY_TOKEN_STATE_FILE"); ok {
		cfg.TokenStateFile = v
	}

	boolVars := []struct {
		name string
		dst  *bool
	}{
		{"RELAY_MTLS_ENABLED", &cfg.MTLSEnabled},
		{"RELAY_ALLOW_INSECURE_HTTP", &cfg.AllowInsecureHTTP},
		{"RELAY_TRUST_PROXY_HEADERS", &cfg.TrustProxyHeaders},
	}
	for _, bv := range boolVars {
		if v, ok := os.LookupEnv(bv.name); ok {
			parsed, err := strconv.ParseBool(strings.TrimSpace(v))
			if err != nil {
				return fmt.Errorf("invalid boolean for %s", bv.name)
			}
			*bv.dst = parsed
		}
	}

	intVars := []struct {
		name string
		dst  *int
	}{
		{"RELAY_QUEUE_TTL_SECONDS", &cfg.QueueTTLSeconds},
		{"RELAY_MAX_QUEUE_PER_DEVICE", &cfg.MaxQueuePerDevice},
		{"RELAY_EVENT_QUEUE_TTL_SECONDS", &cfg.EventQueueTTLSeconds},
		{"RELAY_MAX_EVENT_QUEUE", &cfg.MaxEventQueue},
		{"RELAY_MAX_ENVELOPE_BYTES", &cfg.MaxEnvelopeBytes},
		{"RELAY_MAX_CONNECTIONS", &cfg.MaxConnections},
		{"RELAY_MAX_WAIT_MS", &cfg.MaxWaitMS},
		{"RELAY_RATE_LIMIT_BURST", &cfg.RateLimitBurst},
		{"RELAY_PING_INTERVAL_SECONDS", &cfg.PingIntervalSeconds},
		{"RELAY_PONG_TIMEOUT_SECONDS", &cfg.PongTimeoutSeconds},
		{"RELAY_READ_TIMEOUT_SECONDS", &cfg.ReadTimeoutSeconds},
		{"RELAY_WRITE_TIMEOUT_SECONDS", &cfg.WriteTimeoutSeconds},
	}
	for _, iv := range intVars {
		if v, ok := os.LookupEnv(iv.name); ok {
			parsed, err := strconv.Atoi(strings.TrimSpace(v))
			if err != nil {
				return fmt.Errorf("invalid integer for %s", iv.name)
			}
			*iv.dst = parsed
		}
	}

	if v, ok := os.LookupEnv("RELAY_RATE_LIMIT_RPS"); ok {
		parsed, err := strconv.ParseFloat(strings.TrimSpace(v), 64)
		if err != nil {
			return fmt.Errorf("invalid float for RELAY_RATE_LIMIT_RPS")
		}
		cfg.RateLimitRPS = parsed
	}

	return nil
}

// ValidateConfig normalizes compatible aliases and validates all relay settings.
// It never includes token values in returned errors.
func ValidateConfig(cfg *Config) error {
	if cfg == nil {
		return errors.New("config is nil")
	}
	cfg.ListenAddr = strings.TrimSpace(cfg.ListenAddr)
	if cfg.ListenAddr == "" {
		return errors.New("listen_addr is required")
	}

	if cfg.DeviceToken == "" && cfg.PhoneToken != "" {
		cfg.DeviceToken = cfg.PhoneToken
	} else if cfg.DeviceToken != "" && cfg.PhoneToken != "" {
		if !constantTimeTokenEqual(cfg.DeviceToken, cfg.PhoneToken) {
			return errors.New("device_token and phone_token conflict; configure only one")
		}
	}
	cfg.PhoneToken = ""

	for _, entry := range []struct {
		name  string
		value string
	}{
		{"brain_token", cfg.BrainToken},
		{"device_token", cfg.DeviceToken},
	} {
		if err := validateTokenValue(entry.name, entry.value); err != nil {
			return err
		}
	}
	if constantTimeTokenEqual(cfg.BrainToken, cfg.DeviceToken) {
		return errors.New("brain_token and device_token must be distinct")
	}

	cfg.UpdateAPKPath = strings.TrimSpace(cfg.UpdateAPKPath)
	cfg.TokenStateFile = strings.TrimSpace(cfg.TokenStateFile)

	if cfg.AllowInsecureHTTP {
		if cfg.MTLSEnabled {
			return errors.New("mtls_enabled cannot be true when allow_insecure_http is true")
		}
	} else {
		if strings.TrimSpace(cfg.TLSCertFile) == "" || strings.TrimSpace(cfg.TLSKeyFile) == "" {
			return errors.New("tls_cert_file and tls_key_file are required unless allow_insecure_http=true")
		}
		if cfg.MTLSEnabled && strings.TrimSpace(cfg.MTLSClientCAFile) == "" {
			return errors.New("mtls_client_ca_file is required when mtls_enabled=true")
		}
	}

	if cfg.QueueTTLSeconds <= 0 || cfg.QueueTTLSeconds > maxQueueTTLSeconds {
		cfg.QueueTTLSeconds = defaultQueueTTLSeconds
	}
	if cfg.MaxQueuePerDevice <= 0 {
		cfg.MaxQueuePerDevice = defaultMaxQueuePerDevice
	}
	if cfg.MaxQueuePerDevice > maxAllowedQueuePerDevice {
		return fmt.Errorf("max_queue_per_device exceeds limit (%d)", maxAllowedQueuePerDevice)
	}
	if cfg.EventQueueTTLSeconds <= 0 || cfg.EventQueueTTLSeconds > maxEventQueueTTLSeconds {
		cfg.EventQueueTTLSeconds = defaultEventQueueTTLSeconds
	}
	if cfg.MaxEventQueue <= 0 {
		cfg.MaxEventQueue = defaultMaxEventQueue
	}
	if cfg.MaxEventQueue > maxAllowedEventQueue {
		return fmt.Errorf("max_event_queue exceeds limit (%d)", maxAllowedEventQueue)
	}
	if cfg.MaxEnvelopeBytes <= 0 {
		cfg.MaxEnvelopeBytes = defaultMaxEnvelopeBytes
	}
	if cfg.MaxEnvelopeBytes > maxAllowedEnvelopeBytes {
		return fmt.Errorf("max_envelope_bytes exceeds limit (%d)", maxAllowedEnvelopeBytes)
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
	if cfg.PingIntervalSeconds < 0 {
		return errors.New("ping_interval_seconds must be >= 0")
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

	return nil
}

// RedactedSummary returns a safe log summary without secrets.
func (c Config) RedactedSummary() string {
	return fmt.Sprintf(
		"addr=%s tls=%v mtls=%v ttl=%ds max_queue=%d max_bytes=%d max_conns=%d rps=%.1f burst=%d apk_configured=%v token_state=%v",
		c.ListenAddr,
		!c.AllowInsecureHTTP,
		c.MTLSEnabled,
		c.QueueTTLSeconds,
		c.MaxQueuePerDevice,
		c.MaxEnvelopeBytes,
		c.MaxConnections,
		c.RateLimitRPS,
		c.RateLimitBurst,
		c.UpdateAPKPath != "",
		c.TokenStateFile != "",
	)
}

func validateTokenValue(name, value string) error {
	if len(value) < minTokenLength ||
		strings.Contains(value, "PLACEHOLDER") ||
		strings.ContainsAny(value, " \t\r\n") {
		return fmt.Errorf("%s must be at least %d non-whitespace chars and not a placeholder", name, minTokenLength)
	}
	return nil
}

func buildTLSConfig(cfg *Config) (*tls.Config, error) {
	if cfg.AllowInsecureHTTP {
		return nil, nil
	}
	tlsCfg := &tls.Config{
		MinVersion: tls.VersionTLS12,
	}
	if cfg.MTLSEnabled {
		caPEM, err := os.ReadFile(cfg.MTLSClientCAFile)
		if err != nil {
			return nil, fmt.Errorf("read mtls_client_ca_file: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(caPEM) {
			return nil, errors.New("failed to parse client CA PEM")
		}
		tlsCfg.ClientCAs = pool
		tlsCfg.ClientAuth = tls.RequireAndVerifyClientCert
	}
	return tlsCfg, nil
}
