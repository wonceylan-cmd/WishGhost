package main

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
)

const (
	protocolVersion          = 1
	msgTypeRequest           = "task.request"
	msgTypeResponse          = "task.response"
	msgTypeEventUIChanged    = "event.ui_changed"
	msgTypeEventNotification = "event.notification"
	msgTypeEventMirrorChunk  = "event.mirror_chunk"
	maxEnvelopeTTL           = 300
)

// EnvelopeMeta captures only the unencrypted outer routing metadata defined in
// protocol.md Section 3. The relay never decrypts or modifies the envelope.
type EnvelopeMeta struct {
	V               int    `json:"v"`
	MsgType         string `json:"msg_type"`
	TaskID          string `json:"task_id"`
	Seq             int64  `json:"seq"`
	SenderID        string `json:"sender_id"`
	RecipientID     string `json:"recipient_id"`
	IssuedAt        int64  `json:"issued_at"`
	ExpiresAt       int64  `json:"expires_at"`
	EphemeralPubKey string `json:"ephemeral_pubkey"`
	Nonce           string `json:"nonce"`
	Ciphertext      string `json:"ciphertext"`
	Signature       string `json:"signature"`
}

func parseAndValidateEnvelope(raw []byte, allowedMsgTypes ...string) (EnvelopeMeta, error) {
	var meta EnvelopeMeta
	if err := json.Unmarshal(raw, &meta); err != nil {
		return EnvelopeMeta{}, errors.New("invalid envelope json")
	}
	if meta.V != protocolVersion {
		return EnvelopeMeta{}, errors.New("unsupported protocol version")
	}
	allowed := false
	for _, expected := range allowedMsgTypes {
		if meta.MsgType == expected {
			allowed = true
			break
		}
	}
	if !allowed {
		return EnvelopeMeta{}, errors.New("unexpected msg_type")
	}
	if !isValidSafeID(meta.TaskID, 8, 64) {
		return EnvelopeMeta{}, errors.New("invalid task_id")
	}
	if meta.Seq < 1 {
		return EnvelopeMeta{}, errors.New("invalid seq")
	}
	if !isValidSafeID(meta.SenderID, 1, 64) {
		return EnvelopeMeta{}, errors.New("invalid sender_id")
	}
	if !isValidSafeID(meta.RecipientID, 1, 64) {
		return EnvelopeMeta{}, errors.New("invalid recipient_id")
	}
	if meta.IssuedAt <= 0 || meta.ExpiresAt < meta.IssuedAt || meta.ExpiresAt-meta.IssuedAt > maxEnvelopeTTL {
		return EnvelopeMeta{}, errors.New("invalid envelope timestamps")
	}
	if meta.EphemeralPubKey == "" || meta.Nonce == "" || meta.Ciphertext == "" || meta.Signature == "" {
		return EnvelopeMeta{}, errors.New("missing cryptographic envelope fields")
	}
	if strings.ContainsAny(meta.EphemeralPubKey, "\r\n") ||
		strings.ContainsAny(meta.Nonce, "\r\n") ||
		strings.ContainsAny(meta.Ciphertext, "\r\n") ||
		strings.ContainsAny(meta.Signature, "\r\n") {
		return EnvelopeMeta{}, errors.New("invalid newline in base64 field")
	}
	return meta, nil
}

// isValidSafeID checks ^[A-Za-z0-9._:-]{minLen,maxLen}$ without regex overhead.
func isValidSafeID(s string, minLen, maxLen int) bool {
	if len(s) < minLen || len(s) > maxLen {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		isAlphaNum := (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
		isAllowedPunct := c == '.' || c == '_' || c == ':' || c == '-'
		if !isAlphaNum && !isAllowedPunct {
			return false
		}
	}
	return true
}

// constantTimeTokenEqual hashes both secrets with SHA-256 and compares the
// fixed-size digests in constant time to avoid leaking token content or length.
func constantTimeTokenEqual(provided, expected string) bool {
	if provided == "" || expected == "" {
		return false
	}
	hProvided := sha256.Sum256([]byte(provided))
	hExpected := sha256.Sum256([]byte(expected))
	return subtle.ConstantTimeCompare(hProvided[:], hExpected[:]) == 1
}

func extractBearerToken(r *http.Request) (string, bool) {
	auth := r.Header.Get("Authorization")
	idx := strings.IndexByte(auth, ' ')
	if idx <= 0 {
		return "", false
	}
	if !strings.EqualFold(auth[:idx], "Bearer") {
		return "", false
	}
	tok := auth[idx+1:]
	if tok == "" || strings.ContainsAny(tok, " \t\r\n") {
		return "", false
	}
	return tok, true
}
