package access

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

type testIssuer struct {
	kid  string
	pub  ed25519.PublicKey
	priv ed25519.PrivateKey
}

func newTestIssuer(t *testing.T, kid string) testIssuer {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return testIssuer{kid: kid, pub: pub, priv: priv}
}

func (i testIssuer) jwk() map[string]string {
	return map[string]string{
		"kty": "OKP",
		"crv": "Ed25519",
		"use": "sig",
		"alg": "EdDSA",
		"kid": i.kid,
		"x":   base64.RawURLEncoding.EncodeToString(i.pub),
	}
}

func writeJWKS(t *testing.T, path string, issuers ...testIssuer) {
	t.Helper()
	keys := make([]map[string]string, 0, len(issuers))
	for _, iss := range issuers {
		keys = append(keys, iss.jwk())
	}
	raw, err := json.Marshal(map[string]any{"keys": keys})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
}

func (i testIssuer) signClaims(t *testing.T, claims TicketClaims) string {
	t.Helper()
	tok := jwt.NewWithClaims(jwt.SigningMethodEdDSA, claims)
	tok.Header["kid"] = i.kid
	raw, err := tok.SignedString(i.priv)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func baseClaims(now time.Time, jti, op, device, shellID string) TicketClaims {
	return TicketClaims{
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    TicketIssuer,
			Audience:  jwt.ClaimStrings{TicketAudience},
			IssuedAt:  jwt.NewNumericDate(now),
			ExpiresAt: jwt.NewNumericDate(now.Add(60 * time.Second)),
			ID:        jti,
			Subject:   "stu-001",
		},
		Kind:          "student",
		Op:            op,
		Team:          "team3",
		AS:            3,
		Device:        device,
		ShellID:       shellID,
		CourseSession: "cs-11111111-2222-3333-4444-555555555555",
	}
}

func TestTicketVerifyValidAndReplay(t *testing.T) {
	dir := t.TempDir()
	jwksPath := filepath.Join(dir, "jwks.json")
	iss := newTestIssuer(t, "k1")
	writeJWKS(t, jwksPath, iss)

	var logs bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logs, nil))
	v, err := NewTicketVerifier(jwksPath, logger)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	v.now = func() time.Time { return now }

	raw := iss.signClaims(t, baseClaims(now, "jti-once", "attach", "MSP", ""))
	vt, err := v.Verify(raw)
	if err != nil {
		t.Fatalf("expected valid ticket, got %v", err)
	}
	if vt.KeyID != "k1" || vt.Claims.Subject != "stu-001" || vt.Claims.AS != 3 || vt.Claims.Device != "MSP" {
		t.Fatalf("unexpected verified ticket: %+v", vt)
	}

	// Reusing jti must fail with generic error and never log the raw token.
	if _, err := v.Verify(raw); !errors.Is(err, ErrInvalidTicket) {
		t.Fatalf("expected ErrInvalidTicket on replay, got %v", err)
	}
	if strings.Contains(logs.String(), raw) {
		t.Fatal("raw ticket leaked into logs")
	}
	if !strings.Contains(logs.String(), "replayed jti") {
		t.Fatalf("expected detailed replay reason in logs, got %q", logs.String())
	}
}

func TestTicketVerifyRejections(t *testing.T) {
	dir := t.TempDir()
	jwksPath := filepath.Join(dir, "jwks.json")
	iss := newTestIssuer(t, "k1")
	other := newTestIssuer(t, "k1")
	unknown := newTestIssuer(t, "unknown-kid")
	writeJWKS(t, jwksPath, iss)

	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	var logs bytes.Buffer
	v, err := NewTicketVerifier(jwksPath, slog.New(slog.NewTextHandler(&logs, nil)))
	if err != nil {
		t.Fatal(err)
	}
	v.now = func() time.Time { return now }

	t.Run("expired beyond skew", func(t *testing.T) {
		c := baseClaims(now.Add(-70*time.Second), "jti-exp", "attach", "MSP", "")
		if _, err := v.Verify(iss.signClaims(t, c)); !errors.Is(err, ErrInvalidTicket) {
			t.Fatalf("expected ErrInvalidTicket, got %v", err)
		}
	})

	t.Run("expired within 5s skew allowed", func(t *testing.T) {
		c := baseClaims(now.Add(-63*time.Second), "jti-skew", "attach", "MSP", "")
		if _, err := v.Verify(iss.signClaims(t, c)); err != nil {
			t.Fatalf("expected ticket within clock skew to pass, got %v", err)
		}
	})

	t.Run("lifetime over 60s rejected", func(t *testing.T) {
		c := baseClaims(now, "jti-long", "attach", "MSP", "")
		c.ExpiresAt = jwt.NewNumericDate(now.Add(61 * time.Second))
		if _, err := v.Verify(iss.signClaims(t, c)); !errors.Is(err, ErrInvalidTicket) {
			t.Fatalf("expected ErrInvalidTicket for a 61 s ticket, got %v", err)
		}
		if !strings.Contains(logs.String(), "lifetime exceeds limit") {
			t.Fatal("missing lifetime reason in log")
		}
	})

	t.Run("lifetime of exactly 60s accepted", func(t *testing.T) {
		c := baseClaims(now, "jti-60", "attach", "MSP", "")
		if _, err := v.Verify(iss.signClaims(t, c)); err != nil {
			t.Fatalf("expected a 60 s ticket to pass, got %v", err)
		}
	})

	t.Run("wrong alg none", func(t *testing.T) {
		c := baseClaims(now, "jti-none", "attach", "MSP", "")
		tok := jwt.NewWithClaims(jwt.SigningMethodNone, c)
		tok.Header["kid"] = "k1"
		raw, err := tok.SignedString(jwt.UnsafeAllowNoneSignatureType)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := v.Verify(raw); !errors.Is(err, ErrInvalidTicket) {
			t.Fatalf("expected ErrInvalidTicket for alg=none, got %v", err)
		}
		if strings.Contains(logs.String(), raw) {
			t.Fatal("raw alg=none ticket leaked into logs")
		}
	})

	t.Run("wrong alg HS256", func(t *testing.T) {
		c := baseClaims(now, "jti-hs", "attach", "MSP", "")
		tok := jwt.NewWithClaims(jwt.SigningMethodHS256, c)
		tok.Header["kid"] = "k1"
		raw, err := tok.SignedString([]byte("secret"))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := v.Verify(raw); !errors.Is(err, ErrInvalidTicket) {
			t.Fatalf("expected ErrInvalidTicket for HS256, got %v", err)
		}
	})

	t.Run("wrong aud", func(t *testing.T) {
		c := baseClaims(now, "jti-aud", "attach", "MSP", "")
		c.Audience = jwt.ClaimStrings{"other-service"}
		if _, err := v.Verify(iss.signClaims(t, c)); !errors.Is(err, ErrInvalidTicket) {
			t.Fatalf("expected ErrInvalidTicket for wrong aud, got %v", err)
		}
	})

	t.Run("wrong iss", func(t *testing.T) {
		c := baseClaims(now, "jti-iss", "attach", "MSP", "")
		c.Issuer = "other-issuer"
		if _, err := v.Verify(iss.signClaims(t, c)); !errors.Is(err, ErrInvalidTicket) {
			t.Fatalf("expected ErrInvalidTicket for wrong iss, got %v", err)
		}
	})

	t.Run("unknown kid", func(t *testing.T) {
		c := baseClaims(now, "jti-kid", "attach", "MSP", "")
		if _, err := v.Verify(unknown.signClaims(t, c)); !errors.Is(err, ErrInvalidTicket) {
			t.Fatalf("expected ErrInvalidTicket for unknown kid, got %v", err)
		}
	})

	t.Run("wrong signature for known kid", func(t *testing.T) {
		c := baseClaims(now, "jti-sig", "attach", "MSP", "")
		if _, err := v.Verify(other.signClaims(t, c)); !errors.Is(err, ErrInvalidTicket) {
			t.Fatalf("expected ErrInvalidTicket for bad signature, got %v", err)
		}
	})
}

func TestTicketVerifyJWKSReload(t *testing.T) {
	dir := t.TempDir()
	jwksPath := filepath.Join(dir, "jwks.json")
	k1 := newTestIssuer(t, "k1")
	k2 := newTestIssuer(t, "k2")
	writeJWKS(t, jwksPath, k1)

	v, err := NewTicketVerifier(jwksPath, slog.New(slog.NewTextHandler(&bytes.Buffer{}, nil)))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	v.now = func() time.Time { return now }

	tok2 := k2.signClaims(t, baseClaims(now, "jti-k2-before", "attach", "MSP", ""))
	if _, err := v.Verify(tok2); !errors.Is(err, ErrInvalidTicket) {
		t.Fatalf("k2 should be rejected before reload, got %v", err)
	}

	// Add k2 alongside k1 and reload.
	writeJWKS(t, jwksPath, k1, k2)
	if err := v.Reload(); err != nil {
		t.Fatal(err)
	}
	if _, err := v.Verify(tok2); err != nil {
		t.Fatalf("k2 should be accepted after reload, got %v", err)
	}

	// Corrupt file: Reload must fail and keep the existing valid keyset.
	if err := os.WriteFile(jwksPath, []byte(`{"keys":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := v.Reload(); err == nil {
		t.Fatal("expected error reloading empty JWKS")
	}
	tok1 := k1.signClaims(t, baseClaims(now, "jti-k1-after-bad-reload", "attach", "MSP", ""))
	if _, err := v.Verify(tok1); err != nil {
		t.Fatalf("previous keyset should remain active after failed reload, got %v", err)
	}
}
