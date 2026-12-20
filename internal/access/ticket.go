package access

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

const (
	// TicketIssuer is the required iss claim on gateway tickets.
	TicketIssuer = "cos461-course"
	// TicketAudience is the required aud claim on gateway tickets.
	TicketAudience = "twinet-gateway"
	// TicketClockSkew is the allowed clock skew when validating exp/iat.
	TicketClockSkew = 5 * time.Second
	// TicketMaxLifetime caps exp - iat. The course server issues tickets
	// valid for 60 s; a longer one is refused rather than trusted, so a
	// mis-issued ticket can't stay usable (or sit in the replay cache) for long.
	TicketMaxLifetime = 60 * time.Second
)

// ErrInvalidTicket is the single generic error returned to clients for any
// ticket verification failure. Specific reasons are logged, never returned.
var ErrInvalidTicket = errors.New("invalid ticket")

// TicketClaims holds the verified claims of a gateway ticket.
type TicketClaims struct {
	jwt.RegisteredClaims
	Kind          string `json:"kind"`
	Op            string `json:"op"`
	Team          string `json:"team"`
	AS            int    `json:"as"`
	Device        string `json:"device,omitempty"`
	ShellID       string `json:"shell_id,omitempty"`
	CourseSession string `json:"course_session"`
	ArgvSHA256    string `json:"argv_sha256,omitempty"`
	CodexThreadID string `json:"codex_thread_id,omitempty"`
	CodexItemID   string `json:"codex_item_id,omitempty"`
}

// VerifiedTicket contains a ticket's validated claims and signing key ID.
type VerifiedTicket struct {
	Claims TicketClaims
	KeyID  string
}

type jwksDocument struct {
	Keys []jwkKey `json:"keys"`
}

type jwkKey struct {
	Kty string `json:"kty"`
	Crv string `json:"crv"`
	Use string `json:"use,omitempty"`
	Alg string `json:"alg,omitempty"`
	Kid string `json:"kid"`
	X   string `json:"x"`
}

type keySet struct {
	keys map[string]ed25519.PublicKey
}

// TicketVerifier verifies EdDSA JWT tickets against a reloadable JWKS file and
// enforces single-use jti replay protection.
type TicketVerifier struct {
	jwksPath string
	logger   *slog.Logger
	now      func() time.Time
	keys     atomic.Pointer[keySet]

	replayMu   sync.Mutex
	seenJTI    map[string]time.Time
	lastPrune  time.Time
	pruneEvery time.Duration
}

// NewTicketVerifier loads a JWKS file from path and builds a verifier.
func NewTicketVerifier(jwksPath string, logger *slog.Logger) (*TicketVerifier, error) {
	if logger == nil {
		logger = slog.Default()
	}
	v := &TicketVerifier{
		jwksPath:   jwksPath,
		logger:     logger,
		now:        time.Now,
		seenJTI:    map[string]time.Time{},
		pruneEvery: 30 * time.Second,
	}
	if err := v.Reload(); err != nil {
		return nil, err
	}
	return v, nil
}

// Reload reads and parses the JWKS file and atomically swaps the active keys.
// On error the previous valid key set remains active.
func (v *TicketVerifier) Reload() error {
	raw, err := os.ReadFile(v.jwksPath)
	if err != nil {
		return fmt.Errorf("read JWKS: %w", err)
	}
	ks, err := parseJWKS(raw)
	if err != nil {
		return fmt.Errorf("parse JWKS: %w", err)
	}
	v.keys.Store(ks)
	v.logger.Info("loaded ticket JWKS", "path", v.jwksPath, "keys", len(ks.keys))
	return nil
}

func parseJWKS(raw []byte) (*keySet, error) {
	var doc jwksDocument
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, err
	}
	if len(doc.Keys) == 0 {
		return nil, errors.New("JWKS contains no keys")
	}
	keys := make(map[string]ed25519.PublicKey, len(doc.Keys))
	for i, k := range doc.Keys {
		if k.Kty != "OKP" || k.Crv != "Ed25519" {
			return nil, fmt.Errorf("key %d: unsupported kty/crv %q/%q (want OKP/Ed25519)", i, k.Kty, k.Crv)
		}
		if k.Use != "" && k.Use != "sig" {
			return nil, fmt.Errorf("key %d: unsupported use %q", i, k.Use)
		}
		if k.Alg != "" && k.Alg != "EdDSA" {
			return nil, fmt.Errorf("key %d: unsupported alg %q (want EdDSA)", i, k.Alg)
		}
		if k.Kid == "" {
			return nil, fmt.Errorf("key %d: missing kid", i)
		}
		if _, dup := keys[k.Kid]; dup {
			return nil, fmt.Errorf("key %d: duplicate kid %q", i, k.Kid)
		}
		pub, err := base64.RawURLEncoding.DecodeString(k.X)
		if err != nil {
			return nil, fmt.Errorf("key %q: invalid x coordinate: %w", k.Kid, err)
		}
		if len(pub) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("key %q: invalid Ed25519 key length %d", k.Kid, len(pub))
		}
		keys[k.Kid] = ed25519.PublicKey(pub)
	}
	return &keySet{keys: keys}, nil
}

// Verify runs ticket checks 1-4 from workspace-interfaces.md in order:
//  1. signature with the key for kid;
//  2. alg, iss, and aud;
//  3. exp (with 5 s clock skew), a lifetime of at most 60 s, and required claims;
//  4. jti not seen before (kept until exp + skew).
//
// Callers perform checks 5 (device resolution within AS), 6 (reattach shell
// ownership/grace), and 7 (exec argv_sha256). Any failure returns ErrInvalidTicket
// and logs only the reason, never the raw ticket.
func (v *TicketVerifier) Verify(raw string) (*VerifiedTicket, error) {
	if raw == "" {
		v.logger.Warn("ticket rejected", "reason", "empty ticket")
		return nil, ErrInvalidTicket
	}
	ks := v.keys.Load()
	if ks == nil || len(ks.keys) == 0 {
		v.logger.Warn("ticket rejected", "reason", "no JWKS keys loaded")
		return nil, ErrInvalidTicket
	}

	var claims TicketClaims
	var kid string
	var alg string
	var typ string

	// Disable built-in claim validation so checks run in the spec's exact order
	// after signature verification. EdDSA is pinned strictly via WithValidMethods.
	token, err := jwt.ParseWithClaims(raw, &claims, func(tok *jwt.Token) (any, error) {
		alg, _ = tok.Header["alg"].(string)
		typ, _ = tok.Header["typ"].(string)
		rawKid, ok := tok.Header["kid"].(string)
		if !ok || rawKid == "" {
			return nil, errors.New("missing kid header")
		}
		key, ok := ks.keys[rawKid]
		if !ok {
			return nil, fmt.Errorf("unknown kid %q", rawKid)
		}
		kid = rawKid
		return key, nil
	}, jwt.WithValidMethods([]string{"EdDSA"}), jwt.WithoutClaimsValidation())
	if err != nil || token == nil || !token.Valid {
		reason := "signature verification failed"
		if err != nil {
			reason = err.Error()
		}
		v.logger.Warn("ticket rejected", "reason", reason)
		return nil, ErrInvalidTicket
	}

	// 2. alg, typ (when present), iss, and aud.
	if alg != "EdDSA" {
		v.logger.Warn("ticket rejected", "reason", "unsupported alg", "alg", alg)
		return nil, ErrInvalidTicket
	}
	if typ != "" && !strings.EqualFold(typ, "JWT") {
		v.logger.Warn("ticket rejected", "reason", "unsupported typ", "typ", typ)
		return nil, ErrInvalidTicket
	}
	if claims.Issuer != TicketIssuer {
		v.logger.Warn("ticket rejected", "reason", "invalid iss", "iss", claims.Issuer, "kid", kid)
		return nil, ErrInvalidTicket
	}
	if len(claims.Audience) != 1 || claims.Audience[0] != TicketAudience {
		v.logger.Warn("ticket rejected", "reason", "invalid aud", "kid", kid)
		return nil, ErrInvalidTicket
	}

	// 3. exp (with 5 s clock skew) and required claims.
	now := v.now()
	if claims.ExpiresAt == nil || claims.IssuedAt == nil {
		v.logger.Warn("ticket rejected", "reason", "missing exp or iat", "kid", kid)
		return nil, ErrInvalidTicket
	}
	if !claims.ExpiresAt.After(claims.IssuedAt.Time) {
		v.logger.Warn("ticket rejected", "reason", "exp not after iat", "kid", kid)
		return nil, ErrInvalidTicket
	}
	if claims.ExpiresAt.Sub(claims.IssuedAt.Time) > TicketMaxLifetime {
		v.logger.Warn("ticket rejected", "reason", "lifetime exceeds limit", "kid", kid, "jti", claims.ID,
			"lifetime", claims.ExpiresAt.Sub(claims.IssuedAt.Time).String())
		return nil, ErrInvalidTicket
	}
	if now.After(claims.ExpiresAt.Add(TicketClockSkew)) {
		v.logger.Warn("ticket rejected", "reason", "ticket expired", "kid", kid, "jti", claims.ID)
		return nil, ErrInvalidTicket
	}
	if claims.IssuedAt.After(now.Add(TicketClockSkew)) {
		v.logger.Warn("ticket rejected", "reason", "ticket issued in the future", "kid", kid, "jti", claims.ID)
		return nil, ErrInvalidTicket
	}
	if reason := validateRequiredClaims(&claims); reason != "" {
		v.logger.Warn("ticket rejected", "reason", reason, "kid", kid, "jti", claims.ID)
		return nil, ErrInvalidTicket
	}

	// 4. jti not seen before. Keep seen jtis until exp + clock skew so a
	// ticket cannot be replayed during the skew window.
	if !v.consumeJTI(claims.ID, now, claims.ExpiresAt.Add(TicketClockSkew)) {
		v.logger.Warn("ticket rejected", "reason", "replayed jti", "kid", kid, "jti", claims.ID)
		return nil, ErrInvalidTicket
	}

	return &VerifiedTicket{Claims: claims, KeyID: kid}, nil
}

func validateRequiredClaims(c *TicketClaims) string {
	switch {
	case c.ID == "":
		return "missing jti"
	case c.Subject == "":
		return "missing sub"
	case c.Team == "":
		return "missing team"
	case c.AS <= 0:
		return "missing or invalid as"
	case c.CourseSession == "":
		return "missing course_session"
	}
	switch c.Kind {
	case "student", "harness", "staff":
	default:
		return "invalid kind"
	}
	switch c.Op {
	case "attach":
		if c.Device == "" {
			return "missing device for attach"
		}
	case "reattach":
		if c.ShellID == "" {
			return "missing shell_id for reattach"
		}
	case "exec":
		if c.Device == "" {
			return "missing device for exec"
		}
		if c.ArgvSHA256 == "" {
			return "missing argv_sha256 for exec"
		}
		if c.Kind == "harness" && (c.CodexThreadID == "" || c.CodexItemID == "") {
			return "missing codex ids for harness exec"
		}
	default:
		return "invalid op"
	}
	return ""
}

func (v *TicketVerifier) consumeJTI(jti string, now, expires time.Time) bool {
	v.replayMu.Lock()
	defer v.replayMu.Unlock()
	if now.Sub(v.lastPrune) >= v.pruneEvery || len(v.seenJTI) > 4096 {
		for id, exp := range v.seenJTI {
			if now.After(exp) {
				delete(v.seenJTI, id)
			}
		}
		v.lastPrune = now
	}
	if exp, exists := v.seenJTI[jti]; exists && !now.After(exp) {
		return false
	}
	v.seenJTI[jti] = expires
	return true
}
