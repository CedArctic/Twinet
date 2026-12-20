package access

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/ssh"
)

const (
	argon2Time    uint32 = 3
	argon2Memory  uint32 = 64 * 1024
	argon2Threads uint8  = 4
	argon2KeyLen  uint32 = 32
	argon2SaltLen        = 16
	// maxArgon2Memory bounds decoded PHC memory cost so a corrupt roster cannot
	// trigger unbounded allocations during authentication.
	maxArgon2Memory uint32 = 1 << 20
)

var (
	errLegacyPasswordHash = errors.New("legacy password hash format is no longer supported; reissue passwords")
	decoyArgon2Salt       = []byte("twinet-decoy-slt")
)

// hashPassword encodes a password verifier in PHC Argon2id format.
func hashPassword(pass string, salt []byte) string {
	key := argon2.IDKey([]byte(pass), salt, argon2Time, argon2Memory, argon2Threads, argon2KeyLen)
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s",
		argon2.Version, argon2Memory, argon2Time, argon2Threads,
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(key))
}

// dummyPasswordHash burns the same Argon2id work as a real verification so an
// attacker cannot tell whether a group exists or has a valid password entry.
func dummyPasswordHash(pass []byte) {
	_ = argon2.IDKey(pass, decoyArgon2Salt, argon2Time, argon2Memory, argon2Threads, argon2KeyLen)
}

func isLegacyPasswordHash(encoded string) bool {
	return encoded != "" && !strings.HasPrefix(encoded, "$argon2id$")
}

func verifyPassword(encoded, pass string) (bool, error) {
	if !strings.HasPrefix(encoded, "$argon2id$") {
		return false, errLegacyPasswordHash
	}
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 || parts[0] != "" || parts[1] != "argon2id" {
		return false, fmt.Errorf("malformed argon2id password hash")
	}
	var version int
	if _, err := fmt.Sscanf(parts[2], "v=%d", &version); err != nil || version != argon2.Version {
		return false, fmt.Errorf("unsupported argon2id version")
	}
	var memory, iterations uint32
	var threads uint8
	if _, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &memory, &iterations, &threads); err != nil ||
		memory == 0 || memory > maxArgon2Memory || iterations == 0 || threads == 0 {
		return false, fmt.Errorf("invalid argon2id parameters")
	}
	salt, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil || len(salt) == 0 {
		return false, fmt.Errorf("invalid argon2id salt")
	}
	want, err := base64.RawStdEncoding.DecodeString(parts[5])
	if err != nil || len(want) == 0 {
		return false, fmt.Errorf("invalid argon2id digest")
	}
	got := argon2.IDKey([]byte(pass), salt, iterations, memory, threads, uint32(len(want)))
	return subtle.ConstantTimeCompare(want, got) == 1, nil
}

// marshalED25519 encodes a private key in OpenSSH's PEM format.
//
// Go's standard library can parse this format but not write it, and the
// alternative -- shelling out to ssh-keygen -- would make the gateway depend on
// a binary that need not be installed anywhere it runs.
func marshalED25519(key ed25519.PrivateKey) (*pem.Block, error) {
	pub, ok := key.Public().(ed25519.PublicKey)
	if !ok {
		return nil, fmt.Errorf("not an ed25519 key")
	}
	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		return nil, err
	}

	var check [4]byte
	if _, err := rand.Read(check[:]); err != nil {
		return nil, err
	}
	ci := uint32(check[0])<<24 | uint32(check[1])<<16 | uint32(check[2])<<8 | uint32(check[3])

	privBlob := ssh.Marshal(struct {
		Check1  uint32
		Check2  uint32
		Keytype string
		Pub     []byte
		Priv    []byte
		Comment string
	}{ci, ci, ssh.KeyAlgoED25519, pub, key, "twinet-gateway"})

	// The private section is padded to the cipher block size, which for an
	// unencrypted key is 8.
	for i := 0; len(privBlob)%8 != 0; i++ {
		privBlob = append(privBlob, byte(i+1))
	}

	blob := ssh.Marshal(struct {
		CipherName   string
		KdfName      string
		KdfOpts      string
		NumKeys      uint32
		PubKey       []byte
		PrivKeyBlock []byte
	}{"none", "none", "", 1, sshPub.Marshal(), privBlob})

	return &pem.Block{
		Type:  "OPENSSH PRIVATE KEY",
		Bytes: append([]byte("openssh-key-v1\x00"), blob...),
	}, nil
}
