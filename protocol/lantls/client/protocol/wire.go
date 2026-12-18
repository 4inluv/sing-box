package protocol

import (
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"strings"

	"github.com/sagernet/sing-box/protocol/lantls/client/cryptox"
)

// Deployment-specific wire format derivation (design v0.5 P1).
//
// The command-byte mapping is derived from the deployment master
// secret via HKDF-SHA256. Client and server derive the identical
// mapping locally; it is never transmitted. Deployments with
// different master secrets speak different wire formats.
const (
	commandMapHKDFInfo = "lantls-cmd-map"
	commandMapHKDFSalt = "lantls-wire-v1"
)

// DeploymentWireSecret domain-separates the existing wire derivations.
// The empty ID and "jp" return a copy of the original master secret, so the
// deployed JP magic, command permutation and signed auth block stay identical.
// Other deployments use a length-unambiguous HKDF context; the effective
// secret is fed into the existing magic and command-map derivations.
func DeploymentWireSecret(masterSecret []byte, deploymentID string) ([]byte, error) {
	if len(masterSecret) != cryptox.MasterSecretSize {
		return nil, cryptox.ErrInvalidMasterSecret
	}
	if deploymentID == "" || deploymentID == "jp" {
		return append([]byte(nil), masterSecret...), nil
	}
	if len(deploymentID) > 64 || strings.ContainsAny(deploymentID, "\x00\r\n") {
		return nil, errors.New("invalid deployment ID")
	}
	return cryptox.DeriveKey(masterSecret, []byte("lantls-deployment-v2"), []byte("lantls-wire-deployment\x00"+deploymentID), cryptox.MasterSecretSize)
}

// CommandCodec maps logical protocol commands to the wire bytes
// used by one deployment.
type CommandCodec struct {
	enc [256]byte
	dec [256]byte
	ok  [256]bool
}

// IdentityCommandCodec returns the identity mapping, where every
// command uses its logical value as its wire byte. It exists for
// tests and for sessions created without a deployment secret.
func IdentityCommandCodec() *CommandCodec {
	c := &CommandCodec{}
	for i := 0; i < 256; i++ {
		c.enc[i] = byte(i)
		c.dec[i] = byte(i)
		c.ok[i] = Command(i).IsValid()
	}
	return c
}

// DeriveCommandCodec derives the per-deployment command mapping
// from the deployment master secret.
//
// A 256-byte permutation is generated with a Fisher-Yates shuffle
// driven by ChaCha8 (math/rand/v2) seeded from HKDF output. The Go
// ChaCha8 algorithm is fully specified, so both sides derive the
// identical permutation from the same secret.
func DeriveCommandCodec(masterSecret []byte) (*CommandCodec, error) {
	if len(masterSecret) != cryptox.MasterSecretSize {
		return nil, fmt.Errorf(
			"%w: expected %d bytes, got %d",
			cryptox.ErrInvalidMasterSecret,
			cryptox.MasterSecretSize,
			len(masterSecret),
		)
	}

	seed, err := cryptox.DeriveKey(
		masterSecret,
		[]byte(commandMapHKDFSalt),
		[]byte(commandMapHKDFInfo),
		32,
	)
	if err != nil {
		return nil, fmt.Errorf("derive command map seed: %w", err)
	}

	var seedArr [32]byte
	copy(seedArr[:], seed)
	clear(seed)

	rng := rand.New(rand.NewChaCha8(seedArr))
	clear(seedArr[:])

	perm := make([]byte, 256)
	for i := range perm {
		perm[i] = byte(i)
	}
	rng.Shuffle(256, func(i, j int) {
		perm[i], perm[j] = perm[j], perm[i]
	})

	c := &CommandCodec{}
	for logical := 0; logical < 256; logical++ {
		wire := perm[logical]
		c.enc[logical] = wire
		c.dec[wire] = byte(logical)
		c.ok[wire] = Command(logical).IsValid()
	}
	clear(perm)

	return c, nil
}

// Encode maps a logical command to its wire byte.
func (c *CommandCodec) Encode(cmd Command) byte {
	return c.enc[byte(cmd)]
}

// Decode maps a wire byte back to its logical command. Wire bytes
// that do not correspond to a defined command are rejected.
func (c *CommandCodec) Decode(b byte) (Command, error) {
	if !c.ok[b] {
		return 0, fmt.Errorf("%w: 0x%02x", ErrInvalidCommand, b)
	}
	return Command(c.dec[b]), nil
}

// WriteFrame writes one frame using this codec's command mapping.
func (c *CommandCodec) WriteFrame(w io.Writer, frame *Frame, maxPayload int) error {
	if c == nil {
		return errors.New("nil command codec")
	}
	return writeFrame(w, frame, maxPayload, c.Encode)
}

// ReadFrame reads one frame using this codec's command mapping.
func (c *CommandCodec) ReadFrame(r io.Reader, maxPayload int) (*Frame, error) {
	if c == nil {
		return nil, errors.New("nil command codec")
	}
	return readFrame(r, maxPayload, c.Decode)
}

// WriteFrame writes one frame using the identity command mapping.
func WriteFrame(w io.Writer, frame *Frame, maxPayload int) error {
	return writeFrame(w, frame, maxPayload, func(cmd Command) byte {
		return byte(cmd)
	})
}

// ReadFrame reads one frame using the identity command mapping.
func ReadFrame(r io.Reader, maxPayload int) (*Frame, error) {
	return readFrame(r, maxPayload, func(b byte) (Command, error) {
		cmd := Command(b)
		if !cmd.IsValid() {
			return 0, fmt.Errorf("%w: 0x%02x", ErrInvalidCommand, b)
		}
		return cmd, nil
	})
}
