package option

// LanTLSOutboundOptions configures the lantls outbound.
//
// lantls is a private single-user protocol (route B: real TLS 1.3
// terminated by the server itself, Ed25519 device authentication
// inside the TLS connection, per-deployment wire format derived
// from the master secret). The fields mirror the standalone
// lantls client configuration.
type LanTLSOutboundOptions struct {
	DialerOptions
	ServerOptions
	// ServerName is the TLS server name (SNI). It defaults to the
	// server address host.
	ServerName string `json:"server_name,omitempty"`
	// MasterSecret is the deployment master secret in the same
	// base64 form as the master_secret.b64 file of the standalone
	// client. It derives the wire format (magic + command map),
	// so it must match the server deployment exactly.
	MasterSecret string `json:"master_secret,omitempty"`
	// MasterSecretFile loads the master secret from a file
	// (alternative to MasterSecret).
	MasterSecretFile string `json:"master_secret_file,omitempty"`
	// DeviceID is this device's numeric ID (0-15) as registered
	// on the server.
	DeviceID int `json:"device_id,omitempty"`
	// DevicePrivateKey is this device's Ed25519 private key in
	// PKCS#8 PEM form (the contents of the device_N_private.pem
	// file of the standalone client).
	DevicePrivateKey string `json:"device_private_key,omitempty"`
	// DevicePrivateKeyFile loads the device private key from a
	// file (alternative to DevicePrivateKey).
	DevicePrivateKeyFile string `json:"device_private_key_file,omitempty"`
	// PaddingScheme optionally overrides the protocol default
	// padding scheme (v0.4 syntax, e.g.
	// "stop=8,0=1200-1400,1=800-1200,...").
	PaddingScheme string `json:"padding_scheme,omitempty"`
	// TLSFingerprint selects the ClientHello shape: "chrome"
	// (default) presents a current Chrome fingerprint via uTLS
	// (GREASE, Chrome extension set, X25519MLKEM768 key share);
	// "go" uses the standard library TLS stack.
	TLSFingerprint string `json:"tls_fingerprint,omitempty"`
	// DeploymentID selects the deployment's wire-format domain
	// (v2). Empty or "jp" keeps the legacy JP derivation; other
	// values ("sg", "us", ...) derive a separate wire format from
	// the same master secret and cannot interwork with JP.
	DeploymentID string `json:"deployment_id,omitempty"`
	// PaddingMode selects the v2 padding mode: "sustained"
	// (bucket-shaped frames + idle chaff, negotiated) or
	// "prefix" (v1 behaviour). Empty selects "sustained".
	PaddingMode string `json:"padding_mode,omitempty"`
	// Session pool sizing. Zero values select the protocol
	// defaults (min 2, max 4, 64 streams per session).
	MinSessions          int `json:"min_sessions,omitempty"`
	MaxSessions          int `json:"max_sessions,omitempty"`
	MaxStreamsPerSession int `json:"max_streams_per_session,omitempty"`
}
