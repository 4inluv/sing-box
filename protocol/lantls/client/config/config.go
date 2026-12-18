package config

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

const (
	maxConfigSize = 1 << 20
)

// DefaultFallbackAddress is the default real-site backend that
// unauthenticated connections are relayed to.
const DefaultFallbackAddress = "127.0.0.1:8443"

// ServerConfig contains all server-side configuration.
type ServerConfig struct {
	DeploymentID     string         `json:"deployment_id,omitempty"`
	RelayBufferSize  int            `json:"relay_buffer_size,omitempty"`
	Padding          PaddingConfig  `json:"padding,omitempty"`
	Listen           string         `json:"listen"`
	TLS              TLSConfig      `json:"tls"`
	MasterSecretFile string         `json:"master_secret_file"`
	Devices          []DeviceConfig `json:"devices"`
	Protocol         ProtocolConfig `json:"protocol"`
	Session          SessionConfig  `json:"session"`
	Network          NetworkConfig  `json:"network"`
	UDP              UDPConfig      `json:"udp"`
	Fallback         FallbackConfig `json:"fallback"`
	Logging          LoggingConfig  `json:"logging"`
}

// ClientConfig contains all client-side configuration.
type ClientConfig struct {
	DeploymentID     string             `json:"deployment_id,omitempty"`
	RelayBufferSize  int                `json:"relay_buffer_size,omitempty"`
	Padding          PaddingConfig      `json:"padding,omitempty"`
	Protocol         ProtocolConfig     `json:"protocol,omitempty"`
	Server           string             `json:"server"`
	TLS              TLSConfig          `json:"tls"`
	Device           ClientDeviceConfig `json:"device"`
	MasterSecretFile string             `json:"master_secret_file"`
	Local            LocalConfig        `json:"local"`
	SessionPool      SessionPoolConfig  `json:"session_pool"`
	Network          NetworkConfig      `json:"network"`
	Logging          LoggingConfig      `json:"logging"`
}

// TLSConfig contains TLS configuration shared by client and server.
type TLSConfig struct {
	Enabled            bool   `json:"enabled"`
	ServerName         string `json:"server_name"`
	CertFile           string `json:"cert_file"`
	KeyFile            string `json:"key_file"`
	MinVersion         string `json:"min_version"`
	MaxVersion         string `json:"max_version"`
	InsecureSkipVerify bool   `json:"insecure_skip_verify"`
	RootCAFile         string `json:"root_ca_file"`

	// Fingerprint selects the client TLS stack shape: "chrome"
	// (the default, and the only meaningful value on clients)
	// presents a current Chrome ClientHello via uTLS; "go" uses
	// the standard library stack. Servers ignore it.
	Fingerprint string `json:"fingerprint,omitempty"`
}

// ClientHello fingerprint modes for TLSConfig.Fingerprint.
const (
	FingerprintChrome = "chrome"
	FingerprintGo     = "go"
)

// DeviceConfig represents a device registered on the server.
type DeviceConfig struct {
	ID            int    `json:"id"`
	Name          string `json:"name"`
	PublicKeyFile string `json:"public_key_file"`
	Enabled       bool   `json:"enabled"`
}

// ClientDeviceConfig represents the client's device identity.
type ClientDeviceConfig struct {
	ID             int    `json:"id"`
	PrivateKeyFile string `json:"private_key_file"`
}

// ProtocolConfig contains protocol resource limits.
type ProtocolConfig struct {
	InitialStreamWindow   int `json:"initial_stream_window,omitempty"`
	InitialSessionWindow  int `json:"initial_session_window,omitempty"`
	DataFrameSize         int `json:"data_frame_size,omitempty"`
	MultiStreamFrameSize  int `json:"multi_stream_frame_size,omitempty"`
	SingleStreamFrameSize int `json:"single_stream_frame_size,omitempty"`
	MinVersion            int `json:"min_version"`
	MaxFrameSize          int `json:"max_frame_size"`
	MaxStreamsPerSession  int `json:"max_streams_per_session"`
	MaxSessions           int `json:"max_sessions"`
	MaxBufferPerStream    int `json:"max_buffer_per_stream"`
	MaxBufferPerSession   int `json:"max_buffer_per_session"`
}

// SessionConfig contains server-side session parameters.
type SessionConfig struct {
	IdleTimeoutSeconds  int `json:"idle_timeout_seconds"`
	MaxLifetimeSeconds  int `json:"max_lifetime_seconds"`
	ReuseLimit          int `json:"reuse_limit"`
	HeartbeatMinSeconds int `json:"heartbeat_min_seconds"`
	HeartbeatMaxSeconds int `json:"heartbeat_max_seconds"`
}

// SessionPoolConfig contains client-side session pool parameters.
type SessionPoolConfig struct {
	MinSessions          int  `json:"min_sessions"`
	MaxSessions          int  `json:"max_sessions"`
	MaxStreamsPerSession int  `json:"max_streams_per_session"`
	Prewarm              bool `json:"prewarm"`
}

// NetworkConfig contains network timeout and keepalive parameters.
type NetworkConfig struct {
	DialTimeoutSeconds      int `json:"dial_timeout_seconds"`
	HandshakeTimeoutSeconds int `json:"handshake_timeout_seconds"`
	ReadTimeoutSeconds      int `json:"read_timeout_seconds"`
	WriteTimeoutSeconds     int `json:"write_timeout_seconds"`
	TCPKeepaliveSeconds     int `json:"tcp_keepalive_seconds"`
}

// UDPConfig contains UDP forwarding limits.
type UDPConfig struct {
	Enabled            bool `json:"enabled"`
	MaxDatagramSize    int  `json:"max_datagram_size"`
	IdleTimeoutSeconds int  `json:"idle_timeout_seconds"`
	MaxAssociations    int  `json:"max_associations"`
}

// FallbackConfig contains the real-site fallback relay parameters.
// When enabled, connections that fail authentication are relayed
// to Address (a TLS backend serving the genuine website) without
// any protocol bytes of our own.
type FallbackConfig struct {
	Enabled bool   `json:"enabled"`
	Address string `json:"address"`
}

// LocalConfig contains local proxy listener parameters.
type LocalConfig struct {
	Listen   string `json:"listen"`
	Protocol string `json:"protocol"`
}

// LoggingConfig contains logging parameters.
type LoggingConfig struct {
	Level        string `json:"level"`
	CountersOnly bool   `json:"counters_only"`
}

// loadJSON loads a JSON configuration with strict field checking.
func loadJSON[T any](path string) (T, error) {
	var result T

	file, err := os.Open(path)
	if err != nil {
		return result, fmt.Errorf("open configuration %q: %w", path, err)
	}
	defer file.Close()

	data, err := io.ReadAll(io.LimitReader(file, maxConfigSize+1))
	if err != nil {
		return result, fmt.Errorf("read configuration %q: %w", path, err)
	}

	if len(data) > maxConfigSize {
		return result, fmt.Errorf(

			"configuration exceeds maximum size of %d bytes",
			maxConfigSize,
		)
	}

	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()

	if err := decoder.Decode(&result); err != nil {
		return result, fmt.Errorf("decode configuration %q: %w", path, err)
	}

	// Reject trailing JSON values and other unexpected content.
	var extra any
	if err := decoder.Decode(&extra); err != io.EOF {
		if err == nil {
			return result, fmt.Errorf(
				"configuration %q contains multiple JSON values",
				path,
			)
		}

		return result, fmt.Errorf(
			"invalid trailing content in configuration %q: %w",
			path,
			err,
		)
	}

	return result, nil
}

// resolvePath resolves a relative path against the configuration directory.
func resolvePath(baseDir, value string) (string, error) {
	if value == "" {
		return "", nil
	}

	if filepath.IsAbs(value) {
		return filepath.Clean(value), nil
	}

	resolved := filepath.Join(baseDir, value)

	absolute, err := filepath.Abs(resolved)
	if err != nil {
		return "", fmt.Errorf("resolve path %q: %w", value, err)
	}

	return filepath.Clean(absolute), nil
}

// resolveServerPaths resolves all server-side file paths.
func resolveServerPaths(cfg *ServerConfig, baseDir string) error {
	var err error

	if cfg.TLS.CertFile, err = resolvePath(
		baseDir,
		cfg.TLS.CertFile,
	); err != nil {
		return err
	}

	if cfg.TLS.KeyFile, err = resolvePath(
		baseDir,
		cfg.TLS.KeyFile,
	); err != nil {
		return err
	}

	if cfg.MasterSecretFile, err = resolvePath(
		baseDir,
		cfg.MasterSecretFile,
	); err != nil {

		return err
	}

	for i := range cfg.Devices {
		cfg.Devices[i].PublicKeyFile, err = resolvePath(
			baseDir,
			cfg.Devices[i].PublicKeyFile,
		)
		if err != nil {
			return fmt.Errorf(
				"device %d public key: %w",
				cfg.Devices[i].ID,
				err,
			)
		}
	}

	return nil
}

// resolveClientPaths resolves all client-side file paths.
func resolveClientPaths(cfg *ClientConfig, baseDir string) error {
	var err error

	if cfg.Device.PrivateKeyFile, err = resolvePath(
		baseDir,
		cfg.Device.PrivateKeyFile,
	); err != nil {
		return err
	}

	if cfg.MasterSecretFile, err = resolvePath(
		baseDir,
		cfg.MasterSecretFile,
	); err != nil {
		return err
	}

	if cfg.TLS.RootCAFile, err = resolvePath(
		baseDir,
		cfg.TLS.RootCAFile,
	); err != nil {
		return err
	}

	if cfg.TLS.CertFile, err = resolvePath(
		baseDir,
		cfg.TLS.CertFile,
	); err != nil {
		return err
	}

	if cfg.TLS.KeyFile, err = resolvePath(
		baseDir,
		cfg.TLS.KeyFile,
	); err != nil {
		return err
	}

	return nil
}

// LoadServer loads and validates server configuration.
func LoadServer(path string) (*ServerConfig, error) {
	cfg, err := loadJSON[ServerConfig](path)
	if err != nil {
		return nil, err
	}

	absolutePath, err := filepath.Abs(path)
	if err != nil {
		return nil, fmt.Errorf("resolve configuration path: %w", err)
	}

	baseDir := filepath.Dir(absolutePath)

	if err := resolveServerPaths(&cfg, baseDir); err != nil {
		return nil, fmt.Errorf("resolve server paths: %w", err)
	}

	if err := cfg.ApplyV2Defaults(); err != nil {
		return nil, err
	}

	if err := ValidateServer(&cfg); err != nil {
		return nil, fmt.Errorf("invalid server configuration: %w", err)
	}

	return &cfg, nil
}

// LoadClient loads and validates client configuration.
func LoadClient(path string) (*ClientConfig, error) {
	cfg, err := loadJSON[ClientConfig](path)
	if err != nil {
		return nil, err
	}

	absolutePath, err := filepath.Abs(path)
	if err != nil {
		return nil, fmt.Errorf("resolve configuration path: %w", err)
	}

	baseDir := filepath.Dir(absolutePath)

	if err := resolveClientPaths(&cfg, baseDir); err != nil {
		return nil, fmt.Errorf("resolve client paths: %w", err)
	}

	if err := cfg.ApplyV2Defaults(); err != nil {
		return nil, err
	}

	if err := ValidateClient(&cfg); err != nil {
		return nil, fmt.Errorf("invalid client configuration: %w", err)
	}

	return &cfg, nil
}
