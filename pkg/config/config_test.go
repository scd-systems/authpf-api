package config

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	yaml "gopkg.in/yaml.v3"
)

// TestNew tests config creation
func TestNew(t *testing.T) {
	cfg := New()

	assert.NotNil(t, cfg)
	assert.IsType(t, &ConfigFile{}, cfg)
}

// TestLoadConfig_ValidConfig tests loading a valid configuration file
func TestLoadConfig_ValidConfig(t *testing.T) {
	// Create a temporary config file
	tmpDir := t.TempDir()
	configPath := filepath.Join(tmpDir, "config.yaml")

	validConfig := `
defaults:
  pfctlBinary: /sbin/pfctl

server:
  bind: 127.0.0.1
  port: 8080
  logfile: /var/log/authpf-api.log
  elevatorMode: sudo
  jwtTokenTimeout: 8h
  jwtSecret: my-secret-key-1234567890-1337-12

authpf:
  timeout: 1h
  userRulesRootFolder: /etc/authpf
  userRulesFile: rules
  anchorName: authpf
  flushFilter:
    - nat
    - rules

rbac:
  roles:
    admin:
      permissions:
        - read
        - write
  users:
    testuser:
      password: test
      role: admin
`

	// Write config file with secure permissions (0640)
	err := os.WriteFile(configPath, []byte(validConfig), 0640)
	assert.NoError(t, err)

	// Load config
	cfg := New()
	err = cfg.LoadConfig(configPath)

	assert.NoError(t, err)
	assert.Equal(t, "/sbin/pfctl", cfg.Defaults.PfctlBinary)
	assert.Equal(t, "127.0.0.1", cfg.Server.Bind)
	assert.Equal(t, uint16(8080), cfg.Server.Port)
	assert.Equal(t, "1h", cfg.AuthPF.Timeout)
}

// TestLoadConfig_FileNotFound tests loading non-existent config file
func TestLoadConfig_FileNotFound(t *testing.T) {
	cfg := New()
	err := cfg.LoadConfig("/nonexistent/config.yaml")

	assert.Error(t, err)
	assert.Contains(t, err.Error(), "cannot access config file")
}

// TestLoadConfig_InsecurePermissions tests loading config with insecure permissions
func TestLoadConfig_InsecurePermissions(t *testing.T) {
	tmpDir := t.TempDir()
	configPath := filepath.Join(tmpDir, "config.yaml")

	validConfig := `
defaults:
  pfctlBinary: /sbin/pfctl

server:
  bind: 127.0.0.1
  port: 8080
  logfile: /var/log/authpf-api.log
  elevatorMode: sudo

authpf:
  timeout: 1h
  userRulesRootFolder: /etc/authpf
  userRulesFile: rules
  anchorName: authpf
  flushFilter:
    - nat
`

	// Write config file with insecure permissions (0644)
	err := os.WriteFile(configPath, []byte(validConfig), 0644)
	assert.NoError(t, err)

	cfg := New()
	err = cfg.LoadConfig(configPath)

	assert.Error(t, err)
	assert.Contains(t, err.Error(), "insecure permissions")
}

// TestLoadConfig_InvalidYAML tests loading invalid YAML config
func TestLoadConfig_InvalidYAML(t *testing.T) {
	tmpDir := t.TempDir()
	configPath := filepath.Join(tmpDir, "config.yaml")

	invalidConfig := `
invalid: yaml: content: [
`

	err := os.WriteFile(configPath, []byte(invalidConfig), 0640)
	assert.NoError(t, err)

	cfg := New()
	err = cfg.LoadConfig(configPath)

	assert.Error(t, err)
	assert.Contains(t, err.Error(), "cannot parse config file")
}

// TestValidateRequiredSections_MissingDefaults tests validation with missing defaults
func TestValidateRequiredSections_MissingDefaults(t *testing.T) {
	cfg := &ConfigFile{
		Server: ConfigFileServer{
			Bind:         "127.0.0.1",
			Port:         8080,
			Logfile:      "/var/log/authpf-api.log",
			ElevatorMode: "sudo",
		},
		AuthPF: ConfigFileAuthPF{
			Timeout:             "1h",
			UserRulesRootFolder: "/etc/authpf",
			UserRulesFile:       "rules",
			AnchorName:          "authpf",
			FlushFilter:         []string{"nat"},
		},
	}

	err := cfg.validateRequiredSections()

	assert.Error(t, err)
	assert.Contains(t, err.Error(), "defaults.pfctlBinary")
}

// TestValidateRequiredSections_MissingServer tests validation with missing server fields
func TestValidateRequiredSections_MissingServer(t *testing.T) {
	cfg := &ConfigFile{
		Defaults: ConfigFileDefaults{
			PfctlBinary: "/sbin/pfctl",
		},
		AuthPF: ConfigFileAuthPF{
			Timeout:             "1h",
			UserRulesRootFolder: "/etc/authpf",
			UserRulesFile:       "rules",
			AnchorName:          "authpf",
			FlushFilter:         []string{"nat"},
		},
	}

	err := cfg.validateRequiredSections()

	assert.Error(t, err)
	assert.Contains(t, err.Error(), "server.bind")
	assert.Contains(t, err.Error(), "server.port")
	assert.Contains(t, err.Error(), "server.logfile")
	assert.Contains(t, err.Error(), "server.elevatorMode")
}

// TestValidateRequiredSections_MissingAuthPF tests validation with missing authpf fields
func TestValidateRequiredSections_MissingAuthPF(t *testing.T) {
	cfg := &ConfigFile{
		Defaults: ConfigFileDefaults{
			PfctlBinary: "/sbin/pfctl",
		},
		Server: ConfigFileServer{
			Bind:         "127.0.0.1",
			Port:         8080,
			Logfile:      "/var/log/authpf-api.log",
			ElevatorMode: "sudo",
		},
	}

	err := cfg.validateRequiredSections()

	assert.Error(t, err)
	assert.Contains(t, err.Error(), "authpf.timeout")
	assert.Contains(t, err.Error(), "authpf.userRulesRootFolder")
	assert.Contains(t, err.Error(), "authpf.userRulesFile")
	assert.Contains(t, err.Error(), "authpf.anchorName")
	assert.Contains(t, err.Error(), "authpf.flushFilter")
}

// TestValidateRequiredSections_ValidConfig tests validation with valid config
func TestValidateRequiredSections_ValidConfig(t *testing.T) {
	cfg := &ConfigFile{
		Defaults: ConfigFileDefaults{
			PfctlBinary: "/sbin/pfctl",
		},
		Server: ConfigFileServer{
			Bind:         "127.0.0.1",
			Port:         8080,
			Logfile:      "/var/log/authpf-api.log",
			ElevatorMode: "sudo",
		},
		AuthPF: ConfigFileAuthPF{
			Timeout:             "1h",
			UserRulesRootFolder: "/etc/authpf",
			UserRulesFile:       "rules",
			AnchorName:          "authpf",
			FlushFilter:         []string{"nat", "rules"},
		},
	}

	err := cfg.validateRequiredSections()

	assert.NoError(t, err)
}

// base64SampleSecret is what "openssl rand -base64 32" produces, the value the
// docs recommend operators put into server.jwtSecret.
const base64SampleSecret = "n9YaRcsGDs/zkkzCR3NkbnWS7yOe/KnUYgASazPojGM="

// jwtSecretFixture returns a config that only differs in server.jwtSecret, so
// each case exercises the secret rule and nothing else.
func jwtSecretFixture(secret string) *ConfigFile {
	cfg := &ConfigFile{
		Defaults: ConfigFileDefaults{
			PfctlBinary: "/sbin/pfctl",
		},
		Server: ConfigFileServer{
			Bind:         "127.0.0.1",
			Port:         8080,
			Logfile:      "/var/log/authpf-api.log",
			ElevatorMode: "sudo",
			JwtSecret:    secret,
		},
		AuthPF: ConfigFileAuthPF{
			Timeout:             "1h",
			UserRulesRootFolder: "/etc/authpf",
			UserRulesFile:       "rules",
			AnchorName:          "authpf",
			FlushFilter:         []string{"nat"},
		},
	}
	return cfg
}

// TestValidateRequiredSections_JwtSecretStrength covers the RFC 7518 section
// 3.2 floor for server.jwtSecret. A configured HS256 key below 32 bytes can be
// recovered offline from a single issued token, which lets the attacker mint
// tokens for any configured user including admin.
func TestValidateRequiredSections_JwtSecretStrength(t *testing.T) {
	tests := []struct {
		name    string
		secret  string
		wantErr string
	}{
		{
			name:    "single character from the reported attack",
			secret:  "x",
			wantErr: "server.jwtSecret must be at least 32 characters, got 1",
		},
		{
			name:    "low entropy prose",
			secret:  "changeme",
			wantErr: "server.jwtSecret must be at least 32 characters, got 8",
		},
		{
			name:    "one byte below the floor",
			secret:  strings.Repeat("a", minJwtSecretLength-1),
			wantErr: fmt.Sprintf("must be at least %d characters, got %d", minJwtSecretLength, minJwtSecretLength-1),
		},
		{
			name:    "spaces only",
			secret:  "   ",
			wantErr: "server.jwtSecret is set but contains only whitespace",
		},
		{
			name:    "tab and newline only",
			secret:  "\t \n",
			wantErr: "server.jwtSecret is set but contains only whitespace",
		},
		{
			name:    "exactly at the floor",
			secret:  strings.Repeat("a", minJwtSecretLength),
			wantErr: "",
		},
		{
			name:    "base64 sample from openssl rand",
			secret:  base64SampleSecret,
			wantErr: "",
		},
		{
			name:    "unset keeps the random fallback",
			secret:  "",
			wantErr: "",
		},
		{
			name:    "long secret with inner whitespace",
			secret:  "correct horse battery staple hunter2",
			wantErr: "",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := jwtSecretFixture(tt.secret).validateRequiredSections()

			if tt.wantErr == "" {
				assert.NoError(t, err)
				return
			}

			require := assert.New(t)
			require.Error(err)
			require.Contains(err.Error(), tt.wantErr)
			// The error text goes to stderr and into the log, so the secret
			// itself must never appear in it.
			require.NotContains(err.Error(), tt.secret)
		})
	}
}

// TestLoadConfig_RejectsWeakJwtSecret proves the strength check is wired into
// LoadConfig, the only path that fills the signing key - a validator that is
// never reached would leave the offline-crack path open.
func TestLoadConfig_RejectsWeakJwtSecret(t *testing.T) {
	tests := []struct {
		name    string
		yaml    string
		wantErr string
	}{
		{
			name:    "single character",
			yaml:    `jwtSecret: "x"`,
			wantErr: "server.jwtSecret must be at least 32 characters, got 1",
		},
		{
			name:    "quoted whitespace",
			yaml:    `jwtSecret: "    "`,
			wantErr: "server.jwtSecret is set but contains only whitespace",
		},
		{
			name:    "quoted short prose",
			yaml:    `jwtSecret: "your-secret-key"`,
			wantErr: "server.jwtSecret must be at least 32 characters, got 15",
		},
		{
			name:    "empty value falls back to a random secret",
			yaml:    `jwtSecret:`,
			wantErr: "",
		},
		{
			name:    "base64 sample from openssl rand",
			yaml:    `jwtSecret: "` + base64SampleSecret + `"`,
			wantErr: "",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			configPath := filepath.Join(t.TempDir(), "config.yaml")
			body := "defaults:\n  pfctlBinary: /sbin/pfctl\n\nserver:\n  bind: 127.0.0.1\n  port: 8080\n  logfile: /var/log/authpf-api.log\n  elevatorMode: sudo\n  " + tt.yaml + "\n\nauthpf:\n  timeout: 1h\n  userRulesRootFolder: /etc/authpf\n  userRulesFile: rules\n  anchorName: authpf\n  flushFilter:\n    - nat\n\nrbac:\n  roles:\n    admin:\n      permissions:\n        - read\n  users:\n    testuser:\n      password: test\n      role: admin\n"
			require := assert.New(t)
			require.NoError(os.WriteFile(configPath, []byte(body), 0640))

			err := New().LoadConfig(configPath)

			if tt.wantErr == "" {
				require.NoError(err)
				return
			}
			require.Error(err)
			require.Contains(err.Error(), tt.wantErr)
		})
	}
}

// TestLoadConfig_CompleteValidConfig tests loading a complete valid configuration
func TestLoadConfig_CompleteValidConfig(t *testing.T) {
	tmpDir := t.TempDir()
	configPath := filepath.Join(tmpDir, "config.yaml")

	completeConfig := `
defaults:
  pfctlBinary: /sbin/pfctl

server:
  bind: 0.0.0.0
  port: 9090
  logfile: /var/log/authpf-api.log
  elevatorMode: doas
  jwtTokenTimeout: 24h
  jwtSecret: my-secret-key-1234567890-1337-12

authpf:
  timeout: 2h
  userRulesRootFolder: /etc/authpf/rules
  userRulesFile: user.rules
  anchorName: authpf-anchor
  flushFilter:
    - nat
    - rules
    - states
  onShutdown: flush
  onStartup: load

rbac:
  roles:
    admin:
      permissions:
        - read
        - write
        - delete
    user:
      permissions:
        - read
  users:
    admin:
      password: admin-hash
      role: admin
      userId: 1
    user1:
      password: user-hash
      role: user
      userId: 1000
`

	err := os.WriteFile(configPath, []byte(completeConfig), 0640)
	assert.NoError(t, err)

	cfg := New()
	err = cfg.LoadConfig(configPath)

	assert.NoError(t, err)
	assert.Equal(t, "/sbin/pfctl", cfg.Defaults.PfctlBinary)
	assert.Equal(t, "0.0.0.0", cfg.Server.Bind)
	assert.Equal(t, uint16(9090), cfg.Server.Port)
	assert.Equal(t, "/var/log/authpf-api.log", cfg.Server.Logfile)
	assert.Equal(t, "doas", cfg.Server.ElevatorMode)
	assert.Equal(t, "24h", cfg.Server.JwtTokenTimeout)
	assert.Equal(t, "my-secret-key-1234567890-1337-12", cfg.Server.JwtSecret)
	assert.Equal(t, "2h", cfg.AuthPF.Timeout)
	assert.Equal(t, "/etc/authpf/rules", cfg.AuthPF.UserRulesRootFolder)
	assert.Equal(t, "user.rules", cfg.AuthPF.UserRulesFile)
	assert.Equal(t, "authpf-anchor", cfg.AuthPF.AnchorName)
	assert.Equal(t, 3, len(cfg.AuthPF.FlushFilter))
	assert.Equal(t, 2, len(cfg.Rbac.Roles))
	assert.Equal(t, 2, len(cfg.Rbac.Users))
}

// TestConfigFileTypes tests config file types structure
func TestConfigFileTypes(t *testing.T) {
	cfg := &ConfigFile{
		Defaults: ConfigFileDefaults{
			PfctlBinary: "/sbin/pfctl",
		},
		Server: ConfigFileServer{
			Bind:            "127.0.0.1",
			Port:            8080,
			Logfile:         "/var/log/authpf-api.log",
			ElevatorMode:    "sudo",
			JwtTokenTimeout: "8h",
			JwtSecret:       "secret",
			SSL: ConfigFileServerSSL{
				Certificate: "/etc/ssl/cert.pem",
				Key:         "/etc/ssl/key.pem",
			},
		},
		AuthPF: ConfigFileAuthPF{
			Timeout:             "1h",
			UserRulesRootFolder: "/etc/authpf",
			UserRulesFile:       "rules",
			AnchorName:          "authpf",
			FlushFilter:         []string{"nat"},
			OnShutdown:          "flush",
			OnStartup:           "load",
		},
		Rbac: ConfigFileRbac{
			Roles: map[string]ConfigFileRbacRoles{
				"admin": {
					Permissions: []string{"read", "write"},
				},
			},
			Users: map[string]ConfigFileRbacUsers{
				"admin": {
					Password: "hash",
					Role:     "admin",
					UserID:   1,
				},
			},
		},
	}

	assert.NotNil(t, cfg)
	assert.Equal(t, "/sbin/pfctl", cfg.Defaults.PfctlBinary)
	assert.Equal(t, "/etc/ssl/cert.pem", cfg.Server.SSL.Certificate)
	assert.Equal(t, 1, len(cfg.AuthPF.FlushFilter))
	assert.Equal(t, 1, len(cfg.Rbac.Roles))
	assert.Equal(t, 1, len(cfg.Rbac.Users))
}

// maxValidTimeout is the documented upper bound for a token timeout: 30 days.
const maxValidTimeout = 30 * 24 * time.Hour

// TestValidateTokenTimeoutValueValid covers accepted timeout values.
func TestValidateTokenTimeoutValueValid(t *testing.T) {
	tests := []struct {
		name  string
		input string
		want  time.Duration
	}{
		{"hours only", "8", 8 * time.Hour},
		{"hours with unit", "8h", 8 * time.Hour},
		{"single minute", "1m", time.Minute},
		{"minutes", "30m", 30 * time.Minute},
		{"single hour", "1h", time.Hour},
		{"single day", "1d", 24 * time.Hour},
		{"two days", "2d", 48 * time.Hour},
		{"week in days", "7d", 168 * time.Hour},
		{"max as days", "30d", maxValidTimeout},
		{"max as hours", "720h", maxValidTimeout},
		{"leading zero", "08", 8 * time.Hour},
		{"surrounded by spaces", " 8h ", 8 * time.Hour},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := ValidateTokenTimeoutValue(tt.input)
			assert.NoError(t, err, "input %q must be accepted", tt.input)
			assert.Equal(t, tt.want, got)
		})
	}
}

// TestValidateTokenTimeoutValueInvalid covers rejected timeout values.
// Only digits plus the unit letters d, h and m are allowed; anything above
// 30 days or not strictly positive is rejected.
func TestValidateTokenTimeoutValueInvalid(t *testing.T) {
	tests := []struct {
		name  string
		input string
	}{
		{"empty", ""},
		{"spaces only", "   "},
		{"no digits", "hours"},
		{"unit only", "d"},
		{"unknown unit", "8x"},
		{"week unit", "1w"},
		{"uppercase day", "1D"},
		{"seconds unit", "30s"},
		{"combined units", "1d12h"},
		{"double unit", "30mm"},
		{"unit before digits", "m30"},
		{"inner space", "30 h"},
		{"fraction", "1.5h"},
		{"minus sign", "-1h"},
		{"plus sign", "+8"},
		{"zero hours", "0"},
		{"zero minutes", "0m"},
		{"one hour over max", "721h"},
		{"one day over max", "31d"},
		{"far over max", "1000h"},
		{"digit overflow", "99999999999999999999h"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := ValidateTokenTimeoutValue(tt.input)
			assert.Error(t, err, "input %q must be rejected", tt.input)
			assert.Equal(t, time.Duration(0), got, "must return zero duration on error")
		})
	}
}

// TestValidateTokenTimeoutValueErrorMessages locks in the hints users see in
// the server log when their config is wrong.
func TestValidateTokenTimeoutValueErrorMessages(t *testing.T) {
	_, err := ValidateTokenTimeoutValue("8x")
	assert.ErrorContains(t, err, "invalid token timeout")

	_, err = ValidateTokenTimeoutValue("31d")
	assert.ErrorContains(t, err, "maximum")
}

// TestValidateSchedulerIntervalValid covers accepted scheduler intervals. A
// bare number is seconds, the form README.md and authpf-api.conf.sample use.
func TestValidateSchedulerIntervalValid(t *testing.T) {
	tests := []struct {
		name  string
		input string
		want  time.Duration
	}{
		{"empty selects the default", "", DefaultSchedulerInterval},
		{"spaces only select the default", "   ", DefaultSchedulerInterval},
		{"bare number is seconds", "60", 60 * time.Second},
		{"bare number one is the minimum", "1", time.Second},
		{"leading zero", "060", 60 * time.Second},
		{"seconds unit", "2s", 2 * time.Second},
		{"minutes unit", "15m", 15 * time.Minute},
		{"hours unit", "2h", 2 * time.Hour},
		{"mixed duration", "1m30s", 90 * time.Second},
		{"above a minute as seconds", "90s", 90 * time.Second},
		{"surrounded by spaces", " 30s ", 30 * time.Second},
		{"maximum as hours", "720h", maxSchedulerInterval},
		{"maximum as bare seconds", "2592000", maxSchedulerInterval},
		{"just below the maximum", "719h59m59s", maxSchedulerInterval - time.Second},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := ValidateSchedulerInterval(tt.input)
			assert.NoError(t, err, "input %q must be accepted", tt.input)
			assert.Equal(t, tt.want, got)
		})
	}
}

// TestValidateSchedulerIntervalInvalid covers the values that used to reach
// time.NewTicker as a non-positive interval and panic the scheduler goroutine.
func TestValidateSchedulerIntervalInvalid(t *testing.T) {
	tests := []struct {
		name  string
		input string
	}{
		{"negative seconds", "-30"},
		{"negative duration", "-5s"},
		{"negative minutes", "-1m"},
		{"zero", "0"},
		{"zero with unit", "0s"},
		{"zero minutes", "0m"},
		{"sub-second", "500ms"},
		{"one microsecond", "1us"},
		{"unit only", "s"},
		{"unknown unit", "60x"},
		{"text", "abc"},
		{"inner space", "60 s"},
		{"exponent notation", "1e3"},
		{"unit overflow", "99999999999999999999h"},
		{"one hour above the maximum", "721h"},
		{"one second above the maximum", "2592001s"},
		{"far above the maximum", "8760h"},
		{"day unit is not a Go duration unit", "31d"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := ValidateSchedulerInterval(tt.input)
			assert.Error(t, err, "input %q must be rejected", tt.input)
			assert.Equal(t, time.Duration(0), got, "must return zero duration on error")
		})
	}
}

// TestValidateSchedulerIntervalErrorMessages locks in the hints users see in
// the server log when their config is wrong.
func TestValidateSchedulerIntervalErrorMessages(t *testing.T) {
	_, err := ValidateSchedulerInterval("abc")
	assert.ErrorContains(t, err, "invalid authpf.schedulerInterval")

	_, err = ValidateSchedulerInterval("-5s")
	assert.ErrorContains(t, err, "below the minimum of 1s")

	_, err = ValidateSchedulerInterval("721h")
	assert.ErrorContains(t, err, "maximum of 30 days")
}

// TestSchedulerIntervalWarnThreshold pins the boundary the server warns at: the
// value stays accepted, the operator just gets told that anchors stay active up
// to a full interval past their own timeout.
func TestSchedulerIntervalWarnThreshold(t *testing.T) {
	assert.Equal(t, 30*time.Minute, SchedulerIntervalWarnThreshold)

	at, err := ValidateSchedulerInterval("30m")
	assert.NoError(t, err)
	assert.False(t, at > SchedulerIntervalWarnThreshold, "30m itself must not warn")

	over, err := ValidateSchedulerInterval("30m1s")
	assert.NoError(t, err)
	assert.True(t, over > SchedulerIntervalWarnThreshold, "30m1s must warn")
}

func TestValidateMacroKey(t *testing.T) {
	tests := []struct {
		name    string
		key     string
		wantErr bool
		errMsg  string
	}{
		{name: "plain key", key: "my_macro", wantErr: false},
		{name: "uppercase key", key: "SERVER_1_PORT", wantErr: false},
		// errMsg carries the full charset here so the message and the regex
		// cannot drift apart silently again.
		{
			name:    "leading underscore rejected, pf.conf documents letter-first",
			key:     "_internal",
			wantErr: true,
			errMsg:  `invalid macro key "_internal", only [A-Za-z][A-Za-z0-9_]* allowed`,
		},
		{name: "reserved-looking but distinct key", key: "user_ip2", wantErr: false},
		{name: "mixed case is not the reserved name", key: "User_Ip", wantErr: false},
		{
			name:    "user_ip always rejected, the app passes -D user_ip itself",
			key:     "user_ip",
			wantErr: true,
			errMsg:  "collides with the built-in pfctl macro",
		},
		{
			name:    "user_id always rejected, the app passes -D user_id itself",
			key:     "user_id",
			wantErr: true,
			errMsg:  "collides with the built-in pfctl macro",
		},
		{name: "empty key", key: "", wantErr: true, errMsg: "invalid macro key"},
		{name: "leading digit", key: "1port", wantErr: true, errMsg: "invalid macro key"},
		{name: "hyphen", key: "my-macro", wantErr: true, errMsg: "invalid macro key"},
		{name: "dot", key: "my.macro", wantErr: true, errMsg: "invalid macro key"},
		{name: "space", key: "my macro", wantErr: true, errMsg: "invalid macro key"},
		{name: "shell metacharacters", key: "x;rm", wantErr: true, errMsg: "invalid macro key"},
		{name: "argv injection shape", key: "x=1 -F all", wantErr: true, errMsg: "invalid macro key"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := validateMacroKey(tt.key)
			if tt.wantErr {
				assert.Error(t, err)
				assert.Contains(t, err.Error(), tt.errMsg)
			} else {
				assert.NoError(t, err)
			}
		})
	}
}

func TestValidateLength(t *testing.T) {
	tests := []struct {
		name    string
		value   string
		minLen  int
		maxLen  int
		wantErr bool
		errMsg  string
	}{
		{
			name:    "valid value within bounds",
			value:   "hello",
			minLen:  1,
			maxLen:  128,
			wantErr: false,
		},
		{
			name:    "value at minimum length",
			value:   "a",
			minLen:  1,
			maxLen:  128,
			wantErr: false,
		},
		{
			name:    "value at maximum length",
			value:   "abcdefghij",
			minLen:  1,
			maxLen:  10,
			wantErr: false,
		},
		{
			name:    "value below minimum length",
			value:   "",
			minLen:  1,
			maxLen:  128,
			wantErr: true,
			errMsg:  "below minimum length",
		},
		{
			name:    "value exceeds maximum length",
			value:   "toolongvalue",
			minLen:  1,
			maxLen:  5,
			wantErr: true,
			errMsg:  "exceeds maximum length",
		},
		{
			name:    "multibyte UTF-8 runes counted correctly",
			value:   "日本語テスト",
			minLen:  1,
			maxLen:  5,
			wantErr: true,
			errMsg:  "exceeds maximum length",
		},
		{
			name:    "multibyte UTF-8 runes within max",
			value:   "日本語",
			minLen:  1,
			maxLen:  5,
			wantErr: false,
		},
		{
			name:    "exact minimum equals maximum",
			value:   "x",
			minLen:  1,
			maxLen:  1,
			wantErr: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := validateLength(tt.value, tt.minLen, tt.maxLen)
			if tt.wantErr {
				assert.Error(t, err)
				assert.Contains(t, err.Error(), tt.errMsg)
			} else {
				assert.NoError(t, err)
			}
		})
	}
}

func TestValidateAlphanumericASCII(t *testing.T) {
	tests := []struct {
		name    string
		value   string
		wantErr bool
		errMsg  string
	}{
		{
			name:    "valid lowercase letters",
			value:   "hello",
			wantErr: false,
		},
		{
			name:    "valid uppercase letters",
			value:   "HELLO",
			wantErr: false,
		},
		{
			name:    "valid digits",
			value:   "12345",
			wantErr: false,
		},
		{
			name:    "valid mixed alphanumeric",
			value:   "Hello123",
			wantErr: false,
		},
		{
			name:    "valid with underscore",
			value:   "hello_world",
			wantErr: false,
		},
		{
			name:    "valid with dot",
			value:   "hello.world",
			wantErr: false,
		},
		{
			name:    "valid all allowed special chars",
			value:   "A1_b2.C3",
			wantErr: false,
		},
		{
			name:    "empty string",
			value:   "",
			wantErr: true,
			errMsg:  "input must not be empty",
		},
		{
			name:    "contains space",
			value:   "hello world",
			wantErr: true,
			errMsg:  "invalid characters found in config parameter",
		},
		{
			name:    "contains hyphen",
			value:   "hello-world",
			wantErr: true,
			errMsg:  "invalid characters found in config parameter",
		},
		{
			name:    "contains slash",
			value:   "hello/world",
			wantErr: true,
			errMsg:  "invalid characters found in config parameter",
		},
		{
			name:    "contains at-sign",
			value:   "user@host",
			wantErr: true,
			errMsg:  "invalid characters found in config parameter",
		},
		{
			name:    "contains unicode character",
			value:   "héllo",
			wantErr: true,
			errMsg:  "invalid characters found in config parameter",
		},
		{
			name:    "contains semicolon",
			value:   "val;ue",
			wantErr: true,
			errMsg:  "invalid characters found in config parameter",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := validateAlphanumericASCII(tt.name, tt.value)
			if tt.wantErr {
				assert.Error(t, err)
				assert.Contains(t, err.Error(), tt.errMsg)
			} else {
				assert.NoError(t, err)
			}
		})
	}
}

func TestValidateIPAddr(t *testing.T) {
	tests := []struct {
		name    string
		value   string
		wantErr bool
		errMsg  string
	}{
		{
			name:    "empty string is allowed (optional field)",
			value:   "",
			wantErr: false,
		},
		{
			name:    "valid IPv4 address",
			value:   "192.168.1.1",
			wantErr: false,
		},
		{
			name:    "valid IPv4 loopback",
			value:   "127.0.0.1",
			wantErr: false,
		},
		{
			name:    "valid IPv4 broadcast",
			value:   "255.255.255.255",
			wantErr: false,
		},
		{
			name:    "valid IPv6 address",
			value:   "2001:db8::1",
			wantErr: false,
		},
		{
			name:    "valid IPv6 loopback",
			value:   "::1",
			wantErr: false,
		},
		{
			name:    "valid IPv6 full address",
			value:   "fe80::1ff:fe23:4567:890a",
			wantErr: false,
		},
		{
			name:    "invalid IP - random string",
			value:   "not-an-ip",
			wantErr: true,
			errMsg:  "invalid userIP address found in config file",
		},
		{
			name:    "invalid IP - out of range octet",
			value:   "999.999.999.999",
			wantErr: true,
			errMsg:  "invalid userIP address found in config file",
		},
		{
			name:    "invalid IP - incomplete address",
			value:   "192.168.1",
			wantErr: true,
			errMsg:  "invalid userIP address found in config file",
		},
		{
			name:    "invalid IP - CIDR notation not accepted",
			value:   "192.168.1.0/24",
			wantErr: true,
			errMsg:  "invalid userIP address found in config file",
		},
		{
			name:    "whitespace-only string",
			value:   "   ",
			wantErr: true,
			errMsg:  "empty userIP address found in config file",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := validateIPAddr(tt.value)
			if tt.wantErr {
				assert.Error(t, err)
				assert.Contains(t, err.Error(), tt.errMsg)
			} else {
				assert.NoError(t, err)
			}
		})
	}
}

// TestValidateConfig_JwtTokenTimeout checks that a broken jwtTokenTimeout is
// reported at startup instead of failing the first login with HTTP 500.
func TestValidateConfig_JwtTokenTimeout(t *testing.T) {
	tests := []struct {
		name    string
		timeout string
		wantErr bool
	}{
		{name: "unset falls back to the login default", timeout: "", wantErr: false},
		{name: "bare number is hours", timeout: "8", wantErr: false},
		{name: "days accepted", timeout: "2d", wantErr: false},
		{name: "maximum accepted", timeout: "30d", wantErr: false},
		{name: "unknown unit rejected", timeout: "8x", wantErr: true},
		{name: "above maximum rejected", timeout: "31d", wantErr: true},
		{name: "zero rejected", timeout: "0", wantErr: true},
		{name: "negative rejected", timeout: "-1h", wantErr: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := &ConfigFile{
				Rbac:   validRBAC(),
				Server: ConfigFileServer{JwtTokenTimeout: tt.timeout},
			}
			err := cfg.Validate()
			if tt.wantErr {
				assert.Error(t, err, "jwtTokenTimeout %q must be rejected", tt.timeout)
				assert.ErrorContains(t, err, "server.jwtTokenTimeout")
			} else {
				assert.NoError(t, err)
			}
		})
	}
}

// Goes through validateConfig rather than the validator directly, so the same
// test compiles before and after the fix and demonstrates the behavior change.
func TestValidateConfig_RejectsHostileMacroKeys(t *testing.T) {
	tests := []struct {
		name    string
		key     string
		wantErr bool
	}{
		{name: "plain key accepted", key: "server_1_port", wantErr: false},
		{name: "argv injection shape rejected", key: "x=1 -F all", wantErr: true},
		{name: "hyphen rejected", key: "my-macro", wantErr: true},
		{name: "shell metacharacter rejected", key: "x;rm", wantErr: true},
		{name: "user_ip rejected even when userIp is unset", key: "user_ip", wantErr: true},
		{name: "user_id rejected even when userId is unset", key: "user_id", wantErr: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := &ConfigFile{
				Rbac: ConfigFileRbac{
					Roles: map[string]ConfigFileRbacRoles{
						"user": {Permissions: []string{RBAC_ACTIVATE_OWN_RULE}},
					},
					Users: map[string]ConfigFileRbacUsers{
						"alice": {
							Password: fixturePasswordHash,
							Role:     "user",
							Macros:   map[string]string{tt.key: "value"},
						},
					},
				},
			}
			err := cfg.Validate()
			if tt.wantErr {
				assert.Error(t, err, "macro key %q must be rejected", tt.key)
			} else {
				assert.NoError(t, err)
			}
		})
	}
}

// TestValidateConfig_SchedulerInterval covers the scheduler loop interval.
// Before the check existed, a negative, zero or sub-second value reached
// time.NewTicker in the scheduler goroutine and panicked the process after a
// successful startup, so an operator only saw the crash in the log.
// Goes through validateConfig rather than the validator directly, so the test
// covers the gate the server actually runs.
func TestValidateConfig_SchedulerInterval(t *testing.T) {
	tests := []struct {
		name     string
		interval string
		wantErr  bool
		errMsg   string
	}{
		{name: "unset falls back to the 60s default", interval: "", wantErr: false},
		{name: "bare number is seconds, the documented form", interval: "60", wantErr: false},
		{name: "smallest allowed value", interval: "1", wantErr: false},
		{name: "seconds unit", interval: "2s", wantErr: false},
		{name: "minutes unit", interval: "15m", wantErr: false},
		{name: "hours unit", interval: "1h", wantErr: false},
		{name: "surrounded by spaces", interval: " 30s ", wantErr: false},
		{name: "negative duration rejected", interval: "-5s", wantErr: true, errMsg: "authpf.schedulerInterval"},
		{name: "negative bare number rejected", interval: "-1", wantErr: true, errMsg: "authpf.schedulerInterval"},
		{name: "zero rejected", interval: "0", wantErr: true, errMsg: "below the minimum of 1s"},
		{name: "zero with unit rejected", interval: "0s", wantErr: true, errMsg: "below the minimum of 1s"},
		{name: "sub-second would truncate to a non-positive ticker", interval: "500ms", wantErr: true, errMsg: "below the minimum of 1s"},
		{name: "unknown unit rejected", interval: "60x", wantErr: true, errMsg: "authpf.schedulerInterval"},
		{name: "unit without digits rejected", interval: "s", wantErr: true, errMsg: "authpf.schedulerInterval"},
		{name: "text rejected", interval: "abc", wantErr: true, errMsg: "authpf.schedulerInterval"},
		{name: "exponent notation rejected", interval: "1e3", wantErr: true, errMsg: "authpf.schedulerInterval"},
		{name: "unit overflow rejected", interval: "99999999999999999999h", wantErr: true, errMsg: "authpf.schedulerInterval"},
		{name: "maximum of 30 days accepted", interval: "720h", wantErr: false},
		{name: "maximum as bare seconds accepted", interval: "2592000", wantErr: false},
		{name: "above maximum rejected", interval: "721h", wantErr: true, errMsg: "exceeds the maximum of 30 days"},
		{name: "one second above maximum rejected", interval: "2592001s", wantErr: true, errMsg: "exceeds the maximum of 30 days"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := &ConfigFile{
				Rbac:   validRBAC(),
				AuthPF: ConfigFileAuthPF{SchedulerInterval: tt.interval},
			}
			err := cfg.Validate()
			if tt.wantErr {
				assert.Error(t, err, "schedulerInterval %q must be rejected", tt.interval)
				assert.ErrorContains(t, err, tt.errMsg)
			} else {
				assert.NoError(t, err)
			}
		})
	}
}

// extensionsTestConfig builds a config that carries only an extension list plus
// the shared RBAC fixture, so it can go through both validateExtensions() and
// Validate().
func extensionsTestConfig(exts ...ConfigFileExtension) *ConfigFile {
	return &ConfigFile{
		Server:     ConfigFileServer{JwtTokenTimeout: "8h"},
		Rbac:       validRBAC(),
		Extensions: exts,
	}
}

func extensionsName(name string, cfg map[string]any) ConfigFileExtension {
	return ConfigFileExtension{Name: name, Config: cfg}
}

func TestValidateExtensions_List(t *testing.T) {
	tests := []struct {
		name    string
		exts    []ConfigFileExtension
		wantErr bool
		errMsg  string
	}{
		{name: "no extensions section", exts: nil, wantErr: false},
		{name: "empty list", exts: []ConfigFileExtension{}, wantErr: false},
		{name: "single registered-looking name", exts: []ConfigFileExtension{{Name: "ratelimit"}}, wantErr: false},
		{
			name: "three distinct names",
			exts: []ConfigFileExtension{
				{Name: "prometheus-metrics"},
				{Name: "ratelimit"},
				{Name: "file-rbac"},
			},
			wantErr: false,
		},
		{
			name:    "entry without name",
			exts:    []ConfigFileExtension{{Name: "ratelimit"}, {Name: ""}},
			wantErr: true,
			errMsg:  "extension entry without name",
		},
		{
			name:    "name with space",
			exts:    []ConfigFileExtension{{Name: "rate limit"}},
			wantErr: true,
			errMsg:  `invalid extensions[].name: "rate limit"`,
		},
		{
			name:    "name with slash",
			exts:    []ConfigFileExtension{{Name: "ext/ratelimit"}},
			wantErr: true,
			errMsg:  `invalid extensions[].name: "ext/ratelimit"`,
		},
		{
			name:    "path traversal name",
			exts:    []ConfigFileExtension{{Name: "../etc/passwd"}},
			wantErr: true,
			errMsg:  `invalid extensions[].name: "../etc/passwd"`,
		},
		{
			name:    "leading digit is allowed",
			exts:    []ConfigFileExtension{{Name: "1ext"}},
			wantErr: false,
		},
		{
			name:    "leading underscore rejected",
			exts:    []ConfigFileExtension{{Name: "_ext"}},
			wantErr: true,
			// The full pattern is asserted once so message and regex cannot
			// drift apart silently.
			errMsg: "only ^[A-Za-z0-9][A-Za-z0-9._-]*$ allowed",
		},
		{
			name:    "whitespace only name rejected",
			exts:    []ConfigFileExtension{{Name: "   "}},
			wantErr: true,
			errMsg:  "invalid extensions[].name",
		},
		{
			name:    "name with newline rejected, keeps log lines single-line",
			exts:    []ConfigFileExtension{{Name: "ext\ninjected"}},
			wantErr: true,
			errMsg:  "invalid extensions[].name",
		},
		{
			// The specified pattern is charset-only, so a long but well-formed
			// name stays valid; length is not capped here.
			name: "255 character name is allowed",
			exts: []ConfigFileExtension{{Name: strings.Repeat("a", 255)}},
		},
		{
			name:    "255 character name with a space is rejected",
			exts:    []ConfigFileExtension{{Name: strings.Repeat("a", 254) + " "}},
			wantErr: true,
			errMsg:  "invalid extensions[].name",
		},
		{
			name: "duplicate name names the extension and the count",
			exts: []ConfigFileExtension{
				{Name: "ratelimit"},
				{Name: "prometheus-metrics"},
				{Name: "ratelimit"},
			},
			wantErr: true,
			errMsg:  `"ratelimit" configured 2 times`,
		},
		{
			name: "threefold duplicate reports three",
			exts: []ConfigFileExtension{
				{Name: "file-rbac"},
				{Name: "file-rbac"},
				{Name: "file-rbac"},
			},
			wantErr: true,
			errMsg:  `"file-rbac" configured 3 times`,
		},
		{
			name: "names differing only in config are still duplicates",
			exts: []ConfigFileExtension{
				{Name: "ratelimit", Config: map[string]any{"rate": 10}},
				{Name: "ratelimit", Config: map[string]any{"rate": 20}},
			},
			wantErr: true,
			errMsg:  "duplicate extensions[].name",
		},
		{
			name: "empty name wins over invalid name, unnamed is the louder bug",
			exts: []ConfigFileExtension{
				{Name: "bad name"},
				{Name: ""},
			},
			wantErr: true,
			errMsg:  "extension entry without name",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := extensionsTestConfig(tt.exts...).validateExtensions()
			if tt.wantErr {
				require.Error(t, err)
				assert.Contains(t, err.Error(), tt.errMsg)
			} else {
				assert.NoError(t, err)
			}
		})
	}
}

// The messages must not change when an operator reorders the extensions list,
// so both orderings have to produce the identical error string.
func TestValidateExtensions_MessagesAreConfigOrderIndependent(t *testing.T) {
	tests := []struct {
		name string
		exts [2][]ConfigFileExtension
	}{
		{
			name: "duplicates",
			exts: [2][]ConfigFileExtension{
				{{Name: "ratelimit"}, {Name: "file-rbac"}, {Name: "ratelimit"}, {Name: "file-rbac"}},
				{{Name: "file-rbac"}, {Name: "ratelimit"}, {Name: "file-rbac"}, {Name: "ratelimit"}},
			},
		},
		{
			name: "invalid names",
			exts: [2][]ConfigFileExtension{
				{{Name: "z bad"}, {Name: "a/b"}},
				{{Name: "a/b"}, {Name: "z bad"}},
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			errA := extensionsTestConfig(tt.exts[0]...).validateExtensions()
			errB := extensionsTestConfig(tt.exts[1]...).validateExtensions()
			require.Error(t, errA)
			require.Error(t, errB)
			assert.Equal(t, errA.Error(), errB.Error(), "error must not depend on the config order")
		})
	}
}

// extensions[].config is a map[string]any owned by the extensions themselves,
// which live in a separate repository. Anything in it must pass here.
func TestValidateExtensions_ConfigIsNotInspected(t *testing.T) {
	tests := []struct {
		name string
		cfg  map[string]any
	}{
		{name: "nil config", cfg: nil},
		{name: "empty config", cfg: map[string]any{}},
		{name: "unknown keys", cfg: map[string]any{"ratea": 10, "typo": true}},
		{
			name: "nested and typed values",
			cfg: map[string]any{
				"listen":  map[string]any{"/metrics": nil},
				"rate":    "not-a-number",
				"list":    []any{1, "two", 3.5},
				"missing": struct{ A int }{A: 1},
			},
		},
		{
			name: "hostile looking values and keys",
			cfg:  map[string]any{";rm -rf /": "$(reboot)", "path": "../../etc/shadow", "": ""},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := extensionsTestConfig(extensionsName("ratelimit", tt.cfg)).validateExtensions()
			assert.NoError(t, err, "config content must be left to the extension itself")
		})
	}
}

// An unknown extension is out of scope here: validateExtensions runs before
// loadExtensions, which is where "extension %q not found" is reported.
func TestValidateExtensions_UnknownNameIsNotRejectedHere(t *testing.T) {
	err := extensionsTestConfig([]ConfigFileExtension{{Name: "no-such-extension"}}...).validateExtensions()
	assert.NoError(t, err)
}

// Goes through validateConfig with a full, otherwise valid configuration, so
// the gate the server actually runs is covered. Path, TLS, pfctl and lifecycle
// fields are left empty on purpose: they belong to the other work packages and
// their empty values are valid.
func TestValidateConfig_Extensions(t *testing.T) {
	tests := []struct {
		name    string
		exts    []ConfigFileExtension
		wantErr bool
		errMsg  string
	}{
		{name: "no extensions", exts: nil, wantErr: false},
		{
			name: "distinct names with config",
			exts: []ConfigFileExtension{
				{Name: "prometheus-metrics"},
				{Name: "ratelimit", Config: map[string]any{"rate": 10}},
			},
			wantErr: false,
		},
		{
			name:    "duplicate blocks startup",
			exts:    []ConfigFileExtension{{Name: "ratelimit"}, {Name: "ratelimit"}},
			wantErr: true,
			errMsg:  "duplicate extensions[].name",
		},
		{
			name:    "nameless entry blocks startup",
			exts:    []ConfigFileExtension{{Name: "ratelimit"}, {}},
			wantErr: true,
			errMsg:  "extension entry without name",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := extensionsTestConfig(tt.exts...)
			s.Defaults = ConfigFileDefaults{}
			s.AuthPF = ConfigFileAuthPF{
				AnchorName:        "authpf",
				PfTable:           "authpf_anchors",
				SchedulerInterval: "60",
			}
			s.Server.Bind = "127.0.0.1"
			s.Server.Port = 8080

			err := s.Validate()
			if tt.wantErr {
				require.Error(t, err)
				assert.Contains(t, err.Error(), tt.errMsg)
			} else {
				assert.NoError(t, err)
			}
		})
	}
}

// fixturePasswordHash is bcrypt("fixture-password"), generated once with
// -gen-user-password so shared fixtures pass the startup RBAC checks without
// paying the bcrypt cost per subtest.
const fixturePasswordHash = "$2a$10$oGxmBdYaMNJa6NO/FyZrN.Ku1GSbJOPaGiGUSlqeUrLJXyxspMNjS"

// validRBAC returns the smallest rbac section that satisfies every startup
// check, so a test isolating one unrelated parameter is not tripped by it.
func validRBAC() ConfigFileRbac {
	return ConfigFileRbac{
		Roles: map[string]ConfigFileRbacRoles{
			"admin": {Permissions: []string{RBAC_ACTIVATE_OWN_RULE}},
		},
		Users: map[string]ConfigFileRbacUsers{
			"admin": {Password: fixturePasswordHash, Role: "admin", UserID: 1000},
		},
	}
}

// pathsWriteKeyPair writes a self-signed certificate with its private key into
// dir and returns both paths. Generated in-process so the test needs neither
// openssl nor any file below /etc.
func pathsWriteKeyPair(t *testing.T, dir, commonName string) (string, string) {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: commonName},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		DNSNames:     []string{"localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)

	certPath := filepath.Join(dir, commonName+".crt")
	certFile, err := os.Create(certPath)
	require.NoError(t, err)
	require.NoError(t, pem.Encode(certFile, &pem.Block{Type: "CERTIFICATE", Bytes: der}))
	require.NoError(t, certFile.Close())

	keyDER, err := x509.MarshalECPrivateKey(key)
	require.NoError(t, err)
	keyPath := filepath.Join(dir, commonName+".key")
	keyFile, err := os.OpenFile(keyPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0600)
	require.NoError(t, err)
	require.NoError(t, pem.Encode(keyFile, &pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}))
	require.NoError(t, keyFile.Close())

	return certPath, keyPath
}

// Finding 7: authpf.anchorName lands in `pfctl -a <anchorName>/<user>(<id>)`.
func TestPathsValidateAnchorName(t *testing.T) {
	tests := []struct {
		name       string
		anchorName string
		wantErr    bool
		errMsg     string
	}{
		{name: "shipped default", anchorName: "authpf"},
		{name: "with underscore", anchorName: "authpf_api"},
		{name: "with dot", anchorName: "net.example"},
		{name: "with digits", anchorName: "authpf2"},
		{name: "empty is required elsewhere", anchorName: ""},
		{
			name:       "path separator rejected, it would open another anchor",
			anchorName: "authpf/../../pf",
			wantErr:    true,
			errMsg:     "invalid characters found in config parameter: authpf.anchorName",
		},
		{
			name:       "space rejected, it would split the pfctl argument",
			anchorName: "auth pf",
			wantErr:    true,
			errMsg:     "authpf.anchorName",
		},
		{
			name:       "shell metacharacter rejected",
			anchorName: "authpf;rm -f /",
			wantErr:    true,
			errMsg:     "authpf.anchorName",
		},
		{name: "dash rejected", anchorName: "-authpf", wantErr: true, errMsg: "authpf.anchorName"},
		{name: "angle bracket rejected", anchorName: "authpf(1)", wantErr: true, errMsg: "authpf.anchorName"},
		{name: "non ASCII rejected", anchorName: "authpäf", wantErr: true, errMsg: "authpf.anchorName"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := &ConfigFile{
				AuthPF: ConfigFileAuthPF{AnchorName: tt.anchorName},
			}
			err := cfg.validatePathsAndTLS()
			if tt.wantErr {
				require.Error(t, err, "anchorName %q must be rejected", tt.anchorName)
				assert.Contains(t, err.Error(), tt.errMsg)
			} else {
				assert.NoError(t, err)
			}
		})
	}
}

// Finding 8: authpf.userRulesRootFolder is the base of every activation.
func TestPathsValidateUserRulesRoot(t *testing.T) {
	tmp := t.TempDir()

	rulesDir := filepath.Join(tmp, "users")
	require.NoError(t, os.Mkdir(rulesDir, 0750))

	notADir := filepath.Join(tmp, "authpf.rules")
	require.NoError(t, os.WriteFile(notADir, []byte("pass all\n"), 0640))

	emptyFileDir := filepath.Join(tmp, "empty")
	require.NoError(t, os.Mkdir(emptyFileDir, 0750))

	unreadable := filepath.Join(tmp, "unreadable")
	require.NoError(t, os.Mkdir(unreadable, 0700))
	require.NoError(t, os.Chmod(unreadable, 0000))
	t.Cleanup(func() { _ = os.Chmod(unreadable, 0700) })

	tests := []struct {
		name    string
		path    string
		wantErr bool
		errMsg  string
		skip    bool
	}{
		{name: "existing readable directory", path: rulesDir},
		{name: "empty directory is fine", path: emptyFileDir},
		{name: "empty value is required elsewhere", path: ""},
		{
			name:    "relative path rejected",
			path:    "users",
			wantErr: true,
			errMsg:  "authpf.userRulesRootFolder must be an absolute path, got: users",
		},
		{
			name:    "dot-relative path rejected",
			path:    "./users",
			wantErr: true,
			errMsg:  "must be an absolute path",
		},
		{
			name:    "missing directory rejected",
			path:    filepath.Join(tmp, "nope"),
			wantErr: true,
			errMsg:  "authpf.userRulesRootFolder does not exist:",
		},
		{
			name:    "file instead of directory rejected",
			path:    notADir,
			wantErr: true,
			errMsg:  "authpf.userRulesRootFolder is not a directory:",
		},
		{
			name:    "unreadable directory rejected",
			path:    unreadable,
			wantErr: true,
			errMsg:  "authpf.userRulesRootFolder is not readable:",
			skip:    os.Geteuid() == 0,
		},
		{
			name:    "stat failure is reported with the path",
			path:    filepath.Join(tmp, "bad\x00name"),
			wantErr: true,
			errMsg:  "cannot access authpf.userRulesRootFolder:",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.skip {
				t.Skip("running as root, permission bits are not enforced")
			}
			cfg := &ConfigFile{
				AuthPF: ConfigFileAuthPF{UserRulesRootFolder: tt.path},
			}
			err := cfg.validatePathsAndTLS()
			if tt.wantErr {
				require.Error(t, err, "userRulesRootFolder %q must be rejected", tt.path)
				assert.Contains(t, err.Error(), tt.errMsg)
				if len(tt.path) > 0 {
					assert.Contains(t, err.Error(), tt.path, "the error must name the offending path")
				}
			} else {
				assert.NoError(t, err)
			}
		})
	}
}

// Finding 9: authpf.userRulesFile is a bare name, joined to the root folder and
// the user name at activation time.
func TestPathsValidateUserRulesFile(t *testing.T) {
	tests := []struct {
		name     string
		fileName string
		wantErr  bool
		errMsg   string
	}{
		{name: "shipped default", fileName: "authpf.rules"},
		{name: "plain name", fileName: "rules"},
		{name: "with underscore and digits", fileName: "user_rules_2"},
		{name: "empty value is required elsewhere", fileName: ""},
		{
			name:     "absolute path rejected",
			fileName: "/etc/pf.conf",
			wantErr:  true,
			errMsg:   "authpf.userRulesFile must be a plain file name",
		},
		{
			name:     "traversal to the real pf ruleset rejected",
			fileName: "../../etc/pf.conf",
			wantErr:  true,
			errMsg:   "authpf.userRulesFile must be a plain file name",
		},
		{
			name:     "subdirectory rejected",
			fileName: "subdir/rules",
			wantErr:  true,
			errMsg:   "authpf.userRulesFile must be a plain file name",
		},
		{
			name:     "windows separator rejected",
			fileName: `subdir\rules`,
			wantErr:  true,
			errMsg:   "authpf.userRulesFile must be a plain file name",
		},
		{
			name:     "bare parent directory rejected",
			fileName: "..",
			wantErr:  true,
			errMsg:   "authpf.userRulesFile must be a plain file name",
		},
		{
			name:     "hidden file rejected",
			fileName: ".authpf.rules",
			wantErr:  true,
			errMsg:   "authpf.userRulesFile must be a plain file name",
		},
		{
			name:     "space rejected",
			fileName: "authpf rules",
			wantErr:  true,
			errMsg:   "invalid characters found in config parameter: authpf.userRulesFile",
		},
		{
			name:     "shell metacharacter rejected",
			fileName: "rules;pfctl -F all",
			wantErr:  true,
			errMsg:   "invalid characters found in config parameter: authpf.userRulesFile",
		},
		{
			name:     "non ASCII rejected",
			fileName: "rulesä",
			wantErr:  true,
			errMsg:   "invalid characters found in config parameter: authpf.userRulesFile",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := &ConfigFile{
				AuthPF: ConfigFileAuthPF{UserRulesFile: tt.fileName},
			}
			err := cfg.validatePathsAndTLS()
			if tt.wantErr {
				require.Error(t, err, "userRulesFile %q must be rejected", tt.fileName)
				assert.Contains(t, err.Error(), tt.errMsg)
			} else {
				assert.NoError(t, err)
			}
		})
	}
}

// Finding 10: server.bind is concatenated with the port, so it has to be a bare
// address. Checked at startup instead of inside e.Start(addr).
func TestPathsValidateBind(t *testing.T) {
	tests := []struct {
		name    string
		bind    string
		wantErr bool
		errMsg  string
	}{
		{name: "loopback IPv4, the shipped default", bind: "127.0.0.1"},
		{name: "all interfaces IPv4", bind: "0.0.0.0"},
		{name: "site local IPv4", bind: "10.0.0.5"},
		{name: "loopback IPv6", bind: "::1"},
		{name: "all interfaces IPv6", bind: "::"},
		{name: "documented IPv6", bind: "2001:db8::1"},
		{name: "bracketed IPv6, the form net.Listen needs", bind: "[::1]"},
		{name: "bracketed all interfaces IPv6", bind: "[::]"},
		{name: "localhost", bind: "localhost"},
		{name: "localhost is case insensitive", bind: "LocalHost"},
		{name: "empty value is required elsewhere", bind: ""},
		{
			name:    "hostname rejected",
			bind:    "api.example.com",
			wantErr: true,
			errMsg:  "server.bind must be an IPv4/IPv6 address or localhost, got: \"api.example.com\"",
		},
		{
			name:    "loopback hostname variant rejected",
			bind:    "localhost.localdomain",
			wantErr: true,
			errMsg:  "server.bind must be an IPv4/IPv6 address or localhost",
		},
		{
			name:    "host with port rejected",
			bind:    "127.0.0.1:8080",
			wantErr: true,
			errMsg:  "server.bind must be an IPv4/IPv6 address or localhost",
		},
		{
			name:    "hostname with port rejected",
			bind:    "localhost:8080",
			wantErr: true,
			errMsg:  "server.bind must be an IPv4/IPv6 address or localhost",
		},
		{
			name:    "CIDR rejected",
			bind:    "10.0.0.0/24",
			wantErr: true,
			errMsg:  "server.bind must be an IPv4/IPv6 address or localhost",
		},
		{
			name:    "IPv6 CIDR rejected",
			bind:    "2001:db8::/64",
			wantErr: true,
			errMsg:  "server.bind must be an IPv4/IPv6 address or localhost",
		},
		{
			name:    "leading whitespace rejected",
			bind:    " 127.0.0.1",
			wantErr: true,
			errMsg:  "server.bind must be an IPv4/IPv6 address or localhost, got: \" 127.0.0.1\"",
		},
		{
			name:    "trailing whitespace rejected",
			bind:    "::1 ",
			wantErr: true,
			errMsg:  "server.bind must be an IPv4/IPv6 address or localhost",
		},
		{name: "whitespace only rejected", bind: "   ", wantErr: true, errMsg: "server.bind must be"},
		{
			name:    "short IPv4 shorthand rejected",
			bind:    "127.1",
			wantErr: true,
			errMsg:  "server.bind must be an IPv4/IPv6 address or localhost",
		},
		{name: "octet out of range rejected", bind: "999.0.0.1", wantErr: true, errMsg: "server.bind must be"},
		{
			name:    "unmatched bracket rejected",
			bind:    "[::1",
			wantErr: true,
			errMsg:  "server.bind has an unmatched '[', got: \"[::1\"",
		},
		{name: "empty brackets rejected", bind: "[]", wantErr: true, errMsg: "server.bind must be"},
		{
			name:    "bracketed hostname rejected",
			bind:    "[localhost]",
			wantErr: true,
			errMsg:  "server.bind must be an IPv4/IPv6 address or localhost",
		},
		{
			name:    "IPv6 zone rejected",
			bind:    "fe80::1%eth0",
			wantErr: true,
			errMsg:  "server.bind must be an IPv4/IPv6 address or localhost",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := &ConfigFile{
				Server: ConfigFileServer{Bind: tt.bind},
			}
			err := cfg.validatePathsAndTLS()
			if tt.wantErr {
				require.Error(t, err, "bind %q must be rejected", tt.bind)
				assert.Contains(t, err.Error(), tt.errMsg)
			} else {
				assert.NoError(t, err)
			}
		})
	}
}

// Finding 12: server.logfile was never opened in -foreground mode.
func TestPathsValidateLogfile(t *testing.T) {
	tmp := t.TempDir()

	tests := []struct {
		name      string
		logfile   string
		prepare   func(t *testing.T)
		wantErr   bool
		errMsg    string
		wantFile  string
		inWorkDir bool
	}{
		{name: "empty value is required elsewhere", logfile: ""},
		{name: "new absolute path is created", logfile: filepath.Join(tmp, "api.log"), wantFile: filepath.Join(tmp, "api.log")},
		{name: "existing file is kept", logfile: filepath.Join(tmp, "existing.log"), wantFile: filepath.Join(tmp, "existing.log"),
			prepare: func(t *testing.T) {
				require.NoError(t, os.WriteFile(filepath.Join(tmp, "existing.log"), []byte("old\n"), 0640))
			}},
		{
			name:      "relative path is allowed",
			logfile:   "./authpf-api.log",
			inWorkDir: true,
			wantFile:  filepath.Join(tmp, "authpf-api.log"),
		},
		{
			name:    "missing parent directory is reported",
			logfile: filepath.Join(tmp, "nodir", "api.log"),
			wantErr: true,
			errMsg:  "cannot open server.logfile:",
		},
		{
			name:    "directory as logfile is reported",
			logfile: tmp,
			wantErr: true,
			errMsg:  "cannot open server.logfile:",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.inWorkDir {
				t.Chdir(tmp)
			}
			if tt.prepare != nil {
				tt.prepare(t)
			}
			cfg := &ConfigFile{
				Server: ConfigFileServer{Logfile: tt.logfile},
			}
			err := cfg.validatePathsAndTLS()
			if tt.wantErr {
				require.Error(t, err, "logfile %q must be rejected", tt.logfile)
				assert.Contains(t, err.Error(), tt.errMsg)
				assert.Contains(t, err.Error(), tt.logfile, "the error must name the offending path")
				return
			}
			require.NoError(t, err)
			if tt.wantFile != "" {
				_, statErr := os.Stat(tt.wantFile)
				assert.NoError(t, statErr, "validation must leave the logfile usable")
			}
		})
	}
}

// Finding 11: the SSL key was never checked when the certificate was empty and
// the two files were never parsed or matched against each other.
func TestSSLValidateKeyPair(t *testing.T) {
	tmp := t.TempDir()
	certA, keyA := pathsWriteKeyPair(t, tmp, "server-a")
	certB, keyB := pathsWriteKeyPair(t, tmp, "server-b")

	garbageCert := filepath.Join(tmp, "garbage.crt")
	require.NoError(t, os.WriteFile(garbageCert, []byte("not a PEM file\n"), 0640))

	missingCert := filepath.Join(tmp, "missing.crt")
	missingKey := filepath.Join(tmp, "missing.key")

	tests := []struct {
		name    string
		cert    string
		key     string
		wantErr bool
		errMsg  string
	}{
		{name: "SSL disabled, both empty", cert: "", key: ""},
		{
			name:    "key without certificate is a configuration error",
			cert:    "",
			key:     keyA,
			wantErr: true,
			errMsg:  "server.ssl.key is configured but server.ssl.certificate is empty",
		},
		{
			name:    "certificate without key is a configuration error",
			cert:    certA,
			key:     "",
			wantErr: true,
			errMsg:  "server.ssl.certificate is configured but server.ssl.key is empty",
		},
		{name: "matching pair is accepted", cert: certA, key: keyA},
		{
			name:    "key of another certificate is rejected",
			cert:    certA,
			key:     keyB,
			wantErr: true,
			errMsg:  "private key does not match public key",
		},
		{
			name:    "swapped pair is rejected",
			cert:    certB,
			key:     keyA,
			wantErr: true,
			errMsg:  "private key does not match public key",
		},
		{
			name:    "unparsable certificate is rejected",
			cert:    garbageCert,
			key:     keyA,
			wantErr: true,
			errMsg:  "invalid SSL certificate/key pair",
		},
		{
			name:    "certificate file missing keeps its message",
			cert:    missingCert,
			key:     keyA,
			wantErr: true,
			errMsg:  "SSL certificate file not found:",
		},
		{
			name:    "key file missing keeps its message",
			cert:    certA,
			key:     missingKey,
			wantErr: true,
			errMsg:  "SSL key file not found:",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := ValidateSSLFiles(tt.cert, tt.key)
			if tt.wantErr {
				require.Error(t, err, "cert %q / key %q must be rejected", tt.cert, tt.key)
				assert.Contains(t, err.Error(), tt.errMsg)
				return
			}
			assert.NoError(t, err)
		})
	}

	// The pair errors have to name both files, otherwise the operator cannot
	// tell which of the two paths is wrong.
	t.Run("pair error names both paths", func(t *testing.T) {
		err := ValidateSSLFiles(certA, keyB)
		require.Error(t, err)
		assert.Contains(t, err.Error(), certA)
		assert.Contains(t, err.Error(), keyB)
	})
}

// A configuration that satisfies every check must pass Validate(), the
// gate the server actually runs before it starts.
// TestValidateConfigCoversSSLPair guards the wiring, not the check itself (that
// is TestSSLValidateKeyPair): the SSL pair has to be part of Validate(), so no
// caller can end up with an accepted config that carries a half-configured or
// mismatched TLS setup.
func TestValidateConfigCoversSSLPair(t *testing.T) {
	tmp := t.TempDir()
	certA, keyA := pathsWriteKeyPair(t, tmp, "server-a")
	certB, keyB := pathsWriteKeyPair(t, tmp, "server-b")

	tests := []struct {
		name   string
		cert   string
		key    string
		errMsg string
	}{
		{name: "matching pair is accepted", cert: certA, key: keyA},
		{name: "no TLS stays valid", cert: "", key: ""},
		{name: "key without certificate", cert: "", key: keyA, errMsg: "server.ssl.key is configured but server.ssl.certificate is empty"},
		{name: "certificate without key", cert: certA, key: "", errMsg: "server.ssl.certificate is configured but server.ssl.key is empty"},
		{name: "pair from two different certificates", cert: certA, key: keyB, errMsg: "invalid SSL certificate/key pair"},
		{name: "missing file", cert: certB, key: filepath.Join(tmp, "absent.key"), errMsg: "SSL key file not found"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := pfctlTestConfig(t)
			cfg.Server.SSL = ConfigFileServerSSL{Certificate: tt.cert, Key: tt.key}

			err := cfg.Validate()
			if tt.errMsg == "" {
				require.NoError(t, err)
				return
			}
			require.Error(t, err)
			assert.ErrorContains(t, err, tt.errMsg)
		})
	}
}

// TestValidateTLSVersion pins the accepted spellings of server.ssl.tlsVersion.
// The invalid rows are the point: crypto/tls has no version above 1.3, and a
// minimum it does not know leaves the supported-version list empty, which fails
// every handshake while the server keeps listening.
func TestValidateTLSVersion(t *testing.T) {
	tests := []struct {
		version string
		want    uint16
		errMsg  string
	}{
		{version: "", want: DefaultTLSVersion},
		{version: "1.2", want: tls.VersionTLS12},
		{version: "1.3", want: tls.VersionTLS13},
		{version: " 1.3 ", want: tls.VersionTLS13},
		{version: "1.0", errMsg: `invalid server.ssl.tlsVersion "1.0": allowed values are 1.2, 1.3`},
		{version: "1.1", errMsg: `invalid server.ssl.tlsVersion "1.1": allowed values are 1.2, 1.3`},
		{version: "1.4", errMsg: `invalid server.ssl.tlsVersion "1.4": allowed values are 1.2, 1.3`},
		{version: "1.10", errMsg: `invalid server.ssl.tlsVersion "1.10"`},
		{version: "1.30", errMsg: `invalid server.ssl.tlsVersion "1.30"`},
		{version: "1.3.1", errMsg: `invalid server.ssl.tlsVersion "1.3.1"`},
		{version: "v1.3", errMsg: `invalid server.ssl.tlsVersion "v1.3"`},
		{version: "TLS1.3", errMsg: `invalid server.ssl.tlsVersion "TLS1.3"`},
		{version: "ssl", errMsg: `invalid server.ssl.tlsVersion "ssl"`},
		{version: "0", errMsg: `invalid server.ssl.tlsVersion "0"`},
	}

	for _, tt := range tests {
		t.Run(tt.version, func(t *testing.T) {
			got, err := ValidateTLSVersion(tt.version)
			if tt.errMsg == "" {
				require.NoError(t, err)
				assert.Equal(t, tt.want, got)
				return
			}
			require.Error(t, err)
			assert.Contains(t, err.Error(), tt.errMsg)
			assert.Equal(t, uint16(0), got, "a rejected version must not report a usable minimum")
		})
	}
}

// The YAML tag matters: an unquoted tlsVersion: 1.3 is a float there, so the
// field has to be a string. A float64 field would reject the quoted spelling and
// quietly read 1.10 as 1.1.
func TestTLSVersionDecodesFromYAML(t *testing.T) {
	for _, doc := range []string{"server:\n  ssl:\n    tlsVersion: 1.3\n", "server:\n  ssl:\n    tlsVersion: \"1.3\"\n"} {
		cfg := New()
		require.NoError(t, yaml.Unmarshal([]byte(doc), cfg))
		assert.Equal(t, "1.3", cfg.Server.SSL.TLSVersion)
	}

	cfg := New()
	require.NoError(t, yaml.Unmarshal([]byte("server:\n  ssl:\n    tlsVersion: 1.10\n"), cfg))
	assert.Equal(t, "1.10", cfg.Server.SSL.TLSVersion, "the literal text must survive, 1.10 is not 1.1")
	_, err := ValidateTLSVersion(cfg.Server.SSL.TLSVersion)
	assert.Error(t, err, "and the literal text still has to be a version we serve")
}

// server.ssl.tlsVersion runs through Validate(), so a wrong value stops the
// process at startup instead of turning the listener into a black hole.
func TestValidateConfigTLSVersion(t *testing.T) {
	tmp := t.TempDir()
	cert, key := pathsWriteKeyPair(t, tmp, "tls-version")

	tests := []struct {
		name    string
		cert    string
		key     string
		version string
		errMsg  string
	}{
		{name: "empty version with a certificate", cert: cert, key: key},
		{name: "1.2 with a certificate", cert: cert, key: key, version: "1.2"},
		{name: "1.3 with a certificate", cert: cert, key: key, version: "1.3"},
		{name: "no TLS at all stays valid", version: ""},
		{
			name:    "version without certificate is a configuration error",
			version: "1.2",
			errMsg:  "server.ssl.tlsVersion is configured but server.ssl.certificate is empty",
		},
		{
			name:    "version that does not exist is rejected",
			cert:    cert,
			key:     key,
			version: "1.4",
			errMsg:  `invalid server.ssl.tlsVersion "1.4": allowed values are 1.2, 1.3`,
		},
		{
			name:    "deprecated 1.0 is rejected",
			cert:    cert,
			key:     key,
			version: "1.0",
			errMsg:  `invalid server.ssl.tlsVersion "1.0"`,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := pfctlTestConfig(t)
			cfg.Server.SSL = ConfigFileServerSSL{Certificate: tt.cert, Key: tt.key, TLSVersion: tt.version}

			err := cfg.Validate()
			if tt.errMsg == "" {
				require.NoError(t, err)
				return
			}
			require.Error(t, err)
			assert.ErrorContains(t, err, tt.errMsg)
		})
	}
}

func TestPathsAndTLSValidateConfigAcceptsFullConfig(t *testing.T) {
	tmp := t.TempDir()
	rulesDir := filepath.Join(tmp, "users")
	require.NoError(t, os.Mkdir(rulesDir, 0750))
	cert, key := pathsWriteKeyPair(t, tmp, "full-config")
	// Sibling validators (pfctl/lifecycle) run in the same Validate() call,
	// so every binary/mode here is test-local and host-independent.
	pfctl := filepath.Join(tmp, "pfctl")
	require.NoError(t, os.WriteFile(pfctl, []byte("#!/bin/sh\nexit 0\n"), 0700))

	cfg := &ConfigFile{
		Defaults: ConfigFileDefaults{PfctlBinary: pfctl},
		Server: ConfigFileServer{
			Bind:         "127.0.0.1",
			Port:         8443,
			SSL:          ConfigFileServerSSL{Certificate: cert, Key: key},
			ElevatorMode: "none",
			Logfile:      filepath.Join(tmp, "authpf-api.log"),
		},
		AuthPF: ConfigFileAuthPF{
			Timeout:             "8m",
			UserRulesRootFolder: rulesDir,
			UserRulesFile:       "authpf.rules",
			AnchorName:          "authpf",
			FlushFilter:         []string{"rules", "nat"},
			PfTable:             "authpf_table",
			SchedulerInterval:   "60",
		},
		Rbac: validRBAC(),
	}
	assert.NoError(t, cfg.Validate())
	// Validate() does cover the SSL pair; Bootstrap() checks it again on its own.
	assert.NoError(t, ValidateSSLFiles(cfg.Server.SSL.Certificate, cfg.Server.SSL.Key))
}

func pfctlTestConfig(t *testing.T) *ConfigFile {
	t.Helper()
	root := t.TempDir()
	return &ConfigFile{
		Defaults: ConfigFileDefaults{PfctlBinary: "echo"},
		Server: ConfigFileServer{
			Bind: "127.0.0.1", Port: 8080, Logfile: filepath.Join(root, "authpf-api.log"), ElevatorMode: "none",
		},
		AuthPF: ConfigFileAuthPF{
			Timeout: "1h", UserRulesRootFolder: root, UserRulesFile: "rules", AnchorName: "authpf",
			FlushFilter: []string{"rules", "nat"},
		},
		Rbac: validRBAC(),
	}
}

func TestPfctlValidateLifecycleValues(t *testing.T) {
	tests := []struct {
		name    string
		mutate  func(*ConfigFile)
		wantErr string
	}{
		{name: "empty optional values", mutate: func(c *ConfigFile) {
			c.Defaults.PfctlBinary = ""
			c.Server.ElevatorMode = ""
			c.AuthPF.Timeout = ""
			c.AuthPF.FlushFilter = nil
		}},
		{name: "elevator none", mutate: func(c *ConfigFile) { c.Server.ElevatorMode = "none" }},
		{name: "elevator sudo located", mutate: func(c *ConfigFile) { c.Server.ElevatorMode = "sudo" }},
		{name: "elevator doas located", mutate: func(c *ConfigFile) { c.Server.ElevatorMode = "doas" }},
		{name: "elevator case rejected", mutate: func(c *ConfigFile) { c.Server.ElevatorMode = "Sudo" }, wantErr: "allowed values are none, sudo, doas"},
		{name: "elevator trailing space rejected", mutate: func(c *ConfigFile) { c.Server.ElevatorMode = "sudo " }, wantErr: "allowed values are none, sudo, doas"},
		{name: "elevator abbreviation rejected", mutate: func(c *ConfigFile) { c.Server.ElevatorMode = "doa" }, wantErr: "allowed values are none, sudo, doas"},
		{name: "missing elevator executable", mutate: func(c *ConfigFile) { c.Server.ElevatorMode = "sudo" }, wantErr: "not found in PATH"},
		{name: "startup empty", mutate: func(c *ConfigFile) { c.AuthPF.OnStartup = "" }},
		{name: "startup none", mutate: func(c *ConfigFile) { c.AuthPF.OnStartup = "none" }},
		{name: "startup import", mutate: func(c *ConfigFile) { c.AuthPF.OnStartup = "import" }},
		{name: "startup importflush", mutate: func(c *ConfigFile) { c.AuthPF.OnStartup = "importflush" }},
		{name: "startup invalid", mutate: func(c *ConfigFile) { c.AuthPF.OnStartup = "load" }, wantErr: "allowed values are none, import, importflush"},
		{name: "shutdown empty", mutate: func(c *ConfigFile) { c.AuthPF.OnShutdown = "" }},
		{name: "shutdown none", mutate: func(c *ConfigFile) { c.AuthPF.OnShutdown = "none" }},
		{name: "shutdown flushall", mutate: func(c *ConfigFile) { c.AuthPF.OnShutdown = "flushall" }},
		{name: "shutdown invalid", mutate: func(c *ConfigFile) { c.AuthPF.OnShutdown = "flush" }, wantErr: "allowed values are none, flushall"},
		{name: "timeout minimum", mutate: func(c *ConfigFile) { c.AuthPF.Timeout = "1s" }},
		{name: "timeout maximum", mutate: func(c *ConfigFile) { c.AuthPF.Timeout = "24h" }},
		{name: "timeout malformed", mutate: func(c *ConfigFile) { c.AuthPF.Timeout = "banana" }, wantErr: "invalid authpf.timeout"},
		{name: "timeout invalid day unit", mutate: func(c *ConfigFile) { c.AuthPF.Timeout = "3d" }, wantErr: "invalid timeout format"},
		{name: "flush target nat", mutate: func(c *ConfigFile) { c.AuthPF.FlushFilter = []string{"nat"} }},
		{name: "flush target rules", mutate: func(c *ConfigFile) { c.AuthPF.FlushFilter = []string{"rules"} }},
		{name: "flush target queue", mutate: func(c *ConfigFile) { c.AuthPF.FlushFilter = []string{"queue"} }},
		{name: "flush target ethernet", mutate: func(c *ConfigFile) { c.AuthPF.FlushFilter = []string{"ethernet"} }},
		{name: "flush target states", mutate: func(c *ConfigFile) { c.AuthPF.FlushFilter = []string{"states"} }},
		{name: "flush target Sources rejected", mutate: func(c *ConfigFile) { c.AuthPF.FlushFilter = []string{"Sources"} }, wantErr: "allowed values are nat, queue, ethernet, rules, states, info, Tables, osfp, all"},
		{name: "flush target info", mutate: func(c *ConfigFile) { c.AuthPF.FlushFilter = []string{"info"} }},
		{name: "flush target Tables", mutate: func(c *ConfigFile) { c.AuthPF.FlushFilter = []string{"Tables"} }},
		{name: "flush target osfp", mutate: func(c *ConfigFile) { c.AuthPF.FlushFilter = []string{"osfp"} }},
		{name: "flush target Reset rejected", mutate: func(c *ConfigFile) { c.AuthPF.FlushFilter = []string{"Reset"} }, wantErr: "allowed values are nat, queue, ethernet, rules, states, info, Tables, osfp, all"},
		{name: "flush target all", mutate: func(c *ConfigFile) { c.AuthPF.FlushFilter = []string{"all"} }},
		{name: "flush unknown target lists allowed values", mutate: func(c *ConfigFile) { c.AuthPF.FlushFilter = []string{"filter"} }, wantErr: "allowed values are nat, queue, ethernet, rules, states, info, Tables, osfp, all"},
		{name: "flush whitespace", mutate: func(c *ConfigFile) { c.AuthPF.FlushFilter = []string{"rules all"} }, wantErr: "whitespace"},
		{name: "flush leading option", mutate: func(c *ConfigFile) { c.AuthPF.FlushFilter = []string{"-all"} }, wantErr: "leading '-'"},
		{name: "flush slash", mutate: func(c *ConfigFile) { c.AuthPF.FlushFilter = []string{"rules/all"} }, wantErr: "path separators"},
		{name: "flush backslash", mutate: func(c *ConfigFile) { c.AuthPF.FlushFilter = []string{"rules\\all"} }, wantErr: "path separators"},
		{name: "flush control", mutate: func(c *ConfigFile) { c.AuthPF.FlushFilter = []string{"rules\nall"} }, wantErr: "control characters"},
		{name: "pfctl binary path found", mutate: func(c *ConfigFile) { c.Defaults.PfctlBinary = "echo" }},
		{name: "pfctl executable relative path", mutate: func(c *ConfigFile) {
			path := filepath.Join(t.TempDir(), "relative-pfctl")
			require.NoError(t, os.WriteFile(path, []byte("#!/bin/sh\\nexit 0\\n"), 0700))
			cwd, err := os.Getwd()
			require.NoError(t, err)
			relativePath, err := filepath.Rel(cwd, path)
			require.NoError(t, err)
			c.Defaults.PfctlBinary = relativePath
		}},
		{name: "pfctl missing binary", mutate: func(c *ConfigFile) { c.Defaults.PfctlBinary = "pfctl-a-missing-binary" }, wantErr: "not found in PATH"},
		{name: "pfctl directory rejected", mutate: func(c *ConfigFile) { c.Defaults.PfctlBinary = t.TempDir() }, wantErr: "regular file"},
		{name: "pfctl non executable rejected", mutate: func(c *ConfigFile) {
			path := filepath.Join(t.TempDir(), "not-executable")
			require.NoError(t, os.WriteFile(path, []byte("data"), 0600))
			c.Defaults.PfctlBinary = path
		}, wantErr: "not executable"},
	}

	for _, tt := range tests {
		t.Run("Pfctl"+tt.name, func(t *testing.T) {
			pathDir := t.TempDir()
			for _, name := range []string{"echo", "sudo", "doas"} {
				if tt.name == "missing elevator executable" && name == "sudo" {
					continue
				}
				require.NoError(t, os.WriteFile(filepath.Join(pathDir, name), []byte("#!/bin/sh\\nexit 0\\n"), 0700))
			}
			t.Setenv("PATH", pathDir)
			cfg := pfctlTestConfig(t)
			tt.mutate(cfg)
			cfg2 := cfg
			err := cfg2.validatePfctlAndLifecycle()
			if tt.wantErr != "" {
				require.Error(t, err)
				assert.Contains(t, err.Error(), tt.wantErr)
			} else {
				assert.NoError(t, err)
			}
		})
	}
}

func TestPfctlValidateFullConfig(t *testing.T) {
	cfg := pfctlTestConfig(t)
	require.NoError(t, cfg.Validate())
}

func rbacTestFile(rbac ConfigFileRbac) *ConfigFile {
	return &ConfigFile{Rbac: rbac}
}

func rbacFixture() ConfigFileRbac {
	return validRBAC()
}

func TestValidateRBACUsersRequired(t *testing.T) {
	for _, users := range []map[string]ConfigFileRbacUsers{nil, {}} {
		err := rbacTestFile(ConfigFileRbac{Users: users}).validateRBAC()
		require.ErrorContains(t, err, "no users configured")
	}
}

func TestValidateRBACPermissions(t *testing.T) {
	permissions := []string{
		RBAC_ACTIVATE_OWN_RULE,
		RBAC_ACTIVATE_OTHER_RULE,
		RBAC_DEACTIVATE_OWN_RULE,
		RBAC_DEACTIVATE_OTHER_RULE,
		RBAC_GET_STATUS_OWN_RULE,
		RBAC_GET_STATUS_OTHER_RULE,
	}
	for _, permission := range permissions {
		t.Run(permission, func(t *testing.T) {
			rbac := rbacFixture()
			rbac.Roles["admin"] = ConfigFileRbacRoles{Permissions: []string{permission}}
			assert.NoError(t, rbacTestFile(rbac).validateRBAC())
		})
	}

	rbac := rbacFixture()
	rbac.Roles["viewers"] = ConfigFileRbacRoles{Permissions: []string{"view_own_rule"}}
	err := rbacTestFile(rbac).validateRBAC()
	require.ErrorContains(t, err, "viewers")
	require.ErrorContains(t, err, "view_own_rule")
	for _, permission := range permissions {
		assert.Contains(t, err.Error(), permission)
	}

	rbac = rbacFixture()
	rbac.Roles["admin"] = ConfigFileRbacRoles{}
	assert.NoError(t, rbacTestFile(rbac).validateRBAC(), "empty permission lists are legal")
	rbac.Roles["admin"] = ConfigFileRbacRoles{Permissions: []string{permissions[0], permissions[0]}}
	assert.NoError(t, rbacTestFile(rbac).validateRBAC(), "duplicate permissions are allowed and harmless")
}

func TestValidateRBACUserRole(t *testing.T) {
	for _, role := range []string{"", "missing"} {
		t.Run("role_"+role, func(t *testing.T) {
			rbac := rbacFixture()
			rbac.Users["alice"] = rbac.Users["admin"]
			user := rbac.Users["alice"]
			user.Role = role
			rbac.Users["alice"] = user
			err := rbacTestFile(rbac).validateRBAC()
			require.Error(t, err)
			require.ErrorContains(t, err, "alice")
			if role != "" {
				require.ErrorContains(t, err, role)
			}
		})
	}
}

func TestValidateRBACPassword(t *testing.T) {
	for _, tt := range []struct {
		name     string
		password string
		wantErr  bool
	}{
		{name: "empty", password: "", wantErr: true},
		{name: "plaintext", password: "not-a-hash", wantErr: true},
		{name: "truncated", password: fixturePasswordHash[:30], wantErr: true},
		{name: "malformed bcrypt encoding", password: "$2a$10$!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!", wantErr: true},
		{name: "unsupported cost", password: "$2a$99$" + fixturePasswordHash[7:], wantErr: true},
		{name: "valid bcrypt", password: fixturePasswordHash},
	} {
		t.Run(tt.name, func(t *testing.T) {
			rbac := rbacFixture()
			user := rbac.Users["admin"]
			user.Password = tt.password
			rbac.Users["admin"] = user
			err := rbacTestFile(rbac).validateRBAC()
			if tt.wantErr {
				require.Error(t, err)
				require.ErrorContains(t, err, "admin")
				if tt.password != "" {
					assert.NotContains(t, err.Error(), tt.password)
				}
			} else {
				assert.NoError(t, err)
			}
		})
	}
}

func TestValidateRBACUserIDs(t *testing.T) {
	for _, id := range []int{0, 10} {
		rbac := rbacFixture()
		user := rbac.Users["admin"]
		user.UserID = id
		rbac.Users["admin"] = user
		assert.NoError(t, rbacTestFile(rbac).validateRBAC())
	}

	rbac := rbacFixture()
	user := rbac.Users["admin"]
	user.UserID = -1
	rbac.Users["admin"] = user
	assert.ErrorContains(t, rbacTestFile(rbac).validateRBAC(), "must not be negative")

	rbac = rbacFixture()
	rbac.Users["alice"] = rbac.Users["admin"]
	err := rbacTestFile(rbac).validateRBAC()
	require.Error(t, err)
	require.ErrorContains(t, err, "alice")
	require.ErrorContains(t, err, "admin")
	require.ErrorContains(t, err, "1000")
}

func TestValidateRBACUsernames(t *testing.T) {
	for _, tt := range []struct {
		name     string
		username string
		wantErr  bool
	}{
		{name: "valid", username: "A_user-9"},
		{name: "empty", username: "", wantErr: true},
		{name: "256 characters", username: strings.Repeat("a", 256), wantErr: true},
		{name: "slash", username: "../evil", wantErr: true},
		{name: "dots", username: "..", wantErr: true},
		{name: "space", username: "a b", wantErr: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			rbac := rbacFixture()
			rbac.Users = map[string]ConfigFileRbacUsers{tt.username: rbac.Users["admin"]}
			err := rbacTestFile(rbac).validateRBAC()
			if tt.wantErr {
				require.Error(t, err)
				require.ErrorContains(t, err, "invalid username")
			} else {
				assert.NoError(t, err)
			}
		})
	}
}

func TestValidateConfigRBACFullConfig(t *testing.T) {
	// Environment-neutral paths: every path here is created for this test, so the
	// pfctl/path checks of the sibling validators cannot depend on the host OS.
	dir := t.TempDir()
	pfctl := filepath.Join(dir, "pfctl")
	require.NoError(t, os.WriteFile(pfctl, []byte("#!/bin/sh\nexit 0\n"), 0700))
	rbac := validRBAC()
	cfg := &ConfigFile{
		Defaults: ConfigFileDefaults{PfctlBinary: pfctl},
		Server: ConfigFileServer{Bind: "127.0.0.1", Port: 8080,
			Logfile: filepath.Join(dir, "authpf-api.log"), ElevatorMode: "none"},
		AuthPF: ConfigFileAuthPF{
			Timeout: "1h", UserRulesRootFolder: dir, UserRulesFile: "rules", AnchorName: "authpf", FlushFilter: []string{"nat"},
		},
		Rbac: rbac,
	}
	assert.NoError(t, cfg.Validate())
}

// Echo v5 passed StartTLS path arguments to an fs.FS (default os.DirFS(".")),
// whose naming rules reject anything that is not fs.ValidPath. Absolute paths,
// "./x" and "sub/../x" all failed with "readfile /…/server.crt: invalid
// argument" — after Validate() had accepted exactly those files, because it uses
// OS paths. TLSKeyPair() is the seam that keeps Echo away from the filesystem,
// so it has to accept whatever the OS accepts.
func TestTLSKeyPairAcceptsEveryOSPathForm(t *testing.T) {
	tmp := t.TempDir()
	cert, key := pathsWriteKeyPair(t, tmp, "server")
	require.NoError(t, os.Mkdir(filepath.Join(tmp, "sub"), 0750))

	tests := []struct {
		name  string
		cert  string
		key   string
		chdir bool
	}{
		{name: "absolute path", cert: cert, key: key},
		{name: "leading dot segment", cert: "./server.crt", key: "./server.key", chdir: true},
		{name: "dot-dot segment", cert: "sub/../server.crt", key: "sub/../server.key", chdir: true},
		{name: "bare name in the working directory", cert: "server.crt", key: "server.key", chdir: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.chdir {
				t.Chdir(tmp)
			}
			ssl := ConfigFileServerSSL{Certificate: tt.cert, Key: tt.key}

			pair, err := ssl.TLSKeyPair()
			require.NoError(t, err, "%q has to load like any other OS path", tt.cert)
			assert.NotEmpty(t, pair.Certificate, "a loaded pair has to carry the certificate")
			assert.NotNil(t, pair.PrivateKey, "a loaded pair has to carry the private key")
		})
	}
}

// An unresolvable path stays an OS error that names the file. It must not come
// back as the EINVAL of the removed fs.FS loader, which reported the operation
// instead of the problem.
func TestTLSKeyPairUnresolvablePathNamesTheFile(t *testing.T) {
	t.Chdir(t.TempDir())

	pair, err := (&ConfigFileServerSSL{Certificate: "missing.crt", Key: "missing.key"}).TLSKeyPair()
	require.Error(t, err)
	assert.Empty(t, pair.Certificate, "a failed load must not hand out a certificate")
	assert.Nil(t, pair.PrivateKey)
	assert.Contains(t, err.Error(), "missing.crt", "the error has to name the file")
	assert.NotContains(t, err.Error(), "invalid argument")
}

// "No certificate configured" means HTTPS off, not a startup failure.
func TestTLSKeyPairWithoutSSLIsNoCertificate(t *testing.T) {
	pair, err := (&ConfigFileServerSSL{}).TLSKeyPair()

	assert.NoError(t, err)
	assert.Empty(t, pair.Certificate)
	assert.Nil(t, pair.PrivateKey)
}

// The server starts from this pair without another check, so a mismatched or
// unparsable pair has to fail here and not in the first TLS handshake.
func TestTLSKeyPairRejectsMismatchedPair(t *testing.T) {
	tmp := t.TempDir()
	certA, _ := pathsWriteKeyPair(t, tmp, "server-a")
	_, keyB := pathsWriteKeyPair(t, tmp, "server-b")

	pair, err := (&ConfigFileServerSSL{Certificate: certA, Key: keyB}).TLSKeyPair()
	require.Error(t, err)
	assert.Empty(t, pair.Certificate)
	assert.Contains(t, err.Error(), "invalid SSL certificate/key pair")
	assert.Contains(t, err.Error(), certA)
	assert.Contains(t, err.Error(), keyB)
}
