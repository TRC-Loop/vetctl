// SPDX-FileCopyrightText: 2026 Arne K.
// SPDX-License-Identifier: EUPL-1.2

// Package config loads and validates /etc/vetctl/config.toml.
package config

import (
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/BurntSushi/toml"

	"github.com/TRC-Loop/vetctl/internal/finding"
)

// DefaultPath is where vetctl looks for its config file.
const DefaultPath = "/etc/vetctl/config.toml"

// Config is the full vetctl configuration.
type Config struct {
	General    General    `toml:"general"`
	Feeds      Feeds      `toml:"feeds"`
	Accept     Accept     `toml:"accept"`
	Filesystem Filesystem `toml:"filesystem"`
	Vulns      Vulns      `toml:"vulns"`
	Docker     Docker     `toml:"docker"`
	Hardening  Hardening  `toml:"hardening"`
	Apps       Apps       `toml:"apps"`
	Surface    Surface    `toml:"surface"`
	Logins     Logins     `toml:"logins"`
	Secrets    Secrets    `toml:"secrets"`
	Trust      Trust      `toml:"trust"`
	Behaviour  Behaviour  `toml:"behaviour"`
	Disk       Disk       `toml:"disk"`
	Backup     Backup     `toml:"backup"`
	Notify     Notify     `toml:"notify"`
	Prometheus Prometheus `toml:"prometheus"`
	Versions   Versions   `toml:"versions"`
	Watcher    Watcher    `toml:"watcher"`
	Update     Update     `toml:"update"`
	Rules      Rules      `toml:"rules"`

	// Path is the file the config was loaded from ("" for built-in defaults).
	Path string `toml:"-"`
}

// General holds paths, retention and process settings.
type General struct {
	ReportDir      string   `toml:"report_dir"`
	StateDir       string   `toml:"state_dir"`
	CacheDir       string   `toml:"cache_dir"`
	KeepScans      int      `toml:"keep_scans"`
	User           string   `toml:"user"`
	Modules        []string `toml:"modules"`
	DisableModules []string `toml:"disable_modules"`
	ExitCodes      string   `toml:"exit_codes"`
	CommandTimeout Duration `toml:"command_timeout"`
}

// Feeds controls how vulnerability and threat feeds are fetched.
type Feeds struct {
	Mode       string   `toml:"mode"`
	TTL        Duration `toml:"ttl"`
	Offline    bool     `toml:"offline"`
	Timeout    Duration `toml:"timeout"`
	OSVURL     string   `toml:"osv_url"`
	KEVURL     string   `toml:"kev_url"`
	EPSSURL    string   `toml:"epss_url"`
	EOLURL     string   `toml:"eol_url"`
	ArchURL    string   `toml:"arch_url"`
	Blocklists []string `toml:"blocklists"`
}

// Accept controls risk acceptance.
type Accept struct {
	RequireExpiry bool     `toml:"require_expiry"`
	DefaultExpiry Duration `toml:"default_expiry"`
}

// Filesystem defines which paths are walked by file based checks.
type Filesystem struct {
	Paths      []string       `toml:"paths"`
	ExtraPaths []string       `toml:"extra_paths"`
	PathsFile  string         `toml:"paths_file"`
	Exclude    []string       `toml:"exclude"`
	MaxDepth   int            `toml:"max_depth"`
	Deep       FilesystemDeep `toml:"deep"`
}

// FilesystemDeep holds exclusions for --fs-deep.
type FilesystemDeep struct {
	ExcludePaths   []string `toml:"exclude_paths"`
	ExcludeFSTypes []string `toml:"exclude_fstypes"`
	ExcludeNames   []string `toml:"exclude_names"`
}

// Vulns configures the vulnerability module.
type Vulns struct {
	AppDependencies bool     `toml:"app_dependencies"`
	EOL             bool     `toml:"eol"`
	EOLWarn         Duration `toml:"eol_warn"`
	Runtimes        []string `toml:"runtimes"`
	EPSSThreshold   float64  `toml:"epss_threshold"`
	IgnoreUnfixed   bool     `toml:"ignore_unfixed"`
	Docker          bool     `toml:"docker"`
}

// Docker configures access to the Docker engine and registries.
type Docker struct {
	Socket       string     `toml:"socket"`
	RegistryAuth string     `toml:"registry_auth"`
	DockerConfig string     `toml:"docker_config"`
	CacheTTL     Duration   `toml:"cache_ttl"`
	Registries   []Registry `toml:"registries"`
}

// Registry holds credentials for one container registry.
type Registry struct {
	Host     string `toml:"host"`
	Username string `toml:"username"`
	Password string `toml:"password"`
	Token    string `toml:"token"`
}

// Hardening configures the configuration and hardening module.
type Hardening struct {
	UnusedAccountDays int      `toml:"unused_account_days"`
	IgnoreUsers       []string `toml:"ignore_users"`
	SensitivePaths    []string `toml:"sensitive_paths"`
}

// Apps configures the software specific checks (Docker, nginx, Apache,
// Nginx Proxy Manager).
type Apps struct {
	Docker AppDocker `toml:"docker"`
	Nginx  AppWeb    `toml:"nginx"`
	Apache AppWeb    `toml:"apache"`
	NPM    AppNPM    `toml:"npm"`
}

// AppDocker configures Docker checks.
type AppDocker struct {
	Enabled bool `toml:"enabled"`
	// Containers (names) allowed to be privileged, use the host network or
	// mount the Docker socket, e.g. monitoring agents or Portainer.
	AllowPrivileged  []string `toml:"allow_privileged"`
	AllowSocketMount []string `toml:"allow_socket_mount"`
	AllowHostNetwork []string `toml:"allow_host_network"`
	AllowRoot        []string `toml:"allow_root"`
	DaemonConfig     string   `toml:"daemon_config"`
}

// AppWeb configures nginx or Apache checks.
type AppWeb struct {
	Enabled bool `toml:"enabled"`
	// Containers checks the web server inside running containers too.
	Containers bool `toml:"containers"`
	// RequireHeaders lists response headers every TLS server block should set.
	RequireHeaders []string `toml:"require_headers"`
	// IgnoreServers skips server names / virtual hosts.
	IgnoreServers []string `toml:"ignore_servers"`
}

// AppNPM configures Nginx Proxy Manager checks.
type AppNPM struct {
	Enabled bool `toml:"enabled"`
	// AdminPublicOK accepts the admin UI (port 81) being reachable from outside.
	AdminPublicOK bool `toml:"admin_public_ok"`
	// DataDirs overrides auto-detection of the /data volume on the host.
	DataDirs []string `toml:"data_dirs"`
}

// Surface configures the attack surface module.
type Surface struct {
	AllowedPublicPorts []int    `toml:"allowed_public_ports"`
	TLSProbe           bool     `toml:"tls_probe"`
	TLSPorts           []int    `toml:"tls_ports"`
	CertPaths          []string `toml:"cert_paths"`
	CertWarnDays       int      `toml:"cert_warn_days"`
}

// Logins configures login analysis.
type Logins struct {
	Sources          []string `toml:"sources"`
	FailedBurst      int      `toml:"failed_burst"`
	BurstWindow      Duration `toml:"burst_window"`
	OddHours         string   `toml:"odd_hours"`
	MaxKnownIPs      int      `toml:"max_known_ips"`
	GeoIP            GeoIP    `toml:"geoip"`
	AllowedCountries []string `toml:"allowed_countries"`
	IgnoreIPs        []string `toml:"ignore_ips"`
}

// GeoIP selects a GeoIP database provider.
type GeoIP struct {
	Provider   string   `toml:"provider"` // "", dbip, maxmind, ipinfo
	Database   string   `toml:"database"`
	AccountID  string   `toml:"account_id"`
	LicenseKey string   `toml:"license_key"`
	Token      string   `toml:"token"`
	MaxAge     Duration `toml:"max_age"`
}

// Secrets configures the secrets and access module.
type Secrets struct {
	HistoryPatterns []string `toml:"history_patterns"`
	MaxFileSize     int64    `toml:"max_file_size"`
}

// Trust configures the software trust module.
type Trust struct {
	Integrity        bool     `toml:"integrity"`
	TrustedRepoHosts []string `toml:"trusted_repo_hosts"`
	BinaryDirs       []string `toml:"binary_dirs"`
}

// Behaviour configures the suspicious behaviour module.
type Behaviour struct {
	Canaries          bool     `toml:"canaries"`
	CanaryPaths       []string `toml:"canary_paths"`
	MinerCPUPercent   float64  `toml:"miner_cpu_percent"`
	CPUSample         Duration `toml:"cpu_sample"`
	MinerPorts        []int    `toml:"miner_ports"`
	SuspiciousDirs    []string `toml:"suspicious_dirs"`
	BlocklistOutbound bool     `toml:"blocklist_outbound"`
}

// Disk configures disk and storage health checks.
type Disk struct {
	SMART        bool          `toml:"smart"`
	Devices      []SMARTDevice `toml:"devices"`
	FillWarn     int           `toml:"fill_warn"`
	FillCrit     int           `toml:"fill_crit"`
	InodeWarn    int           `toml:"inode_warn"`
	IgnoreMounts []string      `toml:"ignore_mounts"`
}

// SMARTDevice is an explicitly configured device, e.g. behind a RAID controller.
type SMARTDevice struct {
	Device string `toml:"device"`
	Type   string `toml:"type"` // passed to smartctl -d, e.g. "megaraid,0" or "sat"
}

// Backup configures backup freshness checks.
type Backup struct {
	Restic []BackupRepo `toml:"restic"`
	Borg   []BackupRepo `toml:"borg"`
}

// BackupRepo is one restic or borg repository.
type BackupRepo struct {
	Name         string            `toml:"name"`
	Repository   string            `toml:"repository"`
	PasswordFile string            `toml:"password_file"`
	Env          map[string]string `toml:"env"`
	MaxAge       Duration          `toml:"max_age"`
}

// Notify configures notifications.
type Notify struct {
	Threshold  finding.Severity `toml:"threshold"`
	Grouping   string           `toml:"grouping"` // scan, finding
	Content    []string         `toml:"content"`  // hostname, counts, changes, top
	TopOthers  int              `toml:"top_others"`
	OnFailure  bool             `toml:"on_failure"`
	OnResolved bool             `toml:"on_resolved"`
	Ntfy       []Ntfy           `toml:"ntfy"`
	Email      []Email          `toml:"email"`
	Matrix     []Matrix         `toml:"matrix"`
	Pushover   []Pushover       `toml:"pushover"`
}

// Ntfy is an ntfy.sh (or self-hosted ntfy) target.
type Ntfy struct {
	URL      string `toml:"url"`
	Topic    string `toml:"topic"`
	Token    string `toml:"token"`
	Username string `toml:"username"`
	Password string `toml:"password"`
}

// Email is an SMTP target.
type Email struct {
	Host     string   `toml:"host"`
	Port     int      `toml:"port"`
	Username string   `toml:"username"`
	Password string   `toml:"password"`
	From     string   `toml:"from"`
	To       []string `toml:"to"`
	TLS      string   `toml:"tls"` // starttls, tls, none
}

// Matrix is a Matrix room target.
type Matrix struct {
	Homeserver  string `toml:"homeserver"`
	AccessToken string `toml:"access_token"`
	RoomID      string `toml:"room_id"`
}

// Pushover is a Pushover target.
type Pushover struct {
	Token string `toml:"token"`
	User  string `toml:"user"`
}

// Prometheus configures the node_exporter textfile collector output.
type Prometheus struct {
	Enabled     bool   `toml:"enabled"`
	TextfileDir string `toml:"textfile_dir"`
}

// Versions configures `vetctl versions`.
type Versions struct {
	IndexMode  string   `toml:"index_mode"` // flag, own, system
	StaleAfter Duration `toml:"stale_after"`
}

// Watcher configures the optional always-on watcher.
type Watcher struct {
	Canaries bool     `toml:"canaries"`
	Logins   bool     `toml:"logins"`
	Drift    bool     `toml:"drift"`
	Cooldown Duration `toml:"cooldown"`
}

// Update configures `vetctl update`.
type Update struct {
	URL       string `toml:"url"`
	PublicKey string `toml:"public_key"`
}

// Rules configures TOML rule files.
type Rules struct {
	Dir      string   `toml:"dir"`
	Disabled []string `toml:"disabled"`
}

// Default returns the built-in configuration.
func Default() *Config {
	return &Config{
		General: General{
			ReportDir:      "/var/lib/vetctl/scans",
			StateDir:       "/var/lib/vetctl",
			CacheDir:       "/var/cache/vetctl",
			KeepScans:      365,
			User:           "vetctl",
			ExitCodes:      "severity",
			CommandTimeout: D(2 * time.Minute),
		},
		Feeds: Feeds{
			Mode:    "cached",
			TTL:     D(12 * time.Hour),
			Timeout: D(60 * time.Second),
			OSVURL:  "https://api.osv.dev",
			KEVURL:  "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
			EPSSURL: "https://api.first.org/data/v1/epss",
			EOLURL:  "https://endoflife.date/api",
			ArchURL: "https://security.archlinux.org/issues/all.json",
			Blocklists: []string{
				"https://www.spamhaus.org/drop/drop_v4.json",
				"https://feodotracker.abuse.ch/downloads/ipblocklist.txt",
				"https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level1.netset",
			},
		},
		Filesystem: Filesystem{
			Paths: []string{
				"/etc", "/root", "/home",
				"/tmp", "/var/tmp", "/dev/shm",
				"/usr/local/bin", "/usr/local/sbin", "/opt", "/srv",
				"/var/www", "/var/spool/cron",
				"/etc/systemd/system", "/usr/lib/systemd/system",
			},
			MaxDepth: 12,
			Deep: FilesystemDeep{
				ExcludePaths:   []string{"/proc", "/sys", "/dev", "/run", "/var/lib/docker/overlay2"},
				ExcludeFSTypes: []string{"nfs", "nfs4", "cifs", "smb3", "fuse.*", "proc", "sysfs", "devtmpfs", "tmpfs", "cgroup", "cgroup2", "overlay", "squashfs"},
				ExcludeNames:   []string{".snapshots"},
			},
		},
		Vulns: Vulns{
			AppDependencies: true,
			IgnoreUnfixed:   true,
			EOL:             true,
			EOLWarn:         D(90 * 24 * time.Hour),
			Runtimes:        []string{"python", "nodejs", "php", "go", "ruby", "java"},
			EPSSThreshold:   0.1,
			Docker:          true,
		},
		Docker: Docker{
			Socket:       "/var/run/docker.sock",
			RegistryAuth: "anonymous",
			CacheTTL:     D(12 * time.Hour),
		},
		Hardening: Hardening{
			UnusedAccountDays: 90,
			SensitivePaths:    []string{"/etc/shadow", "/etc/gshadow", "/etc/passwd", "/etc/group", "/etc/sudoers", "/etc/ssh/sshd_config", "/root", "/etc/crontab"},
		},
		Apps: Apps{
			Docker: AppDocker{Enabled: true, DaemonConfig: "/etc/docker/daemon.json"},
			Nginx: AppWeb{Enabled: true, Containers: true,
				RequireHeaders: []string{"Strict-Transport-Security", "X-Content-Type-Options"}},
			Apache: AppWeb{Enabled: true, Containers: true,
				RequireHeaders: []string{"Strict-Transport-Security", "X-Content-Type-Options"}},
			NPM: AppNPM{Enabled: true},
		},
		Surface: Surface{
			AllowedPublicPorts: []int{22, 80, 443},
			TLSProbe:           true,
			TLSPorts:           []int{443, 465, 636, 853, 993, 995, 5986, 6443, 8443},
			CertPaths:          []string{"/etc/letsencrypt/live", "/etc/ssl/certs/local", "/etc/nginx", "/etc/apache2", "/etc/haproxy"},
			CertWarnDays:       21,
		},
		Logins: Logins{
			Sources:     []string{"auto"},
			FailedBurst: 10,
			BurstWindow: D(5 * time.Minute),
			OddHours:    "00:00-05:00",
			MaxKnownIPs: 1000,
			GeoIP:       GeoIP{MaxAge: D(30 * 24 * time.Hour)},
		},
		Secrets: Secrets{MaxFileSize: 1 << 20},
		Trust: Trust{
			Integrity:  true,
			BinaryDirs: []string{"/usr/bin", "/usr/sbin", "/bin", "/sbin", "/usr/local/bin", "/usr/local/sbin"},
		},
		Behaviour: Behaviour{
			Canaries:          true,
			MinerCPUPercent:   80,
			CPUSample:         D(2 * time.Second),
			MinerPorts:        []int{3333, 4444, 5555, 7777, 9999, 14433, 14444, 45560, 45700},
			SuspiciousDirs:    []string{"/tmp", "/var/tmp", "/dev/shm"},
			BlocklistOutbound: true,
		},
		Disk: Disk{
			SMART:     true,
			FillWarn:  80,
			FillCrit:  90,
			InodeWarn: 90,
		},
		Notify: Notify{
			Threshold: finding.High,
			Grouping:  "scan",
			Content:   []string{"hostname", "counts", "changes", "top"},
			TopOthers: 10,
			OnFailure: true,
		},
		Prometheus: Prometheus{TextfileDir: "/var/lib/prometheus/node-exporter"},
		Versions:   Versions{IndexMode: "flag", StaleAfter: D(7 * 24 * time.Hour)},
		Watcher:    Watcher{Canaries: true, Logins: true, Drift: true, Cooldown: D(5 * time.Minute)},
		Update:     Update{URL: "https://github.com/TRC-Loop/vetctl/releases/latest/download"},
		Rules:      Rules{Dir: "/etc/vetctl/rules.d"},
	}
}

// Load reads the config at path on top of the defaults. A missing file at
// the default path is not an error; a missing explicit path is.
func Load(path string, explicit bool) (*Config, error) {
	cfg := Default()
	if path == "" {
		path = DefaultPath
	}
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) && !explicit {
			return cfg, cfg.Validate()
		}
		return nil, fmt.Errorf("read config: %w", err)
	}
	md, err := toml.Decode(string(data), cfg)
	if err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	if undecoded := md.Undecoded(); len(undecoded) > 0 {
		keys := make([]string, 0, len(undecoded))
		for _, k := range undecoded {
			keys = append(keys, k.String())
		}
		return nil, fmt.Errorf("%s: unknown keys: %s", path, strings.Join(keys, ", "))
	}
	cfg.Path = path
	return cfg, cfg.Validate()
}

// Validate checks enumerations and ranges.
func (c *Config) Validate() error {
	var errs []error
	oneOf := func(field, v string, allowed ...string) {
		if !slices.Contains(allowed, v) {
			errs = append(errs, fmt.Errorf("%s: %q is not one of %s", field, v, strings.Join(allowed, ", ")))
		}
	}
	oneOf("general.exit_codes", c.General.ExitCodes, "severity", "findings", "errors")
	oneOf("feeds.mode", c.Feeds.Mode, "cached", "always", "schedule")
	oneOf("docker.registry_auth", c.Docker.RegistryAuth, "anonymous", "docker", "config")
	oneOf("logins.geoip.provider", c.Logins.GeoIP.Provider, "", "dbip", "maxmind", "ipinfo")
	oneOf("notify.grouping", c.Notify.Grouping, "scan", "finding")
	oneOf("versions.index_mode", c.Versions.IndexMode, "flag", "own", "system")
	for _, e := range c.Notify.Email {
		oneOf("notify.email.tls", e.TLS, "", "starttls", "tls", "none")
	}
	if c.General.KeepScans < 1 {
		errs = append(errs, errors.New("general.keep_scans must be at least 1"))
	}
	if c.Notify.Threshold == finding.None {
		errs = append(errs, errors.New("notify.threshold must be low, medium, high or critical"))
	}
	if c.Disk.FillWarn > c.Disk.FillCrit {
		errs = append(errs, errors.New("disk.fill_warn must not exceed disk.fill_crit"))
	}
	if c.Logins.GeoIP.Provider == "maxmind" && c.Logins.GeoIP.Database == "" && (c.Logins.GeoIP.AccountID == "" || c.Logins.GeoIP.LicenseKey == "") {
		errs = append(errs, errors.New("logins.geoip: maxmind needs account_id and license_key (or a database path)"))
	}
	if c.Logins.GeoIP.Provider == "ipinfo" && c.Logins.GeoIP.Database == "" && c.Logins.GeoIP.Token == "" {
		errs = append(errs, errors.New("logins.geoip: ipinfo needs a token (or a database path)"))
	}
	if _, _, err := ParseHours(c.Logins.OddHours); err != nil {
		errs = append(errs, fmt.Errorf("logins.odd_hours: %w", err))
	}
	return errors.Join(errs...)
}

// ModuleEnabled reports whether module name should run.
func (c *Config) ModuleEnabled(name string) bool {
	if slices.Contains(c.General.DisableModules, name) {
		return false
	}
	return len(c.General.Modules) == 0 || slices.Contains(c.General.Modules, name)
}

// ParseHours parses "HH:MM-HH:MM" into minutes after midnight. An empty
// string disables the window and returns -1, -1.
func ParseHours(s string) (from, to int, err error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return -1, -1, nil
	}
	a, b, ok := strings.Cut(s, "-")
	if !ok {
		return 0, 0, fmt.Errorf("%q: want HH:MM-HH:MM", s)
	}
	parse := func(v string) (int, error) {
		t, err := time.Parse("15:04", strings.TrimSpace(v))
		if err != nil {
			return 0, fmt.Errorf("%q: want HH:MM-HH:MM", s)
		}
		return t.Hour()*60 + t.Minute(), nil
	}
	if from, err = parse(a); err != nil {
		return
	}
	to, err = parse(b)
	return
}

// InHours reports whether t falls in the window [from, to), handling
// windows that cross midnight.
func InHours(t time.Time, from, to int) bool {
	if from < 0 {
		return false
	}
	m := t.Hour()*60 + t.Minute()
	if from <= to {
		return m >= from && m < to
	}
	return m >= from || m < to
}
