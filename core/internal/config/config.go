// Package config holds the persistent settings of the multi-account daemon:
// a single JSON file in the data directory that the CLI creates with
// defaults, the user may edit by hand, and the dashboard updates.
package config

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/armanlife/arman-vpn-client/core/internal/evasion"
	"github.com/armanlife/arman-vpn-client/core/internal/guardian"
	"github.com/armanlife/arman-vpn-client/core/internal/hellosplit"
	"github.com/armanlife/arman-vpn-client/core/internal/resolver"
	"github.com/armanlife/arman-vpn-client/core/internal/routing"
	"github.com/armanlife/arman-vpn-client/core/internal/securefile"
)

// CurrentVersion is the config schema version written by this build.
const CurrentVersion = 2

// FileName is the config file name inside the data directory.
const FileName = "config.json"

// Default values for a new config file.
const (
	DefaultProxyListen            = "127.0.0.1:10810"
	DefaultDashboardListen        = "127.0.0.1:10820"
	DefaultSwitchThresholdPercent = 95
)

// Fixed settings: values the program uses that are not in config.json.
// They were settings once, and are kept here, in one place, to read and to
// change in the code.
const (
	// ConnectTimeout bounds opening a connection through Mozilla: the
	// session to Mozilla's proxy server, and each connection through it to
	// a site.
	ConnectTimeout = 20 * time.Second
	// HandshakeTimeout is how long an application connecting to the local
	// proxy has to send its SOCKS5 or HTTP request (the site it wants, and
	// the login).
	HandshakeTimeout = 10 * time.Second
	// IdleTimeout closes a connection that carried no data either way for
	// this long. 0: never, since applications such as chats keep quiet
	// connections open on purpose.
	IdleTimeout time.Duration = 0
	// ExitCheckTimeout is how long the public IP check, which runs after
	// every connection test, waits for each service.
	ExitCheckTimeout = 20 * time.Second
	// The proxy start always waits while no network is connected
	// (service.Daemon.mustWaitForNetwork); that was a setting too.
)

// Config is the complete daemon configuration.
type Config struct {
	Version   int       `json:"version"`
	Proxy     Proxy     `json:"proxy"`
	Accounts  Accounts  `json:"accounts"`
	Dashboard Dashboard `json:"dashboard"`
	Network   Network   `json:"network"`
	DNS       DNS       `json:"dns"`
	Routing   Routing   `json:"routing"`
	// SystemProxy is separate from Proxy so that switching it does not
	// restart the proxy.
	SystemProxy SystemProxy `json:"system_proxy"`
	Tun         Tun         `json:"tun"`
	Logging     Logging     `json:"logging"`
}

// Tun is the TUN mode's own settings (system_proxy.mode "tun").
type Tun struct {
	// Programs skip the VPN while the TUN runs: the TUN service sends their
	// traffic directly, outside it (Windows and Linux).
	Programs []TunProgram `json:"programs"`
	// QUIC carries apps' QUIC (UDP to port 443) through the VPN (the phone's
	// too); by default it is refused, and apps fall back to TCP.
	QUIC bool `json:"quic,omitempty"`
	// MTU is the VPN interface's MTU (the phone's VPN and the desktop's TUN
	// adapter), MinTunMTU to MaxTunMTU; 0 keeps each one's own (1280 on the
	// phone, 9000 on the desktop).
	MTU int `json:"mtu,omitempty"`
}

// The bounds of tun.mtu: IPv6 needs 1280.
const (
	MinTunMTU = 1280
	MaxTunMTU = 9000
)

// TunProgram is a program that skips the VPN.
type TunProgram struct {
	// Name is its executable's file name (steam.exe), compared without
	// case, so that it holds after an update moves the program's folder;
	// or a pattern with * (any text) and ? (one character): steam* is every
	// Steam program (tunapi.MatchProgram).
	Name string `json:"name"`
	// UDPOnly sends only its UDP directly; its TCP still goes through the
	// VPN. For a call or a game on a UDP port Mozilla does not carry.
	UDPOnly bool `json:"udp_only,omitempty"`
	// Path is where the program was when it was chosen, for the settings
	// to show; only Name decides, so a program that moved still matches.
	Path string `json:"path,omitempty"`
}

// MaxTunPrograms bounds tun.programs.
const MaxTunPrograms = 200

// CleanTunPrograms keeps each program once (the first), by its file name
// without a folder (a name given with its folder keeps it as its path), and
// drops empty names.
func CleanTunPrograms(programs []TunProgram) []TunProgram {
	out := make([]TunProgram, 0, len(programs))
	seen := map[string]bool{}
	for _, p := range programs {
		name, path := strings.TrimSpace(p.Name), strings.TrimSpace(p.Path)
		if i := strings.LastIndexAny(name, `/\`); i >= 0 {
			if path == "" {
				path = name
			}
			name = name[i+1:]
		}
		key := strings.ToLower(name)
		if name == "" || seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, TunProgram{Name: name, UDPOnly: p.UDPOnly, Path: path})
	}
	return out
}

// SystemProxy is how the computer's apps reach the proxy, the desktop
// app's connection mode: what the tray icon or the app mode does with
// Windows' proxy setting, in the signed-in user's session (v2rayN's two
// choices), or the TUN mode:
//
//	set    point it at the local proxy (HTTP on the SOCKS5 port) while the
//	       proxy runs, and restore the previous one when it stops
//	clear  turn the system proxy off, once when chosen (a setting this
//	       program made is restored first)
//	tun    leave the setting alone (restoring this program's) and send every
//	       app's TCP through the TUN service (cmd/arman-vpn-tun) while the
//	       proxy is on; only the desktop app's core does it
type SystemProxy struct {
	Mode string `json:"mode"`
}

// System proxy modes.
const (
	SystemProxySet   = "set"
	SystemProxyClear = "clear"
	SystemProxyTun   = "tun"
)

// Routing sends chosen destinations directly through the local network, or
// refuses them, instead of through Mozilla's proxy (package routing). Off
// by default.
type Routing struct {
	Enabled bool `json:"enabled"`
	// Region is the country whose sites and networks go directly
	// (routing.Regions: ir, cn, ru, af, tr, id, br, or "" for none). Its
	// preset rules (routing.RegionRules, private networks included) are
	// put in Direct, where the user can change them; another region
	// replaces them with its own.
	Region string `json:"region"`
	// Direct and Block are rules: geosite:TAG, geoip:TAG, ext:FILE:TAG,
	// domain:NAME, full:NAME, keyword:TEXT, regexp:EXPR, an IP, or a CIDR.
	// Block wins. Direct holds the region's presets and the user's rules.
	Direct []string `json:"direct"`
	Block  []string `json:"block"`
	// Warp are rules for the connections that go through WARP alone, not on
	// to Mozilla, while WARP carries the connections (network.warp_enabled):
	// sites that work from Iran's address WARP shows, sent the shorter way
	// for speed and to spare the account's quota (DefaultWarpRules). A list
	// with no rule of the user's own follows the defaults as they grow
	// (Load). Direct and Block win.
	Warp []string `json:"warp"`
	// ResolveDomains looks up names that no domain rule matched to apply
	// the IP rules to them (a DNS query per new name, outside the proxy).
	ResolveDomains bool `json:"resolve_domains"`
	// GeoSiteURL and GeoIPURL are the v2ray lists, downloaded again every
	// UpdateInterval into data/routing.
	GeoSiteURL     string   `json:"geosite_url"`
	GeoIPURL       string   `json:"geoip_url"`
	UpdateInterval Duration `json:"update_interval"`
}

// DefaultWarpRules send Telegram, Meta's apps, WhatsApp, and YouTube through
// WARP alone while WARP carries the connections, for speed and to spare the
// account's quota (YouTube most of all). By name, and by Telegram's own
// networks (its apps connect by address; AS62041, AS59930, AS62014,
// AS211157). None of these refuses the Iranian address WARP shows; a
// service that does (Google's paid and AI ones, Spotify) must not be here.
// Names and addresses only, so they need no tag of the geo lists.
var DefaultWarpRules = []string{
	// Telegram: its apps, the web, the CDN, Telegraph, and Fragment.
	"domain:telegram.org", "domain:t.me", "domain:telegram.me", "domain:telegram.dog",
	"domain:telesco.pe", "domain:tdesktop.com", "domain:tg.dev", "domain:telegra.ph",
	"domain:graph.org", "domain:cdn-telegram.org", "domain:telegram-cdn.org",
	"domain:fragment.com", "domain:comments.app",
	"91.108.4.0/22", "91.108.8.0/22", "91.108.12.0/22", "91.108.16.0/22",
	"91.108.20.0/22", "91.108.56.0/22", "91.105.192.0/23", "95.161.64.0/20",
	"149.154.160.0/20", "185.76.151.0/24",
	"2001:67c:4e8::/48", "2001:b28:f23c::/48", "2001:b28:f23d::/48", "2001:b28:f23f::/48",
	"2a0a:f280::/32",
	// Instagram, Facebook, Messenger, and Threads, all of Meta on one way,
	// so an account's sign-in, API, chat (MQTT on facebook.com), and media
	// come from one address; and Meta's networks (AS32934, from RIPEstat
	// 2026-12-05) for the QUIC and calls that connect by address.
	"domain:instagram.com", "domain:cdninstagram.com", "domain:igcdn.com",
	"domain:ig.me", "domain:instagr.am",
	"domain:facebook.com", "domain:facebook.net", "domain:fb.com", "domain:fb.me",
	"domain:fb.watch", "domain:fbcdn.net", "domain:fbcdn.com", "domain:fbsbx.com",
	"domain:messenger.com", "domain:m.me", "domain:threads.net", "domain:threads.com",
	// The Facebook app's own API and fallback names (hagezi's lists).
	"domain:fbpigeon.com", "domain:m-freeway.com",
	"31.13.24.0/21", "31.13.64.0/18", "57.144.0.0/14", "66.220.144.0/20",
	"69.63.176.0/20", "69.171.224.0/19", "102.132.96.0/20", "129.134.0.0/17",
	"157.240.0.0/17", "157.240.192.0/18", "163.70.128.0/17", "173.252.64.0/18",
	"179.60.192.0/22", "185.60.216.0/22", "2a03:2880::/32",
	// WhatsApp: its apps, the web, links, and media.
	"domain:whatsapp.net", "domain:whatsapp.com", "domain:wa.me", "domain:whatsapp.biz",
	// YouTube: the site and its short links, the videos, the pictures, the
	// app's API, embedded players, and YouTube Kids.
	"domain:youtube.com", "domain:youtu.be", "domain:yt.be", "domain:googlevideo.com",
	"domain:ytimg.com", "domain:yt3.ggpht.com", "domain:yt4.ggpht.com",
	"domain:youtubei.googleapis.com", "domain:youtube.googleapis.com",
	"domain:youtube-nocookie.com", "domain:youtubekids.com",
}

// Proxy configures the local SOCKS5 listener and the upstream location.
type Proxy struct {
	// Listen is the local SOCKS5 address.
	Listen string `json:"listen"`
	// Username and Password, when set, require SOCKS5 username/password
	// authentication (RFC 1929) from every client. Both or neither.
	Username string `json:"username"`
	Password string `json:"password"`
	// Country selects the location by code or name; empty selects the
	// recommended location, and "fastest" the location with the lowest
	// measured latency at each start. Mutually exclusive with Server.
	Country string `json:"country"`
	// Server pins an exact upstream host:port.
	Server string `json:"server"`
	// Transport is "h2" (HTTP/2 over TCP), "h3" (HTTP/3 over QUIC), or "h1"
	// (HTTP/1.1 over TLS, a connection per tunnel).
	Transport string `json:"transport"`
	// IPVersion is the IP version of the connections to Mozilla's servers
	// alone (not the sign-in, the DNS, or the API): "auto" tries IPv4 first
	// and IPv6 when IPv4 does not connect; "dual" both at once (dual-stack);
	// "ipv6_first" IPv6 first, then IPv4; "ipv4" and "ipv6" keep to one.
	// Empty is "auto".
	IPVersion           string `json:"ip_version,omitempty"`
	UpstreamConnections int    `json:"upstream_connections"`
	MaxConnections      int    `json:"max_connections"`
	// IdleSleep, when not 0, lets the proxy sleep after this long without
	// a connection through Mozilla: its upstream session closes and the
	// account renews no proxy pass and checks no quota until the next
	// connection, a connection test, or a real-delay test wakes it.
	IdleSleep Duration `json:"idle_sleep"`
	// AllowLocked is ignored: every location is offered, including those
	// the server list marks locked. It stays only so that files and
	// settings requests that still carry it load; it is cleared on load
	// and not written back.
	AllowLocked bool `json:"allow_locked,omitempty"`
}

// Accounts configures multi-account failover.
type Accounts struct {
	// SwitchThresholdPercent is the share of an account's quota after
	// which the next account takes over (90 means 45 GB of 50 GB).
	SwitchThresholdPercent float64 `json:"switch_threshold_percent"`
	// Order lists the accounts by priority.
	Order []AccountRef `json:"order"`
}

// AccountRef places one stored account in the priority order.
type AccountRef struct {
	ID      string `json:"id"`
	Enabled bool   `json:"enabled"`
}

// Dashboard configures the web dashboard. Without a username the
// dashboard does not ask for credentials.
type Dashboard struct {
	Enabled      bool   `json:"enabled"`
	Listen       string `json:"listen"`
	Username     string `json:"username"`
	PasswordHash string `json:"password_hash"`
}

// Network configures control-plane access.
type Network struct {
	// APIRelay, when set, sends the control-plane requests (FxA, Guardian,
	// the server list, the geo files, and flags) through the user's own
	// relay: an https:// URL that takes the target in its url parameter
	// (docs/relay: a Cloudflare Worker or a PHP file). The VPN traffic
	// never uses it.
	APIRelay string `json:"api_relay"`
	// APIRelayEnabled uses APIRelay (APIRelayInUse): while off, the address
	// stays set. It controls only the personal relay, independently of the
	// shared relay pool. On by default for an address already configured.
	APIRelayEnabled bool `json:"api_relay_enabled"`
	// SharedRelayEnabled allows the manifest's shared Guardian relay pool
	// after HTTP 451 is first retried directly with a doubled path. An
	// enabled personal relay takes priority.
	SharedRelayEnabled bool `json:"shared_relay_enabled"`
	// APIRelayECH hides the relay's name from the network with Encrypted
	// Client Hello (TLS 1.3): "on" (or empty: with ECH when the relay's
	// name has a key, otherwise without; a relay on Cloudflare, a Worker,
	// has one), "require" (no request without ECH), or "off".
	APIRelayECH string `json:"api_relay_ech"`
	// APIRelayECHConfig is where the ECH key comes from: empty, the HTTPS
	// DNS record of the relay's own name; a name, that name's record (for
	// a relay on Cloudflare, any Cloudflare name, such as
	// cloudflare-ech.com); or the key itself, an ECHConfigList in base64.
	APIRelayECHConfig string `json:"api_relay_ech_config"`
	GuardianEndpoint  string `json:"guardian_endpoint"`
	// HelloSplit is how the TLS ClientHello of the connections to Mozilla
	// and to the relay goes out, for a network that filters by server name:
	// "off" (or empty: whole), "first-byte", "sni" (cut inside the name), or
	// "record" (two TLS records, cut inside the name).
	HelloSplit string `json:"hello_split"`
	// Edge, when set, is the address Mozilla's servers are reached at in
	// place of the ones their names resolve to: an IP, or a range (CIDR)
	// from which each connection picks one. The server's name stays the TLS
	// name and the certificate check (proxy.SetEdge).
	Edge string `json:"edge,omitempty"`
	// UpstreamProxy, when set, is the host:port of the user's own proxy, such
	// as a v2ray client on this device: every connection to Mozilla and to the
	// control plane goes through it, with the names resolved there, for a
	// network that blocks or slows Mozilla's servers. UpstreamProxyType is
	// its kind: "socks5", "http" (HTTP CONNECT), or empty to find out which
	// it speaks, SOCKS5 first (resolver.DetectProxy). HTTP/3 is not used
	// then: either carries TCP only. UpstreamProxyUsername and
	// UpstreamProxyPassword are its login, both or neither.
	// UpstreamProxyEnabled uses it (UpstreamProxyInUse): while off, these stay
	// set and the connections go directly.
	// WarpEnabled lets the core reach Mozilla through Cloudflare's WARP (the
	// WARP engine beside the core, internal/warp) when Mozilla's servers do
	// not answer directly: WARP starts a few seconds into a connection that
	// has not got through, and carries it when the direct one fails. Not
	// with an upstream proxy, which takes precedence. On by default.
	WarpEnabled bool `json:"warp_enabled"`
	// WarpOnly sends everything through WARP alone and never connects to
	// Mozilla: for a time when Mozilla's service does not answer at all.
	// The traffic then leaves where WARP does (usually the user's own
	// country), and UDP does not go through. Off by default; the app asks
	// before turning it on.
	WarpOnly bool `json:"warp_only,omitempty"`
	// WarpGool sends WARP's exit through a second, WireGuard, hop inside
	// the MASQUE tunnel (the engine's gool), so Cloudflare gives it an exit
	// outside the user's country. Slower; off by default.
	WarpGool bool `json:"warp_gool,omitempty"`
	// WarpSNI, when set, is a server name the WARP engine's MASQUE
	// handshake puts in its ClientHello, tried before its own ways
	// (evasion.SetCustomSNI): one the network lets through, such as
	// chatgpt.com. Empty by default.
	WarpSNI string `json:"warp_sni,omitempty"`
	// WarpAlways reaches Mozilla through WARP from the start, never
	// directly, even on a network where Mozilla answers. With WarpEnabled.
	WarpAlways bool `json:"warp_always,omitempty"`
	// WarpPath is how WarpAlways reaches WARP: WarpPathDirect (WARP's
	// gateways directly, Mozilla through WARP), WarpPathMozilla (Mozilla
	// directly, WARP inside Mozilla's tunnel), or WarpPathAuto ("" too):
	// both at once, the first with a tunnel wins.
	WarpPath              string `json:"warp_path,omitempty"`
	UpstreamProxyEnabled  bool   `json:"upstream_proxy_enabled"`
	UpstreamProxyType     string `json:"upstream_proxy_type,omitempty"`
	UpstreamProxy         string `json:"upstream_proxy"`
	UpstreamProxyUsername string `json:"upstream_proxy_username"`
	UpstreamProxyPassword string `json:"upstream_proxy_password"`
}

// DNS chooses how this program resolves the host names it connects to
// itself: Mozilla's Fastly proxy servers and the account, Guardian, and
// server-list APIs. Names that SOCKS clients send are resolved by Mozilla's
// exit, not here.
type DNS struct {
	// Servers are queried at the same time and the first answer wins:
	// https:// URLs (DNS over HTTPS), tls://host (DNS over TLS), or
	// IP[:port] (plain DNS). Empty uses the system resolver.
	Servers []string `json:"servers"`
	// FallbackToSystem uses the system resolver when every server fails.
	FallbackToSystem bool `json:"fallback_to_system"`
}

// Logging configures log detail.
type Logging struct {
	// Verbose logs CONNECT destinations, which is privacy sensitive.
	Verbose bool `json:"verbose"`
}

// DefaultDNSServers is the "Automatic" choice for the program's own
// lookups: DNS over HTTPS, so a filtering network cannot hijack the names
// of Mozilla's and Firefox Accounts' servers (dns.fallback_to_system still
// uses the system's DNS when none answers).
var DefaultDNSServers = []string{
	"https://1.1.1.1/dns-query",
	"https://8.8.8.8/dns-query",
	"https://9.9.9.9/dns-query",
}

// Default returns the configuration written for a new data directory.
func Default() Config {
	return Config{
		Version: CurrentVersion,
		Proxy: Proxy{
			Listen:              DefaultProxyListen,
			Transport:           "h2",
			IPVersion:           "auto",
			UpstreamConnections: 3,
			MaxConnections:      256,
			IdleSleep:           Duration(DefaultIdleSleep),
		},
		Accounts: Accounts{
			SwitchThresholdPercent: DefaultSwitchThresholdPercent,
			Order:                  []AccountRef{},
		},
		Dashboard: Dashboard{
			Enabled: true,
			Listen:  DefaultDashboardListen,
		},
		Network: Network{
			APIRelayEnabled:    true,
			SharedRelayEnabled: true,
			APIRelayECH:        RelayECHOn,
			GuardianEndpoint:   guardian.DefaultEndpoint,
			HelloSplit:         hellosplit.Auto,
			WarpEnabled:        true,
		},
		DNS: DNS{
			Servers:          append([]string(nil), DefaultDNSServers...),
			FallbackToSystem: true,
		},
		// Proxy only until the user chooses the system proxy; the choice is
		// kept here.
		SystemProxy: SystemProxy{Mode: SystemProxyClear},
		Tun:         Tun{Programs: []TunProgram{}},
		Routing: Routing{
			Region:         routing.RegionIran,
			Direct:         routing.RegionRules(routing.RegionIran),
			Block:          []string{},
			Warp:           append([]string(nil), DefaultWarpRules...),
			GeoSiteURL:     routing.DefaultGeoSiteURL,
			GeoIPURL:       routing.DefaultGeoIPURL,
			UpdateInterval: Duration(DefaultRoutingUpdateInterval),
		},
	}
}

// ResetConnection is cfg with the connection's own settings back at their
// defaults, for a user who changed them and no longer connects (the app's
// Reset settings): how Mozilla is reached (transport, IP version, the
// number of connections), what is done when Mozilla is blocked (WARP, the
// relays, the ClientHello split, the edge address, the upstream proxy),
// the DNS, the VPN interface's MTU and QUIC, and the routing lists (the
// region's usual set). The addresses typed for a personal relay and an
// upstream proxy stay, turned off. The user's own choices stay too: the
// location, the routing region and rules, the
// programs left out of the TUN, the local proxy's address and login, the
// idle sleep, the accounts, the dashboard, the system proxy mode, and the
// log detail.
func ResetConnection(cfg Config) Config {
	def := Default()
	cfg.Proxy.Transport = def.Proxy.Transport
	cfg.Proxy.IPVersion = def.Proxy.IPVersion
	cfg.Proxy.UpstreamConnections = def.Proxy.UpstreamConnections
	cfg.Proxy.MaxConnections = def.Proxy.MaxConnections
	n := def.Network
	n.APIRelay = cfg.Network.APIRelay
	n.UpstreamProxyType = cfg.Network.UpstreamProxyType
	n.UpstreamProxy = cfg.Network.UpstreamProxy
	n.UpstreamProxyUsername = cfg.Network.UpstreamProxyUsername
	n.UpstreamProxyPassword = cfg.Network.UpstreamProxyPassword
	n.APIRelayEnabled = false
	n.UpstreamProxyEnabled = false
	cfg.Network = n
	cfg.DNS = def.DNS
	cfg.Tun.MTU = def.Tun.MTU
	cfg.Tun.QUIC = def.Tun.QUIC
	// The lists the rules read: the region's usual set (the region stays).
	src := routing.RegionSource(cfg.Routing.Region)
	cfg.Routing.GeoSiteURL, cfg.Routing.GeoIPURL = src.GeoSiteURL, src.GeoIPURL
	cfg.Routing.UpdateInterval = def.Routing.UpdateInterval
	return cfg
}

// DefaultIdleSleep is how long the proxy waits without a connection
// through Mozilla before it sleeps (proxy.idle_sleep).
const DefaultIdleSleep = 15 * time.Minute

// DefaultRoutingUpdateInterval is how often the routing lists are
// downloaded again.
const DefaultRoutingUpdateInterval = 10 * 24 * time.Hour

// Load reads path, filling fields the file omits with defaults. A missing
// file is created with defaults and reported through created. Unknown
// fields are rejected so that typos in a hand-edited file surface.
// Warn receives notices about the config file (dropped settings); the
// program routes it to its log.
var Warn func(string)

// recoverCorrupt handles a config.json that is not JSON at all (empty or
// cut short by a crash, or edited into invalid JSON): the file is kept
// as config.json.corrupt for the user, and the program starts with the
// default settings rather than not at all, which on a phone would leave no
// way to fix it. The accounts are kept apart and come back on their own.
func recoverCorrupt(path string, data []byte, parseErr error) (Config, bool, error) {
	kept := ""
	if len(bytes.TrimSpace(data)) > 0 {
		if err := securefile.WritePrivate(path+".corrupt", data); err != nil {
			return Config{}, false, fmt.Errorf("parsing %s: %w (keeping a copy failed: %v)", path, parseErr, err)
		}
		kept = "; the old file is kept as " + filepath.Base(path) + ".corrupt"
	}
	cfg := Default()
	if err := Save(path, cfg); err != nil {
		return Config{}, false, fmt.Errorf("parsing %s: %w (replacing it failed: %v)", path, parseErr, err)
	}
	if Warn != nil {
		Warn(fmt.Sprintf("%s could not be read (%v); started with the default settings%s", path, parseErr, kept))
	}
	return cfg, true, nil
}

func Load(path string) (cfg Config, created bool, err error) {
	rewrite := false
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		cfg = Default()
		if err := Save(path, cfg); err != nil {
			return Config{}, false, err
		}
		return cfg, true, nil
	}
	if err != nil {
		return Config{}, false, err
	}
	cfg = Default()
	// No Direct list in the file: the region's presets, below.
	cfg.Routing.Direct = nil
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil {
		// A setting this build no longer has (or a typo) is dropped with a
		// warning and the file is rewritten without it.
		if !strings.HasPrefix(err.Error(), "json: unknown field") {
			// Not JSON at all (empty or cut short by a crash): start
			// anyway. A wrong value in valid JSON is a person's edit,
			// reported as it is rather than reset.
			if !json.Valid(data) {
				return recoverCorrupt(path, data, err)
			}
			return Config{}, false, fmt.Errorf("parsing %s: %w", path, err)
		}
		cfg = Default()
		cfg.Routing.Direct = nil
		if err := json.Unmarshal(data, &cfg); err != nil {
			return Config{}, false, fmt.Errorf("parsing %s: %w", path, err)
		}
		if Warn != nil {
			Warn(fmt.Sprintf("%s: ignored %s (not a setting of this version); the file is rewritten without it", path, strings.TrimPrefix(err.Error(), "json: ")))
		}
		rewrite = true
	}
	if cfg.Version > CurrentVersion {
		return Config{}, false, fmt.Errorf("%s has config version %d; this build supports up to %d", path, cfg.Version, CurrentVersion)
	}
	// The recommended location is the empty country; "REC" (its server-list
	// code) and "recommended" mean the same.
	if c := strings.TrimSpace(cfg.Proxy.Country); strings.EqualFold(c, "REC") || strings.EqualFold(c, "recommended") {
		cfg.Proxy.Country = ""
		rewrite = true
	}
	if cfg.Proxy.AllowLocked {
		cfg.Proxy.AllowLocked = false
		rewrite = true
	}
	// A WARP list with no rule of the user's own follows the defaults, so
	// sites added to them reach an existing config too.
	if followsDefaults(cfg.Routing.Warp, DefaultWarpRules) && !slices.Equal(cfg.Routing.Warp, DefaultWarpRules) {
		cfg.Routing.Warp = append([]string(nil), DefaultWarpRules...)
		rewrite = true
	}
	cfg.Network.UpstreamProxy = CleanUpstreamProxy(cfg.Network.UpstreamProxy)
	if cfg.Accounts.Order == nil {
		cfg.Accounts.Order = []AccountRef{}
	}
	if cfg.DNS.Servers == nil {
		cfg.DNS.Servers = []string{}
	}
	if cfg.Routing.Direct == nil {
		cfg.Routing.Direct = routing.RegionRules(cfg.Routing.Region)
	}
	if cfg.Routing.Block == nil {
		cfg.Routing.Block = []string{}
	}
	cfg.Tun.Programs = CleanTunPrograms(cfg.Tun.Programs)
	// Version 1 added the region's preset rules by itself; they are in
	// the Direct list now, where the user can change them.
	if cfg.Version < 2 {
		cfg.Routing.Direct = routing.WithRegionRules(cfg.Routing.Region, cfg.Routing.Direct)
		rewrite = true
	}
	if err := cfg.Validate(); err != nil {
		return Config{}, false, fmt.Errorf("invalid %s: %w", path, err)
	}
	if rewrite {
		if err := Save(path, cfg); err != nil {
			return Config{}, false, err
		}
	}
	return cfg, false, nil
}

// followsDefaults reports whether list holds no rule of the user's own:
// none at all in the file (nil), or defaults alone. An empty list is the
// user's own choice, everything taken out, and is kept.
func followsDefaults(list, defaults []string) bool {
	if list == nil {
		return true
	}
	if len(list) == 0 {
		return false
	}
	for _, rule := range list {
		if !slices.Contains(defaults, rule) {
			return false
		}
	}
	return true
}

// CleanUpstreamProxy is network.upstream_proxy as typed or pasted, without the
// spaces and the scheme that may come with it.
func CleanUpstreamProxy(address string) string {
	address = strings.Join(strings.Fields(address), "")
	if _, rest, ok := strings.Cut(address, "://"); ok {
		address = rest
	}
	return strings.TrimSuffix(address, "/")
}

// The kinds of upstream proxy (network.upstream_proxy_type).
const (
	UpstreamSOCKS5 = "socks5"
	UpstreamHTTP   = "http"
)

// UpstreamProxyKind is network.upstream_proxy_type: "socks5", "http", or
// "" to find out which the proxy speaks.
func (n Network) UpstreamProxyKind() string { return n.UpstreamProxyType }

// upstreamScheme is the kind a pasted address names by its scheme
// (socks5://, http://); "" for none or another one.
func upstreamScheme(address string) string {
	scheme, _, ok := strings.Cut(strings.TrimSpace(address), "://")
	if !ok {
		return ""
	}
	switch strings.ToLower(scheme) {
	case "socks5", "socks5h", "socks":
		return UpstreamSOCKS5
	case "http":
		return UpstreamHTTP
	}
	return ""
}

// UpstreamProxyInUse is the address of the upstream proxy while it is on; ""
// connects directly.
func (n Network) UpstreamProxyInUse() string {
	if !n.UpstreamProxyEnabled {
		return ""
	}
	return n.UpstreamProxy
}

// APIRelayInUse is the relay the control-plane requests may use: empty
// while network.api_relay_enabled is off.
func (n Network) APIRelayInUse() string {
	if !n.APIRelayEnabled {
		return ""
	}
	return n.APIRelay
}

// SharedRelayInUse is independent of the personal relay's switch and saved
// address. Only an enabled, nonempty personal relay takes priority.
func (n Network) SharedRelayInUse() bool {
	return n.SharedRelayEnabled && strings.TrimSpace(n.APIRelayInUse()) == ""
}

// SettleUpstreamProxy is the upstream proxy as a client saved it over prev:
// cleaned, on when an address comes where there was none, so that filling it
// in is enough, and off without an address.
func SettleUpstreamProxy(prev, next Network) Network {
	// A pasted socks5:// or http:// address says its kind; without one the
	// kind is found out, unless the client names it.
	if kind := upstreamScheme(next.UpstreamProxy); kind != "" {
		next.UpstreamProxyType = kind
	}
	next.UpstreamProxy = CleanUpstreamProxy(next.UpstreamProxy)
	next.UpstreamProxyUsername = strings.TrimSpace(next.UpstreamProxyUsername)
	next.UpstreamProxyPassword = strings.TrimSpace(next.UpstreamProxyPassword)
	switch {
	case next.UpstreamProxy == "":
		next.UpstreamProxyEnabled = false
	case prev.UpstreamProxy == "":
		next.UpstreamProxyEnabled = true
	}
	return next
}

// ValidateUpstreamProxy checks network.upstream_proxy against proxy.listen:
// empty (none), or the host:port of a SOCKS5 or HTTP proxy that, while it is
// on, is not this program's own port, which would send its connections back
// to itself.
func ValidateUpstreamProxy(n Network, listen string) error {
	switch n.UpstreamProxyType {
	case "", UpstreamSOCKS5, UpstreamHTTP:
	default:
		return fmt.Errorf("upstream_proxy_type %q is neither socks5 nor http", n.UpstreamProxyType)
	}
	if n.UpstreamProxy == "" {
		return nil
	}
	host, port, err := net.SplitHostPort(n.UpstreamProxy)
	if err != nil || host == "" {
		return fmt.Errorf("%q is not host:port", n.UpstreamProxy)
	}
	if p, err := strconv.ParseUint(port, 10, 16); err != nil || p == 0 {
		return fmt.Errorf("%q has no valid port", n.UpstreamProxy)
	}
	if (n.UpstreamProxyUsername == "") != (n.UpstreamProxyPassword == "") {
		return errors.New("the username and the password go together")
	}
	if len(n.UpstreamProxyUsername) > 255 || len(n.UpstreamProxyPassword) > 255 {
		return errors.New("no username or password longer than 255 bytes")
	}
	ip := net.ParseIP(host)
	if n.UpstreamProxyEnabled && (host == "localhost" || (ip != nil && (ip.IsLoopback() || ip.IsUnspecified()))) {
		if _, own, err := net.SplitHostPort(listen); err == nil && own == port {
			return fmt.Errorf("%s is this program's own proxy", n.UpstreamProxy)
		}
	}
	return nil
}

// ValidateRelay checks an API relay URL: empty (none), or https:// with a
// host. Plain http is refused: the sign-in and the account tokens cross
// the relay.
func ValidateRelay(raw string) error {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	u, err := url.Parse(raw)
	if err != nil {
		return err
	}
	if u.Scheme != "https" || u.Host == "" {
		return errors.New("must be an https:// URL (the sign-in and the account tokens cross it)")
	}
	return nil
}

// The network.warp_path choices.
const (
	WarpPathAuto    = "auto"
	WarpPathDirect  = "direct"
	WarpPathMozilla = "mozilla"
)

// The network.api_relay_ech choices.
const (
	RelayECHOff     = "off"
	RelayECHOn      = "on"
	RelayECHRequire = "require"
)

// ParseECHSource reads network.api_relay_ech_config: empty (both results
// empty: the relay's own name), a DNS name whose HTTPS record has the key,
// or the key itself, an ECHConfigList in base64.
func ParseECHSource(raw string) (name string, key []byte, err error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", nil, nil
	}
	if strings.Contains(raw, ".") && !strings.ContainsAny(raw, "/+=") {
		name = strings.TrimSuffix(strings.ToLower(raw), ".")
		for _, label := range strings.Split(name, ".") {
			if label == "" || len(label) > 63 || strings.Trim(label, "abcdefghijklmnopqrstuvwxyz0123456789-_") != "" {
				return "", nil, fmt.Errorf("%q is not a DNS name", raw)
			}
		}
		return name, nil, nil
	}
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		if key, err = enc.DecodeString(raw); err == nil {
			break
		}
	}
	// An ECHConfigList is its own length, then the configs.
	if err != nil || len(key) < 2 || int(key[0])<<8|int(key[1]) != len(key)-2 {
		return "", nil, errors.New("neither a DNS name nor an ECH key (an ECHConfigList in base64)")
	}
	return "", key, nil
}

// Save writes cfg to path with owner-only permissions; the file can hold
// the dashboard password hash.
func Save(path string, cfg Config) error {
	cfg.Version = CurrentVersion
	if err := securefile.EnsurePrivateDir(filepath.Dir(path)); err != nil {
		return err
	}
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	return securefile.WritePrivate(path, append(data, '\n'))
}

// Validate reports the first invalid setting.
func (c Config) Validate() error {
	p := c.Proxy
	if err := validateListen("proxy.listen", p.Listen); err != nil {
		return err
	}
	if (p.Username == "") != (p.Password == "") {
		return errors.New("proxy.username and proxy.password must be set together")
	}
	if len(p.Username) > 255 || len(p.Password) > 255 {
		return errors.New("proxy.username and proxy.password are limited to 255 bytes")
	}
	if strings.TrimSpace(p.Country) != "" && strings.TrimSpace(p.Server) != "" {
		return errors.New("proxy.country and proxy.server are mutually exclusive")
	}
	if p.Transport != "h2" && p.Transport != "h3" && p.Transport != "h1" {
		return fmt.Errorf("proxy.transport must be \"h2\", \"h3\", or \"h1\", not %q", p.Transport)
	}
	switch p.IPVersion {
	case "", "auto", "dual", "ipv6_first", "ipv4", "ipv6":
	default:
		return fmt.Errorf("proxy.ip_version must be \"auto\", \"dual\", \"ipv6_first\", \"ipv4\", or \"ipv6\", not %q", p.IPVersion)
	}
	if p.UpstreamConnections < 1 {
		return errors.New("proxy.upstream_connections must be at least 1")
	}
	if p.MaxConnections < 0 {
		return errors.New("proxy.max_connections must not be negative (0 disables the limit)")
	}
	if p.IdleSleep != 0 && p.IdleSleep.Duration() < time.Minute {
		return errors.New("proxy.idle_sleep must be 0 (off) or at least 1m")
	}
	a := c.Accounts
	if a.SwitchThresholdPercent <= 0 || a.SwitchThresholdPercent > 100 {
		return errors.New("accounts.switch_threshold_percent must be above 0 and at most 100")
	}
	seen := make(map[string]bool, len(a.Order))
	for _, ref := range a.Order {
		if strings.TrimSpace(ref.ID) == "" {
			return errors.New("accounts.order contains an empty id")
		}
		if seen[ref.ID] {
			return fmt.Errorf("accounts.order lists %q twice", ref.ID)
		}
		seen[ref.ID] = true
	}
	if c.Dashboard.Enabled {
		if err := validateListen("dashboard.listen", c.Dashboard.Listen); err != nil {
			return err
		}
	}
	if (c.Dashboard.Username == "") != (c.Dashboard.PasswordHash == "") {
		return errors.New("dashboard.username and dashboard.password_hash must be set together")
	}
	if err := resolver.Validate(c.DNS.Servers); err != nil {
		return fmt.Errorf("dns.servers: %w", err)
	}
	if err := ValidateRelay(c.Network.APIRelay); err != nil {
		return fmt.Errorf("network.api_relay: %w", err)
	}
	if s := c.Network.WarpSNI; s != "" && !evasion.ValidSNI(s) {
		return fmt.Errorf("network.warp_sni: %q is not a host name such as chatgpt.com (letters, digits, dots and hyphens; no scheme, port or space)", s)
	}
	switch c.Network.WarpPath {
	case "", WarpPathAuto, WarpPathDirect, WarpPathMozilla:
	default:
		return fmt.Errorf("network.warp_path: %q is not auto, direct, or mozilla", c.Network.WarpPath)
	}
	switch c.Network.APIRelayECH {
	case "", RelayECHOff, RelayECHOn, RelayECHRequire:
	default:
		return fmt.Errorf("network.api_relay_ech: %q is not off, on, or require", c.Network.APIRelayECH)
	}
	if _, _, err := ParseECHSource(c.Network.APIRelayECHConfig); err != nil {
		return fmt.Errorf("network.api_relay_ech_config: %w", err)
	}
	if !hellosplit.Valid(c.Network.HelloSplit) {
		return fmt.Errorf("network.hello_split: %q is not auto, off, sni, first-byte, or record", c.Network.HelloSplit)
	}
	if e := strings.TrimSpace(c.Network.Edge); e != "" {
		if p, err := netip.ParsePrefix(e); err != nil {
			if _, err := netip.ParseAddr(e); err != nil {
				return fmt.Errorf("network.edge: %q is not an IP or a range such as 192.0.2.0/24", c.Network.Edge)
			}
		} else if p.Bits() == 0 {
			return fmt.Errorf("network.edge: %q is every address of the internet, too wide for an edge: name an IP or a range such as 192.0.2.0/24", c.Network.Edge)
		}
	}
	if err := ValidateUpstreamProxy(c.Network, c.Proxy.Listen); err != nil {
		return fmt.Errorf("network.upstream_proxy: %w", err)
	}
	r := c.Routing
	if err := routing.ValidateRegion(r.Region); err != nil {
		return fmt.Errorf("routing.region: %w", err)
	}
	if err := routing.Validate(r.Direct); err != nil {
		return fmt.Errorf("routing.direct: %w", err)
	}
	if err := routing.Validate(r.Block); err != nil {
		return fmt.Errorf("routing.block: %w", err)
	}
	if err := routing.Validate(r.Warp); err != nil {
		return fmt.Errorf("routing.warp: %w", err)
	}
	for field, u := range map[string]string{"routing.geosite_url": r.GeoSiteURL, "routing.geoip_url": r.GeoIPURL} {
		if !strings.HasPrefix(strings.ToLower(u), "https://") {
			return fmt.Errorf("%s must be an https URL", field)
		}
	}
	if r.UpdateInterval.Duration() < time.Hour {
		return errors.New("routing.update_interval must be at least 1h")
	}
	switch c.SystemProxy.Mode {
	case SystemProxySet, SystemProxyClear, SystemProxyTun:
	default:
		return fmt.Errorf("system_proxy.mode %q is not supported; it must be %q, %q, or %q", c.SystemProxy.Mode, SystemProxySet, SystemProxyClear, SystemProxyTun)
	}
	if c.Tun.MTU != 0 && (c.Tun.MTU < MinTunMTU || c.Tun.MTU > MaxTunMTU) {
		return fmt.Errorf("tun.mtu must be 0 (automatic) or from %d to %d, not %d", MinTunMTU, MaxTunMTU, c.Tun.MTU)
	}
	if len(c.Tun.Programs) > MaxTunPrograms {
		return fmt.Errorf("tun.programs holds at most %d programs", MaxTunPrograms)
	}
	for _, p := range c.Tun.Programs {
		if p.Name == "" || len(p.Name) > 255 || strings.ContainsAny(p.Name, "/\\\x00") {
			return fmt.Errorf("tun.programs: %q is not a program's file name", p.Name)
		}
		if len(p.Path) > 4096 || strings.ContainsRune(p.Path, 0) {
			return fmt.Errorf("tun.programs: the path of %q is not a path", p.Name)
		}
	}
	return nil
}

func validateListen(field, addr string) error {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("%s %q must be host:port: %w", field, addr, err)
	}
	if port == "" || (host != "" && net.ParseIP(host) == nil && host != "localhost") {
		return fmt.Errorf("%s %q must be an IP address and port", field, addr)
	}
	return nil
}

// DataDirName is the folder next to the executable that holds all
// application data (config, accounts, state) when the core runs on its own:
// moving the executable's folder moves the data with it. Not "data": the
// desktop app's build keeps Flutter's own files in a "data" folder beside
// the core.
const DataDirName = "user-data"

// The desktop app (app/lib/core/core_api.dart, CoreLocator.dataDirFor)
// keeps its data in DataDirName beside it on Windows (the installer puts it
// in a folder of the user's own, so that is writable); on macOS and Linux
// in AppFolder in the user's data location, or, with a PortableMarker file
// beside it, in DataDirName beside it. The app keeps its core in CoreFolder
// beside its executable (Windows, Linux) or beside the executable itself
// (inside the macOS bundle). A core started from either place uses the
// app's data folder, so it sees the app's accounts and settings.
const (
	AppFolder      = "Arman VPN"
	PortableMarker = "portable"
	CoreFolder     = "core"
)

// appExecutables are the desktop app's executables: Windows, Linux, and
// macOS (inside Arman VPN.app/Contents/MacOS).
var appExecutables = []string{"arman-vpn.exe", "arman-vpn", "Arman VPN"}

// DefaultDataDir returns the data folder: DataDirName next to the running
// executable (symlinks resolved, so a linked binary still uses its real
// folder), or, beside the desktop app on macOS and Linux, the app's.
func DefaultDataDir() (string, error) {
	dir, err := executableDir()
	if err != nil {
		return "", err
	}
	data := defaultDataDirFor(dir, runtime.GOOS, os.Getenv, fileExists)
	MoveLegacyDataDir(data)
	return data, nil
}

// The app's data folder on macOS and Linux before 1.0.9, when the program
// was called Firefox VPN: beside the new one, by its new name.
var legacyDataFolders = map[string]string{AppFolder: "Firefox VPN Client", linuxDataFolder: "firefox-vpn-client"}

// MoveLegacyDataDir moves the app's data folder of a version before 1.0.9
// to dir, the app's data folder now, when the old one exists and the new
// one does not yet (the app does the same: app/lib/core/core_api.dart).
// Other folders (Windows' and a portable copy's user-data beside the app)
// keep their name.
func MoveLegacyDataDir(dir string) {
	old, ok := legacyDataFolders[filepath.Base(dir)]
	if !ok {
		return
	}
	legacy := filepath.Join(filepath.Dir(dir), old)
	if _, err := os.Lstat(dir); !errors.Is(err, fs.ErrNotExist) {
		return
	}
	if info, err := os.Lstat(legacy); err != nil || !info.IsDir() {
		return
	}
	_ = os.Rename(legacy, dir)
}

// ProgramDir is the program's folder: the desktop app's when this core
// belongs to it, else the running executable's; empty when unknown.
func ProgramDir() string {
	dir, err := executableDir()
	if err != nil {
		return ""
	}
	if app := appDir(dir, fileExists); app != "" {
		return app
	}
	return dir
}

// executableDir is the running executable's folder, symlinks resolved.
func executableDir() (string, error) {
	exe, err := os.Executable()
	if err != nil {
		return "", fmt.Errorf("locating the executable: %w", err)
	}
	if resolved, err := filepath.EvalSymlinks(exe); err == nil {
		exe = resolved
	}
	return filepath.Dir(exe), nil
}

func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

// appDir is the desktop app's folder when exeDir is that folder or its
// CoreFolder; "" when the core is on its own.
func appDir(exeDir string, exists func(string) bool) string {
	dirs := []string{exeDir}
	if filepath.Base(exeDir) == CoreFolder {
		dirs = append(dirs, filepath.Dir(exeDir))
	}
	for _, dir := range dirs {
		for _, name := range appExecutables {
			if exists(filepath.Join(dir, name)) {
				return dir
			}
		}
	}
	return ""
}

// defaultDataDirFor is DefaultDataDir without the file system and the
// environment, for tests.
func defaultDataDirFor(exeDir, goos string, getenv func(string) string, exists func(string) bool) string {
	app := appDir(exeDir, exists)
	if app == "" {
		return filepath.Join(exeDir, DataDirName)
	}
	if goos == "windows" || exists(filepath.Join(app, PortableMarker)) {
		return filepath.Join(app, DataDirName)
	}
	home := getenv("HOME")
	if home == "" {
		home = getenv("USERPROFILE")
	}
	switch goos {
	case "darwin":
		return filepath.Join(home, "Library", "Application Support", AppFolder)
	default:
		base := getenv("XDG_DATA_HOME")
		if base == "" {
			base = filepath.Join(home, ".local", "share")
		}
		return filepath.Join(base, linuxDataFolder)
	}
}

// linuxDataFolder is the app's data folder on Linux, in XDG_DATA_HOME.
const linuxDataFolder = "arman-vpn"

// CheckWritable verifies that dir can be created and written, so a
// read-only installation folder fails with a clear message at startup.
func CheckWritable(dir string) error {
	if err := securefile.EnsurePrivateDir(dir); err != nil {
		return fmt.Errorf("data folder %s is not writable: %w (move the program to a writable folder or pass -data-dir)", dir, err)
	}
	probe, err := os.CreateTemp(dir, ".write-test-*")
	if err != nil {
		return fmt.Errorf("data folder %s is not writable: %w (move the program to a writable folder or pass -data-dir)", dir, err)
	}
	name := probe.Name()
	_ = probe.Close()
	return os.Remove(name)
}

// Duration is a time.Duration written as a Go duration string ("10s").
type Duration time.Duration

func (d Duration) Duration() time.Duration { return time.Duration(d) }

func (d Duration) MarshalJSON() ([]byte, error) {
	return json.Marshal(time.Duration(d).String())
}

func (d *Duration) UnmarshalJSON(data []byte) error {
	var text string
	if err := json.Unmarshal(data, &text); err != nil {
		return fmt.Errorf("durations are strings such as \"10s\" or \"5m\"")
	}
	parsed, err := time.ParseDuration(strings.TrimSpace(text))
	if err != nil {
		return err
	}
	*d = Duration(parsed)
	return nil
}
