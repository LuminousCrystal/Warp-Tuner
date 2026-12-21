package main

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	utls "github.com/refraction-networking/utls"
)

const (
	DefaultBaseURL        = "https://api.cloudflareclient.com/v0a"
	DefaultMTU            = 1280
	DefaultEndpoint       = "engage.cloudflareclient.com:2408"
	DefaultClientVersion  = "6.25"
	DefaultRequestTimeout = 15 * time.Second
)

var DefaultDNS = []string{"1.1.1.1", "1.0.0.1"}

var (
	ErrConfigExists = errors.New("output config already exists (use --force to overwrite)")
	ErrBadResponse  = errors.New("unexpected API response")
)

type KeyPair struct {
	PrivateKey string `json:"private_key"`
	PublicKey  string `json:"public_key"`
}

type InterfaceConfig struct {
	Addresses  []string `json:"addresses"`
	DNS        []string `json:"dns"`
	MTU        int      `json:"mtu"`
	PrivateKey string   `json:"private_key"`
}

type PeerConfig struct {
	PublicKey  string `json:"public_key"`
	Endpoint   string `json:"endpoint"`
	AllowedIPs string `json:"allowed_ips"`
}

type Account struct {
	ID          string          `json:"id"`
	AccessToken string          `json:"access_token"`
	LicenseKey  string          `json:"license_key"`
	Type        string          `json:"type,omitempty"`
	Keys        KeyPair         `json:"keys"`
	Interface   InterfaceConfig `json:"interface"`
	Peer        PeerConfig      `json:"peer"`
	UpdatedAt   time.Time       `json:"updated_at"`
}

type Client struct {
	BaseURL       string
	HTTPClient    *http.Client
	ClientVersion string
	UseUTLS       bool
	UTLSProfile   utls.ClientHelloID
}

type GenerateOptions struct {
	OutputPath string
	Endpoint   string
	DNS        []string
	MTU        int
	StripIPv6  bool
	Force      bool
}

type apiRegResponse struct {
	ID      string `json:"id"`
	Account struct {
		License string `json:"license"`
		Type    string `json:"account_type"`
	} `json:"account"`
	Token  string `json:"token"`
	Config struct {
		Peers []struct {
			PublicKey string `json:"public_key"`
			Endpoint  string `json:"endpoint"`
		} `json:"peers"`
		Interface struct {
			Addresses struct {
				V4 string `json:"v4"`
				V6 string `json:"v6"`
			} `json:"addresses"`
		} `json:"interface"`
	} `json:"config"`
}

func GenerateKeyPair() (KeyPair, error) {
	curve := ecdh.X25519()
	priv, err := curve.GenerateKey(rand.Reader)
	if err != nil {
		return KeyPair{}, fmt.Errorf("failed generating X25519 key: %w", err)
	}
	pub := priv.PublicKey()
	return KeyPair{
		PrivateKey: base64.StdEncoding.EncodeToString(priv.Bytes()),
		PublicKey:  base64.StdEncoding.EncodeToString(pub.Bytes()),
	}, nil
}

func NewClient(baseURL string, httpClient *http.Client) *Client {
	trimmed := strings.TrimRight(strings.TrimSpace(baseURL), "/")
	if trimmed == "" {
		trimmed = DefaultBaseURL
	}
	client := httpClient
	if client == nil {
		tr := &http.Transport{
			Proxy:             http.ProxyFromEnvironment,
			ForceAttemptHTTP2: false,
			TLSNextProto:      make(map[string]func(string, *tls.Conn) http.RoundTripper),
			DialTLSContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				host, _, err := net.SplitHostPort(addr)
				if err != nil {
					host = addr
				}
				var d net.Dialer
				rawConn, err := d.DialContext(ctx, network, addr)
				if err != nil {
					return nil, err
				}
				uConn := utls.UClient(rawConn, &utls.Config{
					ServerName:         host,
					InsecureSkipVerify: false,
				}, utls.HelloChrome_Auto)
				if err := uConn.BuildHandshakeState(); err != nil {
					_ = rawConn.Close()
					return nil, err
				}
				for _, ext := range uConn.Extensions {
					if alpn, ok := ext.(*utls.ALPNExtension); ok {
						alpn.AlpnProtocols = []string{"http/1.1"}
					}
				}
				if err := uConn.HandshakeContext(ctx); err != nil {
					_ = rawConn.Close()
					return nil, err
				}
				return uConn, nil
			},
		}
		client = &http.Client{
			Timeout:   DefaultRequestTimeout,
			Transport: tr,
		}
	}
	return &Client{
		BaseURL:       trimmed,
		HTTPClient:    client,
		ClientVersion: DefaultClientVersion,
		UseUTLS:       true,
		UTLSProfile:   utls.HelloChrome_Auto,
	}
}

func (c *Client) baseHeaders(req *http.Request, token string) {
	ver := c.ClientVersion
	if ver == "" {
		ver = DefaultClientVersion
	}
	req.Header.Set("Content-Type", "application/json; charset=UTF-8")
	req.Header.Set("User-Agent", "okhttp/3.12.1")
	req.Header.Set("CF-Client-Version", "a-6-"+ver)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
}

func (c *Client) Register(ctx context.Context) (*Account, error) {
	keys, err := GenerateKeyPair()
	if err != nil {
		return nil, err
	}

	payload := map[string]any{
		"key":    keys.PublicKey,
		"tos":    time.Now().UTC().Format(time.RFC3339Nano),
		"type":   "Android",
		"locale": "en-US",
	}
	bodyBytes, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.BaseURL+"/reg", bytes.NewReader(bodyBytes))
	if err != nil {
		return nil, err
	}
	c.baseHeaders(req, "")

	resp, err := c.HTTPClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("register request failed: %w", err)
	}
	defer resp.Body.Close()

	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, fmt.Errorf("failed reading register response: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("%w: register returned HTTP %d", ErrBadResponse, resp.StatusCode)
	}

	var parsed apiRegResponse
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return nil, fmt.Errorf("failed decoding register JSON: %w", err)
	}
	if parsed.ID == "" || parsed.Token == "" {
		return nil, fmt.Errorf("%w: register response missing id or token", ErrBadResponse)
	}

	return accountFromAPIResponse(parsed, keys, nil), nil
}

func (c *Client) Refresh(ctx context.Context, current *Account) (*Account, error) {
	if current == nil || current.ID == "" || current.AccessToken == "" {
		return nil, errors.New("account missing id or access token for refresh")
	}

	url := fmt.Sprintf("%s/reg/%s", c.BaseURL, current.ID)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	c.baseHeaders(req, current.AccessToken)

	resp, err := c.HTTPClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("refresh request failed: %w", err)
	}
	defer resp.Body.Close()

	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, fmt.Errorf("failed reading refresh response: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("%w: refresh returned HTTP %d", ErrBadResponse, resp.StatusCode)
	}

	var parsed apiRegResponse
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return nil, fmt.Errorf("failed decoding refresh JSON: %w", err)
	}
	if parsed.ID == "" {
		parsed.ID = current.ID
	}
	if parsed.Token == "" {
		parsed.Token = current.AccessToken
	}

	keys := current.Keys
	if keys.PrivateKey == "" || keys.PublicKey == "" {
		keys = KeyPair{PrivateKey: current.Interface.PrivateKey}
	}
	return accountFromAPIResponse(parsed, keys, current), nil
}

func (c *Client) UpdateLicense(ctx context.Context, current *Account, licenseKey string) (*Account, error) {
	if current == nil || current.ID == "" || current.AccessToken == "" {
		return nil, errors.New("account missing id or access token for license update")
	}
	trimmedKey := strings.TrimSpace(licenseKey)
	if trimmedKey == "" {
		return nil, errors.New("license key must not be empty")
	}

	bodyBytes, err := json.Marshal(map[string]string{"license": trimmedKey})
	if err != nil {
		return nil, err
	}

	url := fmt.Sprintf("%s/reg/%s/account", c.BaseURL, current.ID)
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, url, bytes.NewReader(bodyBytes))
	if err != nil {
		return nil, err
	}
	c.baseHeaders(req, current.AccessToken)

	resp, err := c.HTTPClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("license update request failed: %w", err)
	}
	defer resp.Body.Close()

	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("%w: license update returned HTTP %d", ErrBadResponse, resp.StatusCode)
	}

	return c.Refresh(ctx, current)
}

func accountFromAPIResponse(parsed apiRegResponse, keys KeyPair, prev *Account) *Account {
	addrs := make([]string, 0, 2)
	if v4 := strings.TrimSpace(parsed.Config.Interface.Addresses.V4); v4 != "" {
		addrs = append(addrs, v4+"/32")
	}
	if v6 := strings.TrimSpace(parsed.Config.Interface.Addresses.V6); v6 != "" {
		addrs = append(addrs, v6+"/128")
	}
	if len(addrs) == 0 && prev != nil {
		addrs = append(addrs, prev.Interface.Addresses...)
	}

	peerPub := ""
	endpoint := DefaultEndpoint
	if len(parsed.Config.Peers) > 0 {
		peerPub = strings.TrimSpace(parsed.Config.Peers[0].PublicKey)
		if ep := strings.TrimSpace(parsed.Config.Peers[0].Endpoint); ep != "" {
			endpoint = ep
		}
	}
	if peerPub == "" && prev != nil {
		peerPub = prev.Peer.PublicKey
	}
	if endpoint == DefaultEndpoint && prev != nil && prev.Peer.Endpoint != "" {
		endpoint = prev.Peer.Endpoint
	}

	dns := append([]string(nil), DefaultDNS...)
	if prev != nil && len(prev.Interface.DNS) > 0 {
		dns = append([]string(nil), prev.Interface.DNS...)
	}

	mtu := DefaultMTU
	if prev != nil && prev.Interface.MTU > 0 {
		mtu = prev.Interface.MTU
	}

	lic := strings.TrimSpace(parsed.Account.License)
	if lic == "" && prev != nil {
		lic = prev.LicenseKey
	}

	acctType := strings.TrimSpace(parsed.Account.Type)
	if acctType == "" && prev != nil {
		acctType = prev.Type
	}

	return &Account{
		ID:          parsed.ID,
		AccessToken: parsed.Token,
		LicenseKey:  lic,
		Type:        acctType,
		Keys:        keys,
		Interface: InterfaceConfig{
			Addresses:  addrs,
			DNS:        dns,
			MTU:        mtu,
			PrivateKey: keys.PrivateKey,
		},
		Peer: PeerConfig{
			PublicKey:  peerPub,
			Endpoint:   endpoint,
			AllowedIPs: "0.0.0.0/0, ::/0",
		},
		UpdatedAt: time.Now().UTC(),
	}
}

func SaveAccountAtomic(path string, acct *Account) error {
	if acct == nil {
		return errors.New("cannot save nil account")
	}
	data, err := json.MarshalIndent(acct, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	return WriteFileAtomic(path, data, 0o600)
}

func LoadAccount(path string) (*Account, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var acct Account
	if err := json.Unmarshal(raw, &acct); err != nil {
		return nil, err
	}
	if acct.Interface.PrivateKey == "" {
		acct.Interface.PrivateKey = acct.Keys.PrivateKey
	}
	return &acct, nil
}

func RenderWireGuardConfig(acct *Account, endpoint string, dns []string, mtu int, stripIPv6 bool) (string, error) {
	if acct == nil {
		return "", errors.New("account is required")
	}
	privKey := acct.Interface.PrivateKey
	if privKey == "" {
		privKey = acct.Keys.PrivateKey
	}
	if strings.TrimSpace(privKey) == "" || strings.TrimSpace(acct.Peer.PublicKey) == "" {
		return "", errors.New("account missing PrivateKey or Peer PublicKey")
	}

	if mtu <= 0 {
		mtu = acct.Interface.MTU
		if mtu <= 0 {
			mtu = DefaultMTU
		}
	}

	ep := strings.TrimSpace(endpoint)
	if ep == "" {
		ep = strings.TrimSpace(acct.Peer.Endpoint)
	}
	if ep == "" {
		ep = DefaultEndpoint
	}

	dnsList := dns
	if len(dnsList) == 0 {
		dnsList = acct.Interface.DNS
	}
	if len(dnsList) == 0 {
		dnsList = DefaultDNS
	}

	var addrs []string
	for _, a := range acct.Interface.Addresses {
		a = strings.TrimSpace(a)
		if a == "" {
			continue
		}
		if stripIPv6 && strings.Contains(a, ":") {
			continue
		}
		addrs = append(addrs, a)
	}

	var cleanDNS []string
	for _, d := range dnsList {
		d = strings.TrimSpace(d)
		if d == "" {
			continue
		}
		if stripIPv6 && strings.Contains(d, ":") {
			continue
		}
		cleanDNS = append(cleanDNS, d)
	}

	allowedIPs := "0.0.0.0/0, ::/0"
	if stripIPv6 {
		allowedIPs = "0.0.0.0/0"
	}

	var b strings.Builder
	b.WriteString("[Interface]\n")
	b.WriteString("PrivateKey = " + strings.TrimSpace(privKey) + "\n")
	if len(addrs) > 0 {
		b.WriteString("Address = " + strings.Join(addrs, ", ") + "\n")
	}
	if len(cleanDNS) > 0 {
		b.WriteString("DNS = " + strings.Join(cleanDNS, ", ") + "\n")
	}
	b.WriteString(fmt.Sprintf("MTU = %d\n\n", mtu))
	b.WriteString("[Peer]\n")
	b.WriteString("PublicKey = " + strings.TrimSpace(acct.Peer.PublicKey) + "\n")
	b.WriteString("AllowedIPs = " + allowedIPs + "\n")
	b.WriteString("Endpoint = " + ep + "\n")
	return b.String(), nil
}

func GenerateConfigFile(acct *Account, opts GenerateOptions) (string, error) {
	if strings.TrimSpace(opts.OutputPath) == "" {
		return "", errors.New("output config path is required")
	}
	if !opts.Force {
		if _, err := os.Stat(opts.OutputPath); err == nil {
			return "", ErrConfigExists
		}
	}
	content, err := RenderWireGuardConfig(acct, opts.Endpoint, opts.DNS, opts.MTU, opts.StripIPv6)
	if err != nil {
		return "", err
	}
	if err := WriteFileAtomic(opts.OutputPath, []byte(content), 0o600); err != nil {
		return "", err
	}
	return opts.OutputPath, nil
}

func WriteFileAtomic(targetPath string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(targetPath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}

	tmp, err := os.CreateTemp(dir, ".wtune-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := func() {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
	}

	if err := tmp.Chmod(perm); err != nil {
		cleanup()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		cleanup()
		return err
	}
	if err := tmp.Sync(); err != nil {
		cleanup()
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	if err := os.Rename(tmpName, targetPath); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	return nil
}

func RedactSecrets(msg string, secrets ...string) string {
	out := msg
	for _, s := range secrets {
		s = strings.TrimSpace(s)
		if len(s) >= 8 {
			out = strings.ReplaceAll(out, s, "[REDACTED]")
		}
	}
	return out
}
