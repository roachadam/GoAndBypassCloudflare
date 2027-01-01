package goandbypasscloudflare

import (
	"bytes"
	"crypto/x509"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"runtime"
	"strings"
	"time"

	fhttp "github.com/bogdanfinn/fhttp"
	"github.com/roachadam/mimicry"
	"github.com/roachadam/mimicry/profile"
	"github.com/roachadam/mimicry/profiles"
	hclient "github.com/sardanioss/httpcloak/client"
)

// httpcloakDoer adapts httpcloak's browser-fingerprinted transport to the
// fhttp request/response surface used by the mirror and download paths.
type httpcloakDoer struct {
	client *hclient.Client
	plain  *http.Client
}

func newHTTPClientWithPreset(proxy string, timeout time.Duration, followRedirects bool, preset string, extra ...hclient.Option) (mirrorDoer, error) {
	if preset == "" {
		preset = "firefox-latest"
	}
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	opts := []hclient.Option{
		hclient.WithTimeout(timeout),
		hclient.WithTLSOnly(),
	}
	if !followRedirects {
		opts = append(opts, hclient.WithoutRedirects())
	}
	if proxy != "" {
		opts = append(opts, hclient.WithProxy(proxy))
	}
	opts = append(opts, extra...)
	transport := &http.Transport{}
	if proxy != "" {
		if pu, err := url.Parse(proxy); err == nil {
			transport.Proxy = http.ProxyURL(pu)
		}
	}
	plain := &http.Client{Transport: transport, Timeout: timeout}
	if !followRedirects {
		plain.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	}
	return &httpcloakDoer{client: hclient.NewClient(preset, opts...), plain: plain}, nil
}

func (d *httpcloakDoer) doPlainWithURL(req *fhttp.Request) (*fhttp.Response, string, error) {
	var body io.Reader
	if req.Body != nil {
		data, err := io.ReadAll(req.Body)
		if err != nil {
			return nil, "", err
		}
		req.Body.Close()
		body = bytes.NewReader(data)
	}
	hreq, err := http.NewRequestWithContext(req.Context(), req.Method, req.URL.String(), body)
	if err != nil {
		return nil, "", err
	}
	for key, values := range req.Header {
		for _, value := range values {
			hreq.Header.Add(key, value)
		}
	}
	resp, err := d.plain.Do(hreq)
	if err != nil {
		return nil, "", err
	}
	header := make(fhttp.Header, len(resp.Header))
	for key, values := range resp.Header {
		header[http.CanonicalHeaderKey(key)] = append([]string(nil), values...)
	}
	finalURL := req.URL.String()
	if resp.Request != nil && resp.Request.URL != nil {
		finalURL = resp.Request.URL.String()
	}
	return &fhttp.Response{
		Status:     resp.Status,
		StatusCode: resp.StatusCode,
		Proto:      resp.Proto,
		ProtoMajor: resp.ProtoMajor,
		ProtoMinor: resp.ProtoMinor,
		Header:     header,
		Body:       resp.Body,
		Request:    req,
	}, finalURL, nil
}

// finalURLDoer is implemented by transports that report the URL after redirects.
type finalURLDoer interface {
	doWithFinalURL(req *fhttp.Request) (*fhttp.Response, string, error)
}

func (d *httpcloakDoer) Do(req *fhttp.Request) (*fhttp.Response, error) {
	resp, _, err := d.doWithFinalURL(req)
	return resp, err
}

// doWithFinalURL performs the request and also returns the URL after redirects.
func (d *httpcloakDoer) doWithFinalURL(req *fhttp.Request) (*fhttp.Response, string, error) {
	if strings.EqualFold(req.URL.Scheme, "http") {
		return d.doPlainWithURL(req)
	}
	headers := make(map[string][]string, len(req.Header))
	for key, values := range req.Header {
		headers[key] = append([]string(nil), values...)
	}
	var body io.Reader
	if req.Body != nil {
		body = req.Body
	}
	hreq := &hclient.Request{
		Method:  req.Method,
		URL:     req.URL.String(),
		Headers: headers,
		Body:    body,
	}
	resp, err := d.client.Do(req.Context(), hreq)
	if err != nil {
		return nil, "", err
	}
	header := make(fhttp.Header, len(resp.Headers))
	for key, values := range resp.Headers {
		canonical := http.CanonicalHeaderKey(key)
		header[canonical] = append(header[canonical], values...)
	}
	finalURL := resp.FinalURL
	if finalURL == "" {
		finalURL = req.URL.String()
	}
	return &fhttp.Response{
		Status:     fmt.Sprintf("%d %s", resp.StatusCode, http.StatusText(resp.StatusCode)),
		StatusCode: resp.StatusCode,
		Proto:      "HTTP/1.1",
		ProtoMajor: 1,
		ProtoMinor: 1,
		Header:     header,
		Body:       resp.Body,
		Request:    req,
	}, finalURL, nil
}

func (d *httpcloakDoer) Close() {
	if d.client != nil {
		d.client.Close()
	}
	if d.plain != nil {
		if tr, ok := d.plain.Transport.(*http.Transport); ok {
			tr.CloseIdleConnections()
		}
	}
}

// mimicryDoer adapts mimicry's browser-fingerprinted transport to the fhttp
// request/response surface used by the mirror, download and fast-path code.
// It uses a Transport without a cookie jar: the repo passes cookies explicitly,
// so mimicry only fills browser defaults and header order around them.
type mimicryDoer struct {
	transport *mimicry.Transport
	client    *http.Client
}

type mimicryOption func(*mimicry.Config)

func withMimicryRootCAs(pool *x509.CertPool) mimicryOption {
	return func(cfg *mimicry.Config) { cfg.RootCAs = pool }
}

func newMimicryHTTPClient(proxy string, timeout time.Duration, followRedirects bool, preset string, extra ...mimicryOption) (mirrorDoer, error) {
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	prof, err := mimicryProfileForPreset(preset)
	if err != nil {
		return nil, err
	}
	cfg := mimicry.Config{Profile: prof}
	if proxy != "" {
		cfg.Proxy = func(*http.Request) (*url.URL, error) { return url.Parse(proxy) }
	}
	for _, opt := range extra {
		opt(&cfg)
	}
	transport, err := mimicry.NewTransport(cfg)
	if err != nil {
		return nil, err
	}
	client := &http.Client{
		Transport: transport,
		Timeout:   timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			if !followRedirects {
				return http.ErrUseLastResponse
			}
			return nil
		},
	}
	return &mimicryDoer{transport: transport, client: client}, nil
}

func (d *mimicryDoer) Do(req *fhttp.Request) (*fhttp.Response, error) {
	resp, _, err := d.doWithFinalURL(req)
	return resp, err
}

// doWithFinalURL performs the request and also returns the URL after redirects.
func (d *mimicryDoer) doWithFinalURL(req *fhttp.Request) (*fhttp.Response, string, error) {
	var body io.Reader
	if req.Body != nil {
		data, err := io.ReadAll(req.Body)
		if err != nil {
			return nil, "", err
		}
		req.Body.Close()
		body = bytes.NewReader(data)
	}
	hreq, err := http.NewRequestWithContext(req.Context(), req.Method, req.URL.String(), body)
	if err != nil {
		return nil, "", err
	}
	for key, values := range req.Header {
		hreq.Header[key] = append([]string(nil), values...)
	}
	if hreq.Method != http.MethodGet && hreq.Method != http.MethodHead {
		// A browser only navigates with GET/HEAD; mirror API methods (POST,
		// PUT, DELETE, ...) are made as a page's fetch() call.
		hreq = mimicry.As(hreq, mimicry.Fetch)
	}
	resp, err := d.client.Do(hreq)
	if err != nil {
		return nil, "", err
	}
	header := make(fhttp.Header, len(resp.Header))
	for key, values := range resp.Header {
		header[http.CanonicalHeaderKey(key)] = append([]string(nil), values...)
	}
	finalURL := req.URL.String()
	if resp.Request != nil && resp.Request.URL != nil {
		finalURL = resp.Request.URL.String()
	}
	return &fhttp.Response{
		Status:     resp.Status,
		StatusCode: resp.StatusCode,
		Proto:      resp.Proto,
		ProtoMajor: resp.ProtoMajor,
		ProtoMinor: resp.ProtoMinor,
		Header:     header,
		Body:       resp.Body,
		Request:    req,
	}, finalURL, nil
}

func (d *mimicryDoer) Close() {
	if d.transport != nil {
		d.transport.CloseIdleConnections()
	}
}

// httpClientKind normalizes CF_HTTP_CLIENT.
func httpClientKind(cfg Config) string {
	kind := strings.ToLower(strings.TrimSpace(cfg.HTTPClient))
	if kind == "" {
		return "httpcloak"
	}
	return kind
}

// newHTTPClientForConfig builds the configured browser-fingerprinted transport.
func newHTTPClientForConfig(cfg Config, proxy string, timeout time.Duration, followRedirects bool, preset string) (mirrorDoer, error) {
	switch kind := httpClientKind(cfg); kind {
	case "httpcloak":
		return newHTTPClientWithPreset(proxy, timeout, followRedirects, preset)
	case "mimicry":
		return newMimicryHTTPClient(proxy, timeout, followRedirects, preset)
	default:
		return nil, fmt.Errorf("unsupported CF_HTTP_CLIENT %q: use httpcloak or mimicry", cfg.HTTPClient)
	}
}

// validateHTTPClientConfig checks the CF_HTTP_CLIENT choice and, for mimicry,
// the profile mapping once at startup so bad CF_TLS_PROFILE values fail fast
// instead of silently falling back.
func validateHTTPClientConfig(cfg Config) error {
	switch kind := httpClientKind(cfg); kind {
	case "httpcloak":
		return nil
	case "mimicry":
		_, err := mimicryProfileForPreset(tlsPresetForConfig(cfg))
		return err
	default:
		return fmt.Errorf("unsupported CF_HTTP_CLIENT %q: use httpcloak or mimicry", cfg.HTTPClient)
	}
}

// hostMimicryPlatform maps the host OS to a mimicry profile platform.
func hostMimicryPlatform() string {
	switch runtime.GOOS {
	case "windows":
		return "windows"
	case "darwin":
		return "macos"
	default:
		return "linux"
	}
}

// mimicryProfileForPreset accepts either a mimicry profile name directly
// (profiles.ByName) or an httpcloak preset name. The latest aliases map to
// mimicry's newest profile for the host OS (Linux in Docker) or the named
// platform; version-pinned httpcloak names map only to an exact mimicry
// profile and error otherwise.
func mimicryProfileForPreset(preset string) (profile.Profile, error) {
	name := strings.ToLower(strings.TrimSpace(preset))
	if name == "" {
		name = "firefox-latest"
	}
	if prof, err := profiles.ByName(name); err == nil {
		return prof, nil
	}
	parts := strings.Split(name, "-")
	if len(parts) < 2 || len(parts) > 3 || (parts[0] != "firefox" && parts[0] != "chrome") {
		return profile.Profile{}, fmt.Errorf("TLS profile %q is not supported by mimicry: use a mimicry profile name (for example firefox-162-linux) or firefox-latest/chrome-latest with an optional -windows/-linux/-macos suffix", preset)
	}
	family := parts[0]
	version := parts[1]
	platform := hostMimicryPlatform()
	if len(parts) == 3 {
		switch parts[2] {
		case "windows", "linux", "macos":
			platform = parts[2]
		default:
			return profile.Profile{}, fmt.Errorf("TLS profile %q has platform %q, which mimicry does not have for %s: use -windows, -linux or -macos", preset, parts[2], family)
		}
	}
	if version == "latest" {
		switch family + "-" + platform {
		case "firefox-linux":
			return profiles.FirefoxLinux(), nil
		case "firefox-macos":
			return profiles.FirefoxMacOS(), nil
		case "firefox-windows":
			return profiles.FirefoxWindows(), nil
		case "chrome-linux":
			return profiles.ChromeLinux(), nil
		case "chrome-macos":
			return profiles.ChromeMacOS(), nil
		case "chrome-windows":
			return profiles.ChromeWindows(), nil
		}
	}
	candidate := fmt.Sprintf("%s-%s-%s", family, version, platform)
	prof, err := profiles.ByName(candidate)
	if err != nil {
		return profile.Profile{}, fmt.Errorf("TLS profile %q has no matching mimicry profile %q: version-pinned httpcloak presets are not remapped silently; use a mimicry profile name directly or a -latest alias", preset, candidate)
	}
	return prof, nil
}

// presetIsChromium reports whether a preset or mimicry profile name belongs to
// the Chromium family (Chrome, Edge or Brave), which uses the Chrome header set.
func presetIsChromium(preset string) bool {
	name := strings.ToLower(strings.TrimSpace(preset))
	return strings.Contains(name, "chrome") || strings.Contains(name, "edge") || strings.Contains(name, "brave")
}

// tlsPresetForConfig selects a TLS fingerprint matching the active browser
// family. Camoufox is Firefox-based, so it uses httpcloak's Firefox profile.
func tlsPresetForConfig(cfg Config) string {
	if preset := strings.TrimSpace(cfg.TLSProfile); preset != "" {
		return preset
	}
	if _, kind, err := FindBrowser(cfg.BrowserPath); err == nil && kind == browserKindChromium {
		return "chrome-latest"
	}
	return "firefox-latest"
}
