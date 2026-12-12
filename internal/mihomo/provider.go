// SPDX-License-Identifier: GPL-3.0-or-later

package mihomo

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const maxRuleProviderBytes = 16 * 1024 * 1024

// RuleProviderSpec matches Mihomo's rule-providers schema.
type RuleProviderSpec struct {
	Type        string `json:"type"`                       // "file" or "http"
	Behavior    string `json:"behavior"`                   // "domain", "ipcidr", "classical"
	Format      string `json:"format,omitempty"`           // "yaml" (default) or "text"
	Path        string `json:"path,omitempty"`
	URL         string `json:"url,omitempty"`
	IntervalSec int    `json:"interval,omitempty"`
}

type compiledProvider struct {
	behavior  string
	domains   *DomainMatcher
	cidrs     *CIDRSet
	classical []matcher // classical rules without targets
}

func (cp *compiledProvider) Match(meta Metadata) bool {
	if cp == nil {
		return false
	}
	switch cp.behavior {
	case "domain":
		return cp.domains.MatchNormalized(meta.Domain)
	case "ipcidr":
		return cp.cidrs.Contains(meta.DstIP)
	case "classical":
		for _, r := range cp.classical {
			if r.Match(meta) {
				return true
			}
		}
		return false
	default:
		return false
	}
}

// RuleProvider holds an atomically swappable compiled Mihomo rule-set.
type RuleProvider struct {
	name string
	spec RuleProviderSpec
	geo  *GeoDB
	snap atomic.Pointer[compiledProvider]
}

func (p *RuleProvider) Match(meta Metadata) bool {
	return p.snap.Load().Match(meta)
}

func (p *RuleProvider) loadBytes(raw []byte) error {
	lines, err := extractProviderPayload(raw, p.spec.Format)
	if err != nil {
		return fmt.Errorf("rule-provider %q parse: %w", p.name, err)
	}
	cp := &compiledProvider{behavior: p.spec.Behavior}
	switch p.spec.Behavior {
	case "domain":
		cp.domains = NewDomainMatcher()
		for _, ln := range lines {
			if err := cp.domains.AddMihomoDomainPattern(ln); err != nil {
				return fmt.Errorf("rule-provider %q domain %q: %w", p.name, ln, err)
			}
		}
	case "ipcidr":
		cp.cidrs = &CIDRSet{}
		for _, ln := range lines {
			if err := cp.cidrs.AddString(ln); err != nil {
				return fmt.Errorf("rule-provider %q cidr %q: %w", p.name, ln, err)
			}
		}
		cp.cidrs.Finalize()
	case "classical":
		for _, ln := range lines {
			s := strings.TrimSpace(ln)
			if s == "" || strings.HasPrefix(s, "#") {
				continue
			}
			m, err := parseMatcherOnly(s, p.geo, nil)
			if err != nil {
				return fmt.Errorf("rule-provider %q classical rule %q: %w", p.name, ln, err)
			}
			cp.classical = append(cp.classical, m)
		}
	default:
		return fmt.Errorf("rule-provider %q unsupported behavior %q", p.name, p.spec.Behavior)
	}
	p.snap.Store(cp)
	return nil
}

func extractProviderPayload(raw []byte, format string) ([]string, error) {
	f := strings.ToLower(strings.TrimSpace(format))
	if f == "" {
		f = "yaml"
	}
	if f == "text" {
		return parsePlainLines(raw), nil
	}
	if f != "yaml" {
		return nil, fmt.Errorf("unsupported rule-provider format %q (expected yaml or text)", format)
	}
	if items := parseProviderPayloadYAML(raw); len(items) > 0 {
		return items, nil
	}
	return parsePlainLines(raw), nil
}

func parsePlainLines(raw []byte) []string {
	var out []string
	sc := bufio.NewScanner(bytes.NewReader(raw))
	for sc.Scan() {
		ln := strings.TrimSpace(sc.Text())
		if ln == "" || strings.HasPrefix(ln, "#") {
			continue
		}
		ln = strings.Trim(ln, `"'`)
		if ln != "" {
			out = append(out, ln)
		}
	}
	return out
}

// ProviderHost manages all compiled rule-providers and optional HTTP refreshes.
type ProviderHost struct {
	mu        sync.RWMutex
	providers map[string]*RuleProvider
	client    *http.Client
}

func NewProviderHost() *ProviderHost {
	return &ProviderHost{
		providers: make(map[string]*RuleProvider),
		client:    &http.Client{Timeout: 15 * time.Second},
	}
}

func (h *ProviderHost) Register(name string, spec RuleProviderSpec, geo *GeoDB) error {
	name = strings.TrimSpace(name)
	if name == "" {
		return fmt.Errorf("mihomo: empty rule-provider name")
	}
	spec.Type = strings.ToLower(strings.TrimSpace(spec.Type))
	spec.Behavior = strings.ToLower(strings.TrimSpace(spec.Behavior))
	spec.Format = strings.ToLower(strings.TrimSpace(spec.Format))
	if spec.Format == "" {
		spec.Format = "yaml"
	}
	if spec.Behavior != "domain" && spec.Behavior != "ipcidr" && spec.Behavior != "classical" {
		return fmt.Errorf("rule-provider %q: invalid behavior %q", name, spec.Behavior)
	}
	if spec.Type != "file" && spec.Type != "http" {
		return fmt.Errorf("rule-provider %q: invalid type %q (must be file or http)", name, spec.Type)
	}
	rp := &RuleProvider{name: name, spec: spec, geo: geo}

	switch spec.Type {
	case "file":
		if strings.TrimSpace(spec.Path) == "" {
			return fmt.Errorf("rule-provider %q: file path required", name)
		}
		raw, err := os.ReadFile(spec.Path)
		if err != nil {
			return fmt.Errorf("rule-provider %q read %s: %w", name, spec.Path, err)
		}
		if err := rp.loadBytes(raw); err != nil {
			return err
		}
	case "http":
		if !strings.HasPrefix(spec.URL, "http://") && !strings.HasPrefix(spec.URL, "https://") {
			return fmt.Errorf("rule-provider %q: http/https url required", name)
		}
		if spec.Path != "" {
			if raw, err := os.ReadFile(spec.Path); err == nil {
				if err := rp.loadBytes(raw); err != nil {
					return err
				}
				break
			}
		}
		if err := h.fetchHTTP(context.Background(), rp); err != nil {
			return err
		}
	}

	h.mu.Lock()
	h.providers[name] = rp
	h.mu.Unlock()
	return nil
}

func (h *ProviderHost) fetchHTTP(ctx context.Context, rp *RuleProvider) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rp.spec.URL, nil)
	if err != nil {
		return fmt.Errorf("rule-provider %q request: %w", rp.name, err)
	}
	resp, err := h.client.Do(req)
	if err != nil {
		return fmt.Errorf("rule-provider %q fetch %s: %w", rp.name, rp.spec.URL, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("rule-provider %q fetch status %d", rp.name, resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxRuleProviderBytes+1))
	if err != nil {
		return fmt.Errorf("rule-provider %q read body: %w", rp.name, err)
	}
	if len(raw) > maxRuleProviderBytes {
		return fmt.Errorf("rule-provider %q exceeds max size %d bytes", rp.name, maxRuleProviderBytes)
	}
	if err := rp.loadBytes(raw); err != nil {
		return err
	}
	if rp.spec.Path != "" {
		if dir := filepath.Dir(rp.spec.Path); dir != "" && dir != "." {
			_ = os.MkdirAll(dir, 0o755)
		}
		tmp := rp.spec.Path + ".tmp"
		if err := os.WriteFile(tmp, raw, 0o600); err == nil {
			_ = os.Rename(tmp, rp.spec.Path)
		}
	}
	return nil
}

func (h *ProviderHost) Get(name string) (*RuleProvider, bool) {
	h.mu.RLock()
	p, ok := h.providers[name]
	h.mu.RUnlock()
	return p, ok
}

// StartRefreshLoop periodically refreshes HTTP rule-providers with IntervalSec > 0.
func (h *ProviderHost) StartRefreshLoop(ctx context.Context) {
	h.mu.RLock()
	var httpProviders []*RuleProvider
	for _, rp := range h.providers {
		if rp.spec.Type == "http" && rp.spec.IntervalSec > 0 {
			httpProviders = append(httpProviders, rp)
		}
	}
	h.mu.RUnlock()
	for _, rp := range httpProviders {
		interval := time.Duration(rp.spec.IntervalSec) * time.Second
		if interval < 60*time.Second {
			interval = 60 * time.Second
		}
		go func(p *RuleProvider, d time.Duration) {
			tk := time.NewTicker(d)
			defer tk.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-tk.C:
					rctx, cancel := context.WithTimeout(ctx, 20*time.Second)
					_ = h.fetchHTTP(rctx, p)
					cancel()
				}
			}
		}(rp, interval)
	}
}
