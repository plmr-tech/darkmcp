package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/html"
	"golang.org/x/net/proxy"
)

const (
	userAgent    = "Mozilla/5.0 (Windows NT 10.0; rv:128.0) Gecko/20100101 Firefox/128.0"
	maxBodyBytes = 4 << 20
)

type engine struct {
	Name string
	URL  string
}

var engines = []engine{
	{"Ahmia", "http://juhanurmihxlp77nkq76byazcldy2hlmovfu2epvl5ankdibsot4csyd.onion/search/?q=%s"},
	{"OnionLand", "http://3bbad7fauom4d6sgppalyqddsqbf5u5p56b5k5uk2zxsy3d6ey2jobad.onion/search?q=%s"},
	{"Amnesia", "http://amnesia7u5odx5xbwtpnqk3edybgud5bmiagu75bnqx2crntw5kry7ad.onion/search?query=%s"},
	{"Excavator", "http://2fd6cemt4gmccflhm6imvdfvli3nf7zn6rfrwpsy7uhxrgbypvwf5fad.onion/search?query=%s"},
	{"Onionway", "http://oniwayzz74cv2puhsgx4dpjwieww4wdphsydqvf5q7eyz4myjvyw26ad.onion/search.php?s=%s"},
	{"Tor66", "http://tor66sewebgixwhcqfnp5inzp5x5uohhdy3kvtnyfxc2e5mxiuh34iid.onion/search?q=%s"},
	{"OSS", "http://3fzh7yuupdfyjhwt3ugzqqof6ulbcl27ecev33knxe3u7goi3vfn2qqd.onion/oss/index.php?search=%s"},
	{"Torgol", "http://torgolnpeouim56dykfob6jh5r2ps2j73enc42s2um4ufob3ny4fcdyd.onion/?q=%s"},
	{"DuckDuckGo", "https://duckduckgogg42xjoc72x3sjasowoarfbgcmvfimaftt6twagswzczad.onion/?q=%s&ia=web"},
	{"Ahmia-clearnet", "https://ahmia.fi/search/?q=%s"},
}

func torClient(timeout time.Duration) *http.Client {
	d, _ := proxy.SOCKS5("tcp", socksAddr, nil, &net.Dialer{Timeout: 30 * time.Second})
	return &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			DialContext: d.(proxy.ContextDialer).DialContext,
			TLSClientConfig: &tls.Config{
				InsecureSkipVerify: true,
				VerifyConnection:   verifyUnlessOnion,
			},
		},
	}
}

// An onion address already authenticates the server, and onion sites
// usually serve self-signed certificates, so only clearnet hosts are verified.
func verifyUnlessOnion(cs tls.ConnectionState) error {
	if strings.HasSuffix(cs.ServerName, ".onion") {
		return nil
	}
	opts := x509.VerifyOptions{DNSName: cs.ServerName, Intermediates: x509.NewCertPool()}
	for _, c := range cs.PeerCertificates[1:] {
		opts.Intermediates.AddCert(c)
	}
	_, err := cs.PeerCertificates[0].Verify(opts)
	return err
}

func get(ctx context.Context, c *http.Client, u string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", userAgent)
	resp, err := c.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return io.ReadAll(io.LimitReader(resp.Body, maxBodyBytes))
}

func checkTor(ctx context.Context) (bool, string, error) {
	body, err := get(ctx, torClient(45*time.Second), "https://check.torproject.org/api/ip")
	if err != nil {
		return false, "", err
	}
	var r struct {
		IsTor bool
		IP    string
	}
	if err := json.Unmarshal(body, &r); err != nil {
		return false, "", err
	}
	return r.IsTor, r.IP, nil
}

type engineStatus struct {
	Name    string
	Up      bool
	Latency time.Duration
	Err     string
}

func checkEngines(ctx context.Context) []engineStatus {
	c := torClient(45 * time.Second)
	out := make([]engineStatus, len(engines))
	var wg sync.WaitGroup
	for i, e := range engines {
		wg.Add(1)
		go func() {
			defer wg.Done()
			start := time.Now()
			_, err := get(ctx, c, fmt.Sprintf(e.URL, "test"))
			out[i] = engineStatus{Name: e.Name, Up: err == nil, Latency: time.Since(start)}
			if err != nil {
				out[i].Err = err.Error()
			}
		}()
	}
	wg.Wait()
	return out
}

type result struct {
	Title  string
	URL    string
	Engine string
}

func search(ctx context.Context, query string, limit int) []result {
	c := torClient(60 * time.Second)
	var (
		mu   sync.Mutex
		seen = map[string]bool{}
		out  []result
		wg   sync.WaitGroup
	)
	for _, e := range engines {
		wg.Add(1)
		go func() {
			defer wg.Done()
			body, err := get(ctx, c, fmt.Sprintf(e.URL, url.QueryEscape(query)))
			if err != nil {
				return
			}
			for _, l := range resultLinks(body, hostOf(e.URL)) {
				u := l.href
				if len([]rune(l.text)) < 4 || !isSafe(l.text+" "+u) {
					continue
				}
				mu.Lock()
				if !seen[u] {
					seen[u] = true
					out = append(out, result{Title: l.text, URL: u, Engine: e.Name})
				}
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	sort.SliceStable(out, func(i, j int) bool {
		return strings.Contains(out[i].URL, ".onion") && !strings.Contains(out[j].URL, ".onion")
	})
	if len(out) > limit {
		out = out[:limit]
	}
	return out
}

var (
	onionRe    = regexp.MustCompile(`https?://[a-z0-9.\-]+\.onion[^\s"'<>]*`)
	clearnetRe = regexp.MustCompile(`https?://[a-z0-9.\-]+\.[a-z]{2,}[^\s"'<>]*`)
)

func hostOf(u string) string {
	p, err := url.Parse(u)
	if err != nil {
		return ""
	}
	return p.Host
}

func resultURL(href, engineHost string) string {
	if p, err := url.Parse(href); err == nil {
		for _, k := range []string{"redirect_url", "url", "uddg"} {
			if v := p.Query().Get(k); v != "" {
				href = v
				break
			}
		}
	}
	for _, re := range []*regexp.Regexp{onionRe, clearnetRe} {
		if m := re.FindString(href); m != "" && hostOf(m) != engineHost {
			return strings.TrimRight(m, "/")
		}
	}
	return ""
}

type link struct{ href, text string }

// maxHostLinks separates results from navigation: a result links its host
// once or twice, while engines link their own sister sites on every row.
const maxHostLinks = 5

func resultLinks(body []byte, engineHost string) []link {
	var out []link
	count := map[string]int{}
	for _, l := range parseLinks(body) {
		if u := resultURL(l.href, engineHost); u != "" {
			out = append(out, link{href: u, text: l.text})
			count[hostOf(u)]++
		}
	}
	kept := out[:0]
	for _, l := range out {
		if count[hostOf(l.href)] <= maxHostLinks {
			kept = append(kept, l)
		}
	}
	return kept
}

func parseLinks(body []byte) []link {
	doc, err := html.Parse(strings.NewReader(string(body)))
	if err != nil {
		return nil
	}
	var out []link
	var walk func(*html.Node)
	walk = func(n *html.Node) {
		if n.Type == html.ElementNode && n.Data == "a" {
			for _, a := range n.Attr {
				if a.Key == "href" {
					out = append(out, link{href: a.Val, text: strings.Join(strings.Fields(nodeText(n)), " ")})
				}
			}
		}
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			walk(c)
		}
	}
	walk(doc)
	return out
}

func nodeText(n *html.Node) string {
	var b strings.Builder
	var walk func(*html.Node)
	walk = func(n *html.Node) {
		if n.Type == html.ElementNode {
			switch n.Data {
			case "script", "style", "noscript", "head", "svg":
				return
			}
		}
		if n.Type == html.TextNode {
			b.WriteString(n.Data)
		}
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			walk(c)
		}
		if n.Type == html.ElementNode {
			switch n.Data {
			case "p", "div", "br", "li", "tr", "h1", "h2", "h3", "h4", "h5", "h6", "section", "article", "pre":
				b.WriteString("\n")
			}
		}
	}
	walk(n)
	return b.String()
}

func pageText(body []byte) (string, []string) {
	doc, err := html.Parse(strings.NewReader(string(body)))
	if err != nil {
		return string(body), nil
	}
	var lines []string
	for _, l := range strings.Split(nodeText(doc), "\n") {
		if l = strings.Join(strings.Fields(l), " "); l != "" {
			lines = append(lines, l)
		}
	}
	seen := map[string]bool{}
	var links []string
	for _, l := range parseLinks(body) {
		if m := onionRe.FindString(l.href); m != "" && !seen[m] {
			seen[m] = true
			links = append(links, m)
		}
	}
	return strings.Join(lines, "\n"), links
}

func fetch(ctx context.Context, u string, maxChars int) (string, error) {
	body, err := get(ctx, torClient(60*time.Second), u)
	if err != nil {
		return "", err
	}
	text, links := pageText(body)
	if !isSafe(text) {
		return "", fmt.Errorf("page blocked by the content filter")
	}
	if r := []rune(text); len(r) > maxChars {
		text = string(r[:maxChars]) + "\n[truncated]"
	}
	if len(links) > 0 {
		text += "\n\nOnion links:\n" + strings.Join(links, "\n")
	}
	return text, nil
}
