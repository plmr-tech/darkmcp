package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestIsSafe(t *testing.T) {
	cases := map[string]bool{
		"ransomware leak site":      true,
		"bitcoin mixer review":      true,
		"Child Porn archive":        false,
		"kids and child photos":     false,
		"rape video":                false,
		"hurtcore forum":            false,
		"minor update to the app":   true,
		"LoliPorn : wildest dreams": false,
		"lollipop candy shop":       true,
	}
	for in, want := range cases {
		if got := isSafe(in); got != want {
			t.Errorf("isSafe(%q) = %v, want %v", in, got, want)
		}
	}
}

func TestResultURL(t *testing.T) {
	engine := "juhanurmihxlp77nkq76byazcldy2hlmovfu2epvl5ankdibsot4csyd.onion"
	cases := map[string]string{
		"/search/redirect?redirect_url=http%3A%2F%2Fabc.onion%2Fpage%2F": "http://abc.onion/page",
		"http://" + engine + "/about":                                    "",
		"https://example.com/x":                                          "https://example.com/x",
		"/relative/path":                                                 "",
	}
	for in, want := range cases {
		if got := resultURL(in, engine); got != want {
			t.Errorf("resultURL(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestPageText(t *testing.T) {
	body := []byte(`<html><head><title>x</title><script>var a=1</script></head>
<body><h1>Hello</h1><p>World  text</p><a href="http://abc.onion/">link</a></body></html>`)
	text, links := pageText(body)
	if strings.Contains(text, "var a") {
		t.Errorf("script leaked into text: %q", text)
	}
	if !strings.Contains(text, "Hello") || !strings.Contains(text, "World text") {
		t.Errorf("text = %q", text)
	}
	if len(links) != 1 || links[0] != "http://abc.onion/" {
		t.Errorf("links = %v", links)
	}
}

func rpc(t *testing.T, h http.HandlerFunc, body, origin string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(body))
	if origin != "" {
		req.Header.Set("Origin", origin)
	}
	w := httptest.NewRecorder()
	h(w, req)
	return w
}

func TestMCP(t *testing.T) {
	s := &mcpServer{tor: newTor(t.TempDir())}

	w := rpc(t, s.handle, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26"}}`, "")
	var init struct {
		Result struct {
			ProtocolVersion string `json:"protocolVersion"`
		} `json:"result"`
	}
	json.Unmarshal(w.Body.Bytes(), &init)
	if init.Result.ProtocolVersion != "2025-03-26" {
		t.Errorf("initialize: %s", w.Body.String())
	}

	w = rpc(t, s.handle, `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`, "")
	var list struct {
		Result struct {
			Tools []tool `json:"tools"`
		} `json:"result"`
	}
	json.Unmarshal(w.Body.Bytes(), &list)
	if len(list.Result.Tools) != 5 {
		t.Errorf("tools/list: %s", w.Body.String())
	}

	w = rpc(t, s.handle, `{"jsonrpc":"2.0","method":"notifications/initialized"}`, "")
	if w.Code != http.StatusAccepted {
		t.Errorf("notification status = %d", w.Code)
	}

	w = rpc(t, s.handle, `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"onion_search","arguments":{"query":"child porn"}}}`, "")
	if !strings.Contains(w.Body.String(), `"isError":true`) {
		t.Errorf("blocked query not rejected: %s", w.Body.String())
	}

	w = rpc(t, s.handle, `{"jsonrpc":"2.0","id":4,"method":"tools/list"}`, "http://evil.example")
	if w.Code != http.StatusForbidden {
		t.Errorf("foreign origin status = %d", w.Code)
	}
}

func TestResultLinksDropsNavigation(t *testing.T) {
	var b strings.Builder
	for i := 0; i < 8; i++ {
		b.WriteString(`<a href="http://dir.onion/cat` + string(rune('a'+i)) + `">Category</a>`)
	}
	b.WriteString(`<a href="http://forum.onion/">Real forum</a><a href="http://forum.onion/">forum.onion</a>`)
	got := resultLinks([]byte(b.String()), "engine.onion")
	if len(got) != 2 || got[0].href != "http://forum.onion" {
		t.Errorf("resultLinks = %+v", got)
	}
}
