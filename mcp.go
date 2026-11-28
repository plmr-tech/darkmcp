package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"
)

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

type tool struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	InputSchema map[string]any `json:"inputSchema"`
}

func schema(props map[string]any, required ...string) map[string]any {
	s := map[string]any{"type": "object", "properties": props}
	if len(required) > 0 {
		s["required"] = required
	}
	return s
}

var tools = []tool{
	{"tor_check", "Check that the Tor circuit works and show the exit IP and bootstrap progress.", schema(map[string]any{})},
	{"tor_renew", "Request a new Tor circuit (NEWNYM) so later requests use a new exit IP.", schema(map[string]any{})},
	{"onion_engines", "Check which dark web search engines are reachable through Tor.", schema(map[string]any{})},
	{"onion_search", "Search dark web search engines through Tor. Short queries of 1-5 words work best.",
		schema(map[string]any{
			"query": map[string]any{"type": "string", "description": "Search keywords"},
			"limit": map[string]any{"type": "integer", "description": "Max results, default 30"},
		}, "query")},
	{"onion_fetch", "Fetch a page through Tor and return its readable text and onion links.",
		schema(map[string]any{
			"url":       map[string]any{"type": "string", "description": "http(s) URL, usually .onion"},
			"max_chars": map[string]any{"type": "integer", "description": "Max text length, default 8000"},
		}, "url")},
}

type mcpServer struct{ tor *Tor }

func newMCPServer(t *Tor) *http.Server {
	s := &mcpServer{tor: t}
	mux := http.NewServeMux()
	mux.HandleFunc("/mcp", s.handle)
	return &http.Server{Addr: mcpAddr, Handler: mux, ReadHeaderTimeout: 10 * time.Second}
}

func localOrigin(o string) bool {
	if o == "" {
		return true
	}
	u, err := url.Parse(o)
	if err != nil {
		return false
	}
	h := u.Hostname()
	return h == "localhost" || h == "127.0.0.1" || h == "::1"
}

func (s *mcpServer) handle(w http.ResponseWriter, r *http.Request) {
	if !localOrigin(r.Header.Get("Origin")) {
		http.Error(w, "forbidden origin", http.StatusForbidden)
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req rpcRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		writeJSON(w, rpcResponse{JSONRPC: "2.0", ID: json.RawMessage("null"), Error: &rpcError{-32700, "parse error"}})
		return
	}
	if len(req.ID) == 0 {
		w.WriteHeader(http.StatusAccepted)
		return
	}
	resp := rpcResponse{JSONRPC: "2.0", ID: req.ID}
	switch req.Method {
	case "initialize":
		var p struct {
			ProtocolVersion string `json:"protocolVersion"`
		}
		json.Unmarshal(req.Params, &p)
		if p.ProtocolVersion == "" {
			p.ProtocolVersion = "2025-06-18"
		}
		resp.Result = map[string]any{
			"protocolVersion": p.ProtocolVersion,
			"capabilities":    map[string]any{"tools": map[string]any{}},
			"serverInfo":      map[string]any{"name": serviceName, "version": version},
		}
	case "ping":
		resp.Result = map[string]any{}
	case "tools/list":
		resp.Result = map[string]any{"tools": tools}
	case "tools/call":
		var p struct {
			Name      string          `json:"name"`
			Arguments json.RawMessage `json:"arguments"`
		}
		if err := json.Unmarshal(req.Params, &p); err != nil {
			resp.Error = &rpcError{-32602, "invalid params"}
			break
		}
		text, err := s.call(r.Context(), p.Name, p.Arguments)
		if err != nil {
			text = err.Error()
		}
		resp.Result = map[string]any{
			"content": []map[string]any{{"type": "text", "text": text}},
			"isError": err != nil,
		}
	default:
		resp.Error = &rpcError{-32601, "method not found: " + req.Method}
	}
	writeJSON(w, resp)
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(v)
}

func (s *mcpServer) call(ctx context.Context, name string, raw json.RawMessage) (string, error) {
	var a struct {
		Query    string `json:"query"`
		Limit    int    `json:"limit"`
		URL      string `json:"url"`
		MaxChars int    `json:"max_chars"`
	}
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &a); err != nil {
			return "", fmt.Errorf("invalid arguments: %w", err)
		}
	}
	switch name {
	case "tor_check":
		phase, err := s.tor.bootstrap()
		if err != nil {
			return "", err
		}
		isTor, ip, err := checkTor(ctx)
		if err != nil {
			return "", fmt.Errorf("bootstrap %s, check failed: %w", phase, err)
		}
		return fmt.Sprintf("bootstrap: %s\ntor: %v\nexit ip: %s", phase, isTor, ip), nil
	case "tor_renew":
		if err := s.tor.renew(); err != nil {
			return "", err
		}
		return "new circuit requested", nil
	case "onion_engines":
		var b strings.Builder
		up := 0
		for _, e := range checkEngines(ctx) {
			if e.Up {
				up++
				fmt.Fprintf(&b, "up    %-15s %dms\n", e.Name, e.Latency.Milliseconds())
			} else {
				fmt.Fprintf(&b, "down  %-15s %s\n", e.Name, e.Err)
			}
		}
		fmt.Fprintf(&b, "\n%d of %d engines up", up, len(engines))
		return b.String(), nil
	case "onion_search":
		if strings.TrimSpace(a.Query) == "" {
			return "", fmt.Errorf("query is required")
		}
		if !isSafe(a.Query) {
			return "", fmt.Errorf("query blocked by the content filter")
		}
		if a.Limit <= 0 {
			a.Limit = 30
		}
		res := search(ctx, a.Query, a.Limit)
		if len(res) == 0 {
			return "no results", nil
		}
		var b strings.Builder
		for i, r := range res {
			fmt.Fprintf(&b, "%d. %s\n   %s  [%s]\n", i+1, r.Title, r.URL, r.Engine)
		}
		return b.String(), nil
	case "onion_fetch":
		if !strings.HasPrefix(a.URL, "http://") && !strings.HasPrefix(a.URL, "https://") {
			return "", fmt.Errorf("url must start with http:// or https://")
		}
		if a.MaxChars <= 0 {
			a.MaxChars = 8000
		}
		return fetch(ctx, a.URL, a.MaxChars)
	}
	return "", fmt.Errorf("unknown tool: %s", name)
}
