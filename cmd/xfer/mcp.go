package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"strings"

	"xfer/internal/client"
)

type rpcReq struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type toolDef struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	Method      string         `json:"method"`
	Path        string         `json:"path"`
	Destructive bool           `json:"destructive"`
	InputSchema map[string]any `json:"input_schema"`
}

// mcp serves the Model Context Protocol over stdio. It is a thin bridge: every tool call becomes one scoped,
// rate-limited, audited REST call using the token this process was started with. Policy lives in the daemon,
// not in the bridge, so a compromised or confused agent cannot exceed its token.
func (a *app) mcp() {
	var cat struct{ Tools []toolDef }
	if _, err := a.c.Do("GET", "/v1/tools", nil, &cat); err != nil {
		die(err)
	}
	tools := map[string]toolDef{}
	for _, t := range cat.Tools {
		tools[t.Name] = t
	}
	sc := bufio.NewScanner(os.Stdin)
	sc.Buffer(make([]byte, 1<<20), 4<<20)
	enc := json.NewEncoder(os.Stdout)
	reply := func(id json.RawMessage, result any, rerr map[string]any) {
		m := map[string]any{"jsonrpc": "2.0", "id": json.RawMessage(id)}
		if rerr != nil {
			m["error"] = rerr
		} else {
			m["result"] = result
		}
		enc.Encode(m)
	}
	for sc.Scan() {
		var r rpcReq
		if json.Unmarshal(sc.Bytes(), &r) != nil {
			continue
		}
		if len(r.ID) == 0 { // notification
			continue
		}
		switch r.Method {
		case "initialize":
			reply(r.ID, map[string]any{"protocolVersion": "2024-11-05", "capabilities": map[string]any{"tools": map[string]any{}}, "serverInfo": map[string]any{"name": "xfer", "version": "0.1.0"}}, nil)
		case "ping":
			reply(r.ID, map[string]any{}, nil)
		case "tools/list":
			var l []map[string]any
			for _, t := range cat.Tools {
				d := t.Description
				if t.Destructive {
					d += " [DESTRUCTIVE: requires explicit confirmation]"
				}
				l = append(l, map[string]any{"name": t.Name, "description": d, "inputSchema": t.InputSchema})
			}
			reply(r.ID, map[string]any{"tools": l}, nil)
		case "tools/call":
			var p struct {
				Name string
				Args map[string]any `json:"arguments"`
			}
			json.Unmarshal(r.Params, &p)
			t, ok := tools[p.Name]
			if !ok {
				reply(r.ID, nil, map[string]any{"code": -32602, "message": "unknown tool"})
				continue
			}
			res, isErr := callTool(a.c, t, p.Args)
			reply(r.ID, map[string]any{"content": []map[string]any{{"type": "text", "text": res}}, "isError": isErr}, nil)
		default:
			reply(r.ID, nil, map[string]any{"code": -32601, "message": "method not found"})
		}
	}
}

func callTool(c *client.Client, t toolDef, args map[string]any) (string, bool) {
	path := t.Path
	q := url.Values{}
	if i := strings.Index(path, "?"); i >= 0 {
		qs, _ := url.ParseQuery(path[i+1:])
		q = qs
		path = path[:i]
	}
	body := map[string]any{}
	for k, v := range args {
		ph := "{" + k + "}"
		if strings.Contains(path, ph) {
			path = strings.ReplaceAll(path, ph, url.PathEscape(fmt.Sprint(v)))
		} else if k == "dry_run" || k == "confirm" || (t.Method == "GET" && k != "") {
			q.Set(k, fmt.Sprint(v))
		} else {
			body[k] = v
		}
	}
	if strings.Contains(path, "{") {
		return "missing path parameter", true
	}
	if len(q) > 0 {
		path += "?" + q.Encode()
	}
	var in any
	if len(body) > 0 {
		in = body
	}
	var out any
	_, err := c.Do(t.Method, path, in, &out)
	if err != nil {
		if ae, ok := err.(*client.APIError); ok && ae.Raw != nil {
			b, _ := json.Marshal(ae.Raw)
			return string(b), ae.Status != 409 // a confirmation challenge is information, not a failure
		}
		return err.Error(), true
	}
	b, _ := json.Marshal(out)
	return string(b), false
}
