package api

import (
	"net/http"

	"xfer/internal/auth"
)

type tool struct {
	Name           string         `json:"name"`
	Description    string         `json:"description"`
	Scope          string         `json:"scope"`
	Method         string         `json:"method"`
	Path           string         `json:"path"`
	SupportsDryRun bool           `json:"supports_dry_run"`
	Destructive    bool           `json:"destructive"`
	InputSchema    map[string]any `json:"input_schema"`
}

func obj(props map[string]any, required ...string) map[string]any {
	m := map[string]any{"type": "object", "properties": props, "additionalProperties": false}
	if len(required) > 0 {
		m["required"] = required
	}
	return m
}

var str = map[string]any{"type": "string"}
var boolean = map[string]any{"type": "boolean"}

// tools is the catalogue an MCP bridge (see `xfer mcp`) or any agent framework can expose verbatim.
// Destructive tools say so, and the daemon enforces confirmation and scopes regardless of what the agent does.
func tools() []tool {
	return []tool{
		{"list_transfers", "List transfers and their progress.", "read", "GET", "/v1/transfers", false, false, obj(map[string]any{"state": str})},
		{"get_transfer", "Get one transfer by id.", "read", "GET", "/v1/transfers/{id}", false, false, obj(map[string]any{"id": str}, "id")},
		{"upload_file", "Upload a file from an allowed folder. Use dry_run first to see the plan.", "transfer", "POST", "/v1/transfers", true, false,
			obj(map[string]any{"kind": map[string]any{"const": "upload"}, "path": str, "name": str, "expires_in_s": map[string]any{"type": "integer"}, "idempotency_key": str}, "kind", "path")},
		{"download_object", "Download a remote package file into an allowed folder.", "transfer", "POST", "/v1/transfers", true, false,
			obj(map[string]any{"kind": map[string]any{"const": "download"}, "object_id": str, "dest_dir": str, "name": str, "overwrite": boolean}, "kind", "object_id", "dest_dir")},
		{"pause_transfer", "Pause a running transfer.", "transfer", "POST", "/v1/transfers/{id}/pause", false, false, obj(map[string]any{"id": str}, "id")},
		{"resume_transfer", "Resume a paused or failed transfer.", "transfer", "POST", "/v1/transfers/{id}/resume", false, false, obj(map[string]any{"id": str}, "id")},
		{"cancel_transfer", "Cancel a transfer.", "transfer", "POST", "/v1/transfers/{id}/cancel", false, false, obj(map[string]any{"id": str}, "id")},
		{"delete_remote_package", "Delete the uploaded package. Two steps: the first call returns a confirm_token and what would be deleted; repeat with confirm=<token>.", "delete", "DELETE", "/v1/transfers/{id}?remote=true", true, true,
			obj(map[string]any{"id": str, "confirm": str}, "id")},
		{"list_watch_folders", "List watch-folder automations.", "read", "GET", "/v1/automations", false, false, obj(map[string]any{})},
		{"add_watch_folder", "Create a watch folder that uploads stable files.", "automation", "POST", "/v1/automations", false, false,
			obj(map[string]any{"name": str, "dir": str, "recursive": boolean, "include": map[string]any{"type": "array", "items": str}, "exclude": map[string]any{"type": "array", "items": str}, "post": map[string]any{"enum": []string{"none", "move"}}}, "name", "dir")},
		{"get_settings", "Read worker and bandwidth settings.", "read", "GET", "/v1/settings", false, false, obj(map[string]any{})},
		{"update_settings", "Change workers or bandwidth limits (bounded by policy).", "settings", "PUT", "/v1/settings", true, false,
			obj(map[string]any{"workers": map[string]any{"type": "integer", "minimum": 1}, "upload_bps": map[string]any{"type": "integer", "minimum": 0}, "download_bps": map[string]any{"type": "integer", "minimum": 0}})},
		{"get_stats", "Engine statistics: active transfers, memory use, throughput counters.", "read", "GET", "/v1/stats", false, false, obj(map[string]any{})},
	}
}

func (s *Server) tools(w http.ResponseWriter, r *http.Request, p *auth.Principal, _ bool) {
	var out []tool
	for _, t := range tools() {
		if p.Has(auth.Scope(t.Scope)) {
			out = append(out, t)
		}
	}
	writeJSON(w, 200, map[string]any{"tools": out, "notes": "destructive tools require confirmation; dry-run-only tokens can only plan"})
}
