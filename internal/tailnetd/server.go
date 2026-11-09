package tailnetd

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strconv"
)

// Backend runs the nodes. Nodes is the real one; tests bring their own.
type Backend interface {
	// Join brings the node up, or returns its status if it is up already.
	Join(ctx context.Context, hostname string, req JoinRequest) (NodeStatus, error)
	// Status of a node; UnknownNode if the daemon does not run it.
	Status(ctx context.Context, hostname string) (NodeStatus, error)
	// Leave logs the node out, stops it and forgets its keys. Leaving a node the daemon
	// does not run is fine.
	Leave(ctx context.Context, hostname string) error
	// List the nodes the daemon runs.
	List(ctx context.Context) ([]NodeStatus, error)
	// Listen makes the node accept connections on the port and hand them to ProxyBox.
	Listen(ctx context.Context, hostname string, port uint16) error
	// Unlisten stops that.
	Unlisten(ctx context.Context, hostname string, port uint16) error
	// WhoIs tells who is at a tailnet address (ip or ip:port).
	WhoIs(ctx context.Context, hostname, address string) (PeerInfo, error)
	// Resolve asks the tailnet's resolver for a name's addresses.
	Resolve(ctx context.Context, hostname, name string) (ResolveResponse, error)
	// DNSSuffixes are the suffixes the tailnet's split DNS covers.
	DNSSuffixes(ctx context.Context, hostname string) ([]string, error)
}

// Handler serves the control API.
type Handler struct {
	backend Backend
	log     *slog.Logger
	mux     *http.ServeMux
}

// Largest request body accepted.
const maxBody = 64 * 1024

// NewHandler serves the control API for a backend.
func NewHandler(backend Backend, log *slog.Logger) *Handler {
	h := &Handler{backend: backend, log: log, mux: http.NewServeMux()}
	h.mux.HandleFunc("GET /health", h.health)
	h.mux.HandleFunc("GET /nodes", h.list)
	h.mux.HandleFunc("PUT /nodes/{hostname}", h.join)
	h.mux.HandleFunc("GET /nodes/{hostname}", h.status)
	h.mux.HandleFunc("DELETE /nodes/{hostname}", h.leave)
	h.mux.HandleFunc("PUT /nodes/{hostname}/listen/{port}", h.listen)
	h.mux.HandleFunc("DELETE /nodes/{hostname}/listen/{port}", h.unlisten)
	h.mux.HandleFunc("GET /nodes/{hostname}/whois", h.whois)
	h.mux.HandleFunc("GET /nodes/{hostname}/resolve", h.resolve)
	h.mux.HandleFunc("GET /nodes/{hostname}/dns", h.dns)
	return h
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h.mux.ServeHTTP(w, r)
}

func (h *Handler) health(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (h *Handler) list(w http.ResponseWriter, r *http.Request) {
	nodes, err := h.backend.List(r.Context())
	if err != nil {
		h.writeError(w, err)
		return
	}
	if nodes == nil {
		nodes = []NodeStatus{}
	}
	writeJSON(w, http.StatusOK, nodes)
}

func (h *Handler) join(w http.ResponseWriter, r *http.Request) {
	hostname, ok := h.hostname(w, r)
	if !ok {
		return
	}
	var req JoinRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, maxBody)).Decode(&req); err != nil {
		h.writeError(w, BadRequest("body: %v", err))
		return
	}
	status, err := h.backend.Join(r.Context(), hostname, req)
	if err != nil {
		h.writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, status)
}

func (h *Handler) status(w http.ResponseWriter, r *http.Request) {
	hostname, ok := h.hostname(w, r)
	if !ok {
		return
	}
	status, err := h.backend.Status(r.Context(), hostname)
	if err != nil {
		h.writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, status)
}

func (h *Handler) leave(w http.ResponseWriter, r *http.Request) {
	hostname, ok := h.hostname(w, r)
	if !ok {
		return
	}
	if err := h.backend.Leave(r.Context(), hostname); err != nil {
		h.writeError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) listen(w http.ResponseWriter, r *http.Request) {
	hostname, port, ok := h.hostnameAndPort(w, r)
	if !ok {
		return
	}
	if err := h.backend.Listen(r.Context(), hostname, port); err != nil {
		h.writeError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) unlisten(w http.ResponseWriter, r *http.Request) {
	hostname, port, ok := h.hostnameAndPort(w, r)
	if !ok {
		return
	}
	if err := h.backend.Unlisten(r.Context(), hostname, port); err != nil {
		h.writeError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) whois(w http.ResponseWriter, r *http.Request) {
	hostname, ok := h.hostname(w, r)
	if !ok {
		return
	}
	address := r.URL.Query().Get("addr")
	if address == "" {
		h.writeError(w, BadRequest("addr is required"))
		return
	}
	info, err := h.backend.WhoIs(r.Context(), hostname, address)
	if err != nil {
		h.writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, info)
}

func (h *Handler) resolve(w http.ResponseWriter, r *http.Request) {
	hostname, ok := h.hostname(w, r)
	if !ok {
		return
	}
	name := r.URL.Query().Get("name")
	if name == "" {
		h.writeError(w, BadRequest("name is required"))
		return
	}
	resolved, err := h.backend.Resolve(r.Context(), hostname, name)
	if err != nil {
		h.writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, resolved)
}

func (h *Handler) dns(w http.ResponseWriter, r *http.Request) {
	hostname, ok := h.hostname(w, r)
	if !ok {
		return
	}
	suffixes, err := h.backend.DNSSuffixes(r.Context(), hostname)
	if err != nil {
		h.writeError(w, err)
		return
	}
	if suffixes == nil {
		suffixes = []string{}
	}
	writeJSON(w, http.StatusOK, map[string][]string{"suffixes": suffixes})
}

func (h *Handler) hostnameAndPort(w http.ResponseWriter, r *http.Request) (string, uint16, bool) {
	hostname, ok := h.hostname(w, r)
	if !ok {
		return "", 0, false
	}
	port, err := strconv.ParseUint(r.PathValue("port"), 10, 16)
	if err != nil || port == 0 {
		h.writeError(w, BadRequest("port %q is not a port", r.PathValue("port")))
		return "", 0, false
	}
	return hostname, uint16(port), true
}

// hostname reads and checks the path's hostname; false when it has answered already.
func (h *Handler) hostname(w http.ResponseWriter, r *http.Request) (string, bool) {
	hostname := r.PathValue("hostname")
	if !ValidHostname(hostname) {
		h.writeError(w, BadRequest("hostname %q is not a DNS label", hostname))
		return "", false
	}
	return hostname, true
}

func (h *Handler) writeError(w http.ResponseWriter, err error) {
	var e *Error
	if !errors.As(err, &e) {
		h.log.Error("request failed", "error", err)
		e = Internal(err)
	}
	writeJSON(w, e.Status, ErrorResponse{Code: e.Code, Message: e.Message, AuthURL: e.AuthURL})
}

func writeJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}
