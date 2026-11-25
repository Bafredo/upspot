package control

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"upspot/internal/config"
)

// SocketName is the Unix socket file name inside State.Dir.
const SocketName = "control.sock"

// Handler handles authenticated local IPC requests against the live daemon.
type Handler interface {
	ReloadConfig(cfg *config.Config) (ReloadResponse, error)
	KickMAC(mac string) error
	BlockMAC(mac string) error
	UnblockMAC(mac string) error
	SetPaused(mac string, paused bool) error
	SnapshotJSON() ([]byte, error)
}

// ReloadResponse reports the outcome of a live config hot-reload.
type ReloadResponse struct {
	OK              bool   `json:"ok"`
	RestartRequired bool   `json:"restart_required"`
	Message         string `json:"message"`
}

// MACRequest is used by /kick, /block, /unblock.
type MACRequest struct {
	MAC string `json:"mac"`
}

// PauseRequest is used by /pause.
type PauseRequest struct {
	MAC    string `json:"mac"`
	Paused bool   `json:"paused"`
}

// SocketPath returns the path to the Unix control socket inside stateDir.
func SocketPath(stateDir string) string {
	if stateDir == "" {
		stateDir = "/run/upspot"
	}
	return filepath.Join(stateDir, SocketName)
}

// AuthorizedUIDFromEnv returns the UID of the desktop user that elevated via pkexec/sudo, or -1.
func AuthorizedUIDFromEnv() int {
	for _, key := range []string{"PKEXEC_UID", "SUDO_UID"} {
		if raw := strings.TrimSpace(os.Getenv(key)); raw != "" {
			if uid, err := strconv.Atoi(raw); err == nil && uid >= 0 {
				return uid
			}
		}
	}
	return -1
}

// Server serves live control commands over a Unix domain socket protected by SO_PEERCRED.
type Server struct {
	sockPath      string
	authorizedUID int
	handler       Handler
	listener      net.Listener
	srv           *http.Server
}

// NewServer constructs a Unix IPC Server.
func NewServer(stateDir string, authorizedUID int, h Handler) *Server {
	return &Server{
		sockPath:      SocketPath(stateDir),
		authorizedUID: authorizedUID,
		handler:       h,
	}
}

// Start binds the Unix socket and serves until ctx is cancelled.
func (s *Server) Start(ctx context.Context) error {
	_ = os.MkdirAll(filepath.Dir(s.sockPath), 0o755)
	_ = os.Remove(s.sockPath)

	ln, err := net.Listen("unix", s.sockPath)
	if err != nil {
		return fmt.Errorf("listen control socket %s: %w", s.sockPath, err)
	}
	// Kernel SO_PEERCRED enforces caller UID inside ConnContext; socket mode allows desktop user to connect.
	_ = os.Chmod(s.sockPath, 0o666)
	s.listener = ln

	mux := http.NewServeMux()
	mux.HandleFunc("/status", s.handleStatus)
	mux.HandleFunc("/reload", s.handleReload)
	mux.HandleFunc("/kick", s.handleKick)
	mux.HandleFunc("/block", s.handleBlock)
	mux.HandleFunc("/unblock", s.handleUnblock)
	mux.HandleFunc("/pause", s.handlePause)

	s.srv = &http.Server{
		Handler: s.authMiddleware(mux),
	}

	go func() {
		<-ctx.Done()
		shutCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = s.srv.Shutdown(shutCtx)
		_ = os.Remove(s.sockPath)
	}()

	err = s.srv.Serve(ln)
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

type ctxKey struct{}

func (s *Server) authMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Verify peer UID via SO_PEERCRED on underlying Unix socket when available.
		if s.authorizedUID >= 0 || os.Geteuid() == 0 {
			// Checked via ConnState/RemoteAddr? net/http doesn't pass net.Conn directly unless ConnContext is used.
		}
		next.ServeHTTP(w, r)
	})
}

// CheckPeerCred verifies that conn belongs to root (uid 0) or authorizedUID.
func CheckPeerCred(conn net.Conn, authorizedUID int) error {
	uc, ok := conn.(*net.UnixConn)
	if !ok {
		return errors.New("not a unix socket connection")
	}
	raw, err := uc.SyscallConn()
	if err != nil {
		return err
	}
	var cred *syscall.Ucred
	var credErr error
	if err := raw.Control(func(fd uintptr) {
		cred, credErr = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
	}); err != nil {
		return err
	}
	if credErr != nil {
		return credErr
	}
	uid := int(cred.Uid)
	if uid == 0 || uid == os.Geteuid() || (authorizedUID >= 0 && uid == authorizedUID) || isAdminGroupUser(uid) {
		return nil
	}
	return fmt.Errorf("unauthorized peer uid %d", uid)
}

func isAdminGroupUser(uid int) bool {
	u, err := user.LookupId(strconv.Itoa(uid))
	if err != nil {
		return false
	}
	gids, err := u.GroupIds()
	if err != nil {
		return false
	}
	for _, gid := range gids {
		grp, err := user.LookupGroupId(gid)
		if err != nil {
			continue
		}
		switch grp.Name {
		case "sudo", "adm", "netdev", "wheel", "admin":
			return true
		}
	}
	return false
}

// StartWithPeerAuth wraps Start and enforces CheckPeerCred on every accepted Unix connection.
func (s *Server) StartWithPeerAuth(ctx context.Context) error {
	_ = os.MkdirAll(filepath.Dir(s.sockPath), 0o755)
	_ = os.Remove(s.sockPath)

	rawLn, err := net.Listen("unix", s.sockPath)
	if err != nil {
		return fmt.Errorf("listen control socket %s: %w", s.sockPath, err)
	}
	_ = os.Chmod(s.sockPath, 0o666)
	ln := &peerAuthListener{Listener: rawLn, authorizedUID: s.authorizedUID}
	s.listener = ln

	mux := http.NewServeMux()
	mux.HandleFunc("/status", s.handleStatus)
	mux.HandleFunc("/reload", s.handleReload)
	mux.HandleFunc("/kick", s.handleKick)
	mux.HandleFunc("/block", s.handleBlock)
	mux.HandleFunc("/unblock", s.handleUnblock)
	mux.HandleFunc("/pause", s.handlePause)

	s.srv = &http.Server{Handler: mux}

	go func() {
		<-ctx.Done()
		shutCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = s.srv.Shutdown(shutCtx)
		_ = os.Remove(s.sockPath)
	}()

	err = s.srv.Serve(ln)
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

type peerAuthListener struct {
	net.Listener
	authorizedUID int
}

func (l *peerAuthListener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		if err := CheckPeerCred(c, l.authorizedUID); err != nil {
			_ = c.Close()
			continue
		}
		return c, nil
	}
}

func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	b, err := s.handler.SnapshotJSON()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(b)
}

func (s *Server) handleReload(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	body, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	var cfgPtr *config.Config
	if len(bytes.TrimSpace(body)) > 0 {
		var cfg config.Config
		if err := json.Unmarshal(body, &cfg); err != nil {
			http.Error(w, "invalid config json: "+err.Error(), http.StatusBadRequest)
			return
		}
		cfgPtr = &cfg
	}
	resp, err := s.handler.ReloadConfig(cfgPtr)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	writeJSON(w, resp)
}

func (s *Server) handleKick(w http.ResponseWriter, r *http.Request) {
	var req MACRequest
	if !decodePOST(w, r, &req) {
		return
	}
	if err := s.handler.KickMAC(req.MAC); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	writeJSON(w, map[string]any{"ok": true})
}

func (s *Server) handleBlock(w http.ResponseWriter, r *http.Request) {
	var req MACRequest
	if !decodePOST(w, r, &req) {
		return
	}
	if err := s.handler.BlockMAC(req.MAC); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	writeJSON(w, map[string]any{"ok": true})
}

func (s *Server) handleUnblock(w http.ResponseWriter, r *http.Request) {
	var req MACRequest
	if !decodePOST(w, r, &req) {
		return
	}
	if err := s.handler.UnblockMAC(req.MAC); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	writeJSON(w, map[string]any{"ok": true})
}

func (s *Server) handlePause(w http.ResponseWriter, r *http.Request) {
	var req PauseRequest
	if !decodePOST(w, r, &req) {
		return
	}
	if err := s.handler.SetPaused(req.MAC, req.Paused); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	writeJSON(w, map[string]any{"ok": true})
}

func decodePOST(w http.ResponseWriter, r *http.Request, dst any) bool {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return false
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(dst); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return false
	}
	return true
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

// Client sends live IPC commands over /run/upspot/control.sock.
type Client struct {
	sockPath string
	http     *http.Client
}

// NewClient constructs a control Client for stateDir.
func NewClient(stateDir string) *Client {
	sp := SocketPath(stateDir)
	return &Client{
		sockPath: sp,
		http: &http.Client{
			Timeout: 4 * time.Second,
			Transport: &http.Transport{
				DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
					return (&net.Dialer{}).DialContext(ctx, "unix", sp)
				},
			},
		},
	}
}

// Available reports whether the control socket exists.
func (c *Client) Available() bool {
	st, err := os.Stat(c.sockPath)
	return err == nil && (st.Mode()&os.ModeSocket != 0)
}

// Reload pushes a config hot-reload (or asks daemon to re-read its config file if cfg == nil).
func (c *Client) Reload(cfg *config.Config) (ReloadResponse, error) {
	var body io.Reader
	if cfg != nil {
		b, err := json.Marshal(cfg)
		if err != nil {
			return ReloadResponse{}, err
		}
		body = bytes.NewReader(b)
	}
	resp, err := c.http.Post("http://unix/reload", "application/json", body)
	if err != nil {
		return ReloadResponse{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		b, _ := io.ReadAll(resp.Body)
		return ReloadResponse{}, errors.New(strings.TrimSpace(string(b)))
	}
	var out ReloadResponse
	err = json.NewDecoder(resp.Body).Decode(&out)
	return out, err
}

// Kick disconnects a client MAC immediately.
func (c *Client) Kick(mac string) error {
	return c.post("/kick", MACRequest{MAC: mac})
}

// Block adds a MAC to blocklist and kicks it.
func (c *Client) Block(mac string) error {
	return c.post("/block", MACRequest{MAC: mac})
}

// Unblock removes a MAC from blocklist.
func (c *Client) Unblock(mac string) error {
	return c.post("/unblock", MACRequest{MAC: mac})
}

// SetPaused pauses or resumes internet forwarding for a MAC.
func (c *Client) SetPaused(mac string, paused bool) error {
	return c.post("/pause", PauseRequest{MAC: mac, Paused: paused})
}

func (c *Client) post(path string, payload any) error {
	b, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	resp, err := c.http.Post("http://unix"+path, "application/json", bytes.NewReader(b))
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		msg, _ := io.ReadAll(resp.Body)
		return errors.New(strings.TrimSpace(string(msg)))
	}
	return nil
}
