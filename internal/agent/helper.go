package agent

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/nasi-lemak/armada/internal/api"
	"github.com/nasi-lemak/armada/internal/hwkey"
	"github.com/nasi-lemak/armada/internal/trust"
)

// With run_as set, the agent runs as an ordinary user and the supervisor,
// still root, does its root jobs. They talk over one end each of a socket
// pair the supervisor makes when it starts the agent, so there is no socket
// file to protect. Messages are JSON, each after its length (4 bytes, big
// endian). The agent sends requests (and cancellations); the supervisor
// answers each one, in any order.
//
// The two ends can be different versions: the agent updates itself, the
// supervisor is replaced only by installing again. The rules:
//
//   - a request the supervisor doesn't know is answered with codeUnknown,
//     and what needed it fails with advice to install again;
//   - a field the supervisor doesn't know is ignored, so a change of
//     meaning needs a new request name, never a new field.

// helperProtocol is the version of the messages, for the record: what
// matters is which requests the supervisor knows (helloResponse.Ops).
const helperProtocol = 1

// envHelperFD tells the agent which descriptor its end of the socket is.
const envHelperFD = "ARMADA_HELPER_FD"

const (
	maxHelperRequest  = 16 << 20
	maxHelperResponse = 64 << 20 // a screenshot
	// maxHelperRequests is how many requests may be running at once.
	maxHelperRequests = 32
)

// Error codes in a response.
const (
	codeUnknown = "unknown_request"
	codeDenied  = "denied"
	codeFailed  = "failed"
)

type helperRequest struct {
	ID     uint64          `json:"id"`
	Op     string          `json:"op,omitempty"`
	Cancel bool            `json:"cancel,omitempty"` // of request ID
	Body   json.RawMessage `json:"body,omitempty"`
}

type helperResponse struct {
	ID    uint64          `json:"id"`
	Code  string          `json:"code,omitempty"`
	Error string          `json:"error,omitempty"`
	Body  json.RawMessage `json:"body,omitempty"`
}

func writeMessage(w io.Writer, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	msg := make([]byte, 4, 4+len(b))
	binary.BigEndian.PutUint32(msg, uint32(len(b)))
	_, err = w.Write(append(msg, b...))
	return err
}

func readMessage(r io.Reader, max uint32, v any) error {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return err
	}
	n := binary.BigEndian.Uint32(hdr[:])
	if n > max {
		return fmt.Errorf("message of %d bytes is over the limit of %d", n, max)
	}
	b := make([]byte, n)
	if _, err := io.ReadFull(r, b); err != nil {
		return err
	}
	return json.Unmarshal(b, v)
}

// ---- requests ----

type helloRequest struct {
	Protocol int    `json:"protocol"`
	Version  string `json:"version"` // the agent's
}

type helloResponse struct {
	Protocol int      `json:"protocol"`
	Version  string   `json:"version"` // the supervisor's
	Ops      []string `json:"ops"`
	// Config is the config file as it is: only the supervisor can read it.
	Config []byte `json:"config"`
	CACert []byte `json:"ca_cert,omitempty"`
	Serial string `json:"serial,omitempty"` // needs root to read
}

type trustRequest struct {
	Bundle     *trust.Bundle `json:"bundle"`
	SigningKey string        `json:"signing_key,omitempty"`
}

// stageRequest hands over a downloaded release. The supervisor verifies
// it against its own release trust before it keeps it.
type stageRequest struct {
	Package   string          `json:"package"`
	Version   string          `json:"version"`
	SHA256    string          `json:"sha256"`
	Size      int64           `json:"size"`
	Signature string          `json:"signature,omitempty"`
	Manifest  json.RawMessage `json:"manifest,omitempty"`
	Download  string          `json:"download"` // file name in state_dir/downloads
}

func (r stageRequest) instruction() api.UpdateInstruction {
	return api.UpdateInstruction{Package: r.Package, Version: r.Version, SHA256: r.SHA256, Size: r.Size, Signature: r.Signature, Manifest: r.Manifest}
}

type stageResponse struct {
	Path string `json:"path"`
	Slot string `json:"slot,omitempty"`
}

type packageRequest struct {
	Package string `json:"package"`
	Version string `json:"version,omitempty"`
}

type commandRequest struct {
	Args []string `json:"args"`
}

type commandResponse struct {
	Output string `json:"output"`
	Code   int    `json:"code"`
	// Error: the command couldn't be run, or was stopped.
	Error string `json:"error,omitempty"`
}

type nameRequest struct {
	Name string `json:"name"`
}

type textResponse struct {
	Text string `json:"text"`
}

type switchedResponse struct {
	Switched bool   `json:"switched"`
	Error    string `json:"error,omitempty"`
}

type screenshotResponse struct {
	Image []byte `json:"image"`
	How   string `json:"how"`
}

type filesRequest struct {
	Item      *api.ConfigItem `json:"item,omitempty"`
	Target    string          `json:"target,omitempty"`
	Names     []string        `json:"names,omitempty"`
	PrevNames []string        `json:"prev_names,omitempty"`
}

type hardwareSignRequest struct {
	Key     *hwkey.Key `json:"key"`
	Message []byte     `json:"message"`
}

type signatureResponse struct {
	Signature []byte `json:"signature,omitempty"`
	// OtherTPM: hwkey.ErrOtherTPM, which the agent has to tell apart.
	OtherTPM bool `json:"other_tpm,omitempty"`
}

type hardwareKeyResponse struct {
	Key *hwkey.Key `json:"key,omitempty"`
	// NoTPM is hwkey.ErrNoTPM, with its details.
	NoTPM string `json:"no_tpm,omitempty"`
}

type none struct{}

// ---- the agent's end ----

// helperClient is rootOps done by the supervisor.
type helperClient struct {
	conn  net.Conn
	hello helloResponse

	wmu sync.Mutex // one message at a time

	mu      sync.Mutex
	next    uint64
	waiting map[uint64]chan helperResponse
	err     error // the connection is gone
}

var _ rootOps = (*helperClient)(nil)

// Helper is a connection to the supervisor that does this agent's root jobs.
type Helper struct{ c *helperClient }

// ConnectHelper connects to the supervisor, if it started this agent as an
// ordinary user (nil if it didn't).
func ConnectHelper() (*Helper, error) {
	v := os.Getenv(envHelperFD)
	if v == "" {
		return nil, nil
	}
	os.Unsetenv(envHelperFD) // not for the agent's own children
	fd, err := strconv.Atoi(v)
	if err != nil || fd < 3 {
		return nil, fmt.Errorf("bad %s %q", envHelperFD, v)
	}
	f := os.NewFile(uintptr(fd), "helper")
	defer f.Close()              // FileConn duplicates it,
	conn, err := net.FileConn(f) // close-on-exec
	if err != nil {
		return nil, fmt.Errorf("connect to the supervisor: %w", err)
	}
	c, err := newHelperClient(conn)
	if err != nil {
		return nil, err
	}
	return &Helper{c}, nil
}

func newHelperClient(conn net.Conn) (*helperClient, error) {
	c := &helperClient{conn: conn, waiting: map[uint64]chan helperResponse{}}
	go c.read()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := c.call(ctx, "hello", helloRequest{Protocol: helperProtocol, Version: Version}, &c.hello); err != nil {
		conn.Close()
		return nil, fmt.Errorf("connect to the supervisor: %w", err)
	}
	return c, nil
}

// Config is the device's config file, which only the supervisor can read.
func (h *Helper) Config() (*Config, error) {
	cfg, err := ParseConfig(h.c.hello.Config)
	if err != nil {
		return nil, fmt.Errorf("parse the config: %w", err)
	}
	cfg.helper, cfg.caPEM = h.c, h.c.hello.CACert
	serialOnce.Do(func() { serialValue = cleanSerial(h.c.hello.Serial) })
	return cfg, nil
}

func (c *helperClient) read() {
	for {
		var r helperResponse
		if err := readMessage(c.conn, maxHelperResponse, &r); err != nil {
			c.mu.Lock()
			c.err = fmt.Errorf("the supervisor that does the agent's root jobs is gone: %w", err)
			for id, ch := range c.waiting {
				delete(c.waiting, id)
				close(ch)
			}
			c.mu.Unlock()
			return
		}
		c.mu.Lock()
		ch := c.waiting[r.ID]
		delete(c.waiting, r.ID)
		c.mu.Unlock()
		if ch != nil {
			ch <- r
		}
	}
}

func (c *helperClient) send(r helperRequest) error {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	return writeMessage(c.conn, r)
}

// helperStopWait is how long a cancelled request may take to end: the
// command is killed, and its output still comes back.
const helperStopWait = 10 * time.Second

// call makes a request and waits for its answer. If ctx ends, the
// supervisor is told to stop, and what it answers then is still used.
func (c *helperClient) call(ctx context.Context, op string, req, resp any) error {
	body, err := json.Marshal(req)
	if err != nil {
		return err
	}
	if len(body) > maxHelperRequest-1024 {
		return fmt.Errorf("%s: the request is too large (%d MB)", op, len(body)>>20)
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	ch := make(chan helperResponse, 1)
	c.mu.Lock()
	if c.err != nil {
		c.mu.Unlock()
		return c.err
	}
	c.next++
	id := c.next
	c.waiting[id] = ch
	c.mu.Unlock()
	if err := c.send(helperRequest{ID: id, Op: op, Body: body}); err != nil {
		c.mu.Lock()
		delete(c.waiting, id)
		c.mu.Unlock()
		return fmt.Errorf("ask the supervisor: %w", err)
	}
	var r helperResponse
	var ok bool
	select {
	case r, ok = <-ch:
	case <-ctx.Done():
		_ = c.send(helperRequest{ID: id, Cancel: true})
		t := time.NewTimer(helperStopWait)
		defer t.Stop()
		select {
		case r, ok = <-ch:
		case <-t.C:
			c.mu.Lock()
			delete(c.waiting, id)
			c.mu.Unlock()
			return ctx.Err()
		}
	}
	if !ok {
		c.mu.Lock()
		defer c.mu.Unlock()
		return c.err
	}
	switch r.Code {
	case "":
	case codeUnknown:
		return fmt.Errorf("the installed agent (%s) is too old to do this as root (%s): install the agent again on this device", c.hello.Version, op)
	default:
		return errors.New(r.Error)
	}
	if resp == nil {
		return nil
	}
	return json.Unmarshal(r.Body, resp)
}

func (c *helperClient) offerTrust(ctx context.Context, b *trust.Bundle, signingKey string) error {
	return c.call(ctx, "trust", trustRequest{b, signingKey}, nil)
}

func stageRequestFor(u api.UpdateInstruction, downloaded string) stageRequest {
	return stageRequest{Package: u.Package, Version: u.Version, SHA256: u.SHA256, Size: u.Size, Signature: u.Signature, Manifest: u.Manifest,
		Download: filepath.Base(downloaded)}
}

func (c *helperClient) stage(ctx context.Context, u api.UpdateInstruction, downloaded string) (string, error) {
	var r stageResponse
	if err := c.call(ctx, "stage", stageRequestFor(u, downloaded), &r); err != nil {
		return "", err
	}
	os.Remove(downloaded) // the supervisor keeps its own copy
	return r.Path, nil
}

func (c *helperClient) dropArtifact(ctx context.Context, pkg, version, _ string) {
	_ = c.call(ctx, "drop-artifact", packageRequest{pkg, version}, nil)
}

func (c *helperClient) packageVersion(ctx context.Context, pkg string) string {
	var r textResponse
	_ = c.call(ctx, "package-version", packageRequest{Package: pkg}, &r)
	return r.Text
}

func (c *helperClient) command(ctx context.Context, op string, req any) (string, int, error) {
	var r commandResponse
	if err := c.call(ctx, op, req, &r); err != nil {
		return "", -1, err
	}
	if ctx.Err() != nil {
		return r.Output, -1, fmt.Errorf("timed out: %w", ctx.Err())
	}
	if r.Error != "" {
		return r.Output, r.Code, errors.New(r.Error)
	}
	return r.Output, r.Code, nil
}

func (c *helperClient) hook(ctx context.Context, r hookRequest) (string, int, error) {
	return c.command(ctx, "hook", r)
}

func (c *helperClient) deployInstall(ctx context.Context, r hookRequest) (bool, error) {
	var resp switchedResponse
	if err := c.call(ctx, "deploy-install", r, &resp); err != nil {
		return false, err
	}
	if resp.Error != "" {
		return resp.Switched, errors.New(resp.Error)
	}
	return resp.Switched, nil
}

func (c *helperClient) deployRollback(ctx context.Context, r hookRequest) error {
	return c.call(ctx, "deploy-rollback", r, nil)
}

func (c *helperClient) deployCleanup(ctx context.Context, r hookRequest) {
	_ = c.call(ctx, "deploy-cleanup", r, nil)
}

func (c *helperClient) stageAgent(ctx context.Context, u api.UpdateInstruction, downloaded string) (string, string, error) {
	var r stageResponse
	err := c.call(ctx, "stage-agent", stageRequestFor(u, downloaded), &r)
	return r.Slot, r.Path, err
}

func (c *helperClient) activate(ctx context.Context, req activation) error {
	return c.call(ctx, "activate", req, nil)
}

func (c *helperClient) confirmBoot(ctx context.Context, version string) error {
	return c.call(ctx, "confirm", packageRequest{Version: version}, nil)
}

func (c *helperClient) slotState(ctx context.Context) (*SlotState, error) {
	var st *SlotState
	err := c.call(ctx, "slots", none{}, &st)
	return st, err
}

func (c *helperClient) hardwareKeyCreate(ctx context.Context) (*hwkey.Key, error) {
	var r hardwareKeyResponse
	err := c.call(ctx, "hardware-key-create", none{}, &r)
	switch {
	case err != nil:
		return nil, err
	case r.NoTPM != "":
		return nil, fmt.Errorf("%w (%s)", hwkey.ErrNoTPM, r.NoTPM)
	case r.Key == nil:
		return nil, errors.New("the supervisor made no hardware key")
	}
	return r.Key, nil
}

func (c *helperClient) hardwareKeySign(ctx context.Context, k *hwkey.Key, msg []byte) ([]byte, error) {
	var r signatureResponse
	if err := c.call(ctx, "hardware-key-sign", hardwareSignRequest{k, msg}, &r); err != nil {
		return nil, err
	}
	if r.OtherTPM {
		return nil, hwkey.ErrOtherTPM
	}
	return r.Signature, nil
}

func (c *helperClient) reboot(ctx context.Context) error {
	return c.call(ctx, "reboot", none{}, nil)
}

func (c *helperClient) exec(ctx context.Context, argv []string) (string, int, error) {
	return c.command(ctx, "exec", commandRequest{argv})
}

func (c *helperClient) osUpdate(ctx context.Context, packages []string) (string, error) {
	out, _, err := c.command(ctx, "os-update", commandRequest{packages})
	return out, err
}

func (c *helperClient) restartService(ctx context.Context, name string) (string, error) {
	out, _, err := c.command(ctx, "restart-service", nameRequest{name})
	return out, err
}

func (c *helperClient) collectLogs(ctx context.Context, args []string) (string, error) {
	var r textResponse
	err := c.call(ctx, "logs", commandRequest{args}, &r)
	return r.Text, err
}

func (c *helperClient) screenshot(ctx context.Context) ([]byte, string, error) {
	var r screenshotResponse
	err := c.call(ctx, "screenshot", none{}, &r)
	return r.Image, r.How, err
}

func (c *helperClient) healthCheck(ctx context.Context, name string) []api.CheckResult {
	var r []api.CheckResult
	if err := c.call(ctx, "health-check", nameRequest{name}, &r); err != nil {
		return []api.CheckResult{{Name: name, Kind: name, Status: api.HealthUnknown, Message: err.Error()}}
	}
	return r
}

func (c *helperClient) applyFiles(ctx context.Context, it api.ConfigItem, prevFiles []string) ([]string, error) {
	var names []string
	err := c.call(ctx, "apply-files", filesRequest{Item: &it, PrevNames: prevFiles}, &names)
	return names, err
}

func (c *helperClient) removeFiles(ctx context.Context, _, target string, files []string) error {
	return c.call(ctx, "remove-files", filesRequest{Target: target, Names: files}, nil)
}

func (c *helperClient) hashFiles(ctx context.Context, target string, names []string) (map[string]managedHash, error) {
	var r map[string]managedHash
	err := c.call(ctx, "hash-files", filesRequest{Target: target, Names: names}, &r)
	return r, err
}

func (c *helperClient) certReports(ctx context.Context) ([]api.CertReport, error) {
	var r []api.CertReport
	err := c.call(ctx, "cert-reports", none{}, &r)
	return r, err
}

func (c *helperClient) certCSR(ctx context.Context, spec api.CertCSRSpec) (string, error) {
	var r textResponse
	err := c.call(ctx, "cert-csr", spec, &r)
	return r.Text, err
}

func (c *helperClient) certInstall(ctx context.Context, spec api.CertInstallSpec) (*api.CertInfo, error) {
	var r api.CertInfo
	if err := c.call(ctx, "cert-install", spec, &r); err != nil {
		return nil, err
	}
	return &r, nil
}

// ---- the supervisor's end ----

// helperConn serves one agent process.
type helperConn struct {
	h    *helper
	ops  *localOps // with the config read when this agent started
	raw  []byte    // that config
	ca   []byte
	conn net.Conn
	log  *slog.Logger

	wmu     sync.Mutex
	mu      sync.Mutex
	running map[uint64]context.CancelFunc
}

type deniedError struct{ msg string }

func (e *deniedError) Error() string { return e.msg }

func denied(format string, args ...any) error { return &deniedError{fmt.Sprintf(format, args...)} }

type helperHandler func(ctx context.Context, c *helperConn, body json.RawMessage) (any, error)

func handle[Req, Resp any](f func(ctx context.Context, c *helperConn, r Req) (Resp, error)) helperHandler {
	return func(ctx context.Context, c *helperConn, body json.RawMessage) (any, error) {
		var r Req
		if len(body) > 0 {
			if err := json.Unmarshal(body, &r); err != nil {
				return nil, denied("malformed request: %v", err)
			}
		}
		return f(ctx, c, r)
	}
}

// serve answers the agent's requests until it goes away. A request that is
// running then is not stopped: half an installation is worse than one that
// nobody waits for, and each has its own time limit.
func (c *helperConn) serve(ctx context.Context) {
	defer c.conn.Close()
	for {
		var r helperRequest
		if err := readMessage(c.conn, maxHelperRequest, &r); err != nil {
			if !errors.Is(err, io.EOF) && !errors.Is(err, net.ErrClosed) {
				c.log.Warn("stopped listening to the agent", "err", err)
			}
			return
		}
		if r.Cancel {
			c.mu.Lock()
			cancel := c.running[r.ID]
			c.mu.Unlock()
			if cancel != nil {
				cancel()
			}
			continue
		}
		c.mu.Lock()
		n, dup := len(c.running), c.running[r.ID] != nil
		if n >= maxHelperRequests || dup {
			c.mu.Unlock()
			c.reply(helperResponse{ID: r.ID, Code: codeDenied, Error: "too many requests at once"})
			continue
		}
		rctx, cancel := context.WithCancel(ctx)
		c.running[r.ID] = cancel
		c.mu.Unlock()
		go func() {
			resp := c.answer(rctx, r)
			cancel()
			c.mu.Lock()
			delete(c.running, r.ID)
			c.mu.Unlock()
			c.reply(resp)
		}()
	}
}

func (c *helperConn) answer(ctx context.Context, r helperRequest) (resp helperResponse) {
	resp.ID = r.ID
	defer func() {
		// The agent must not be able to stop the supervisor.
		if p := recover(); p != nil {
			c.log.Error("root job failed badly", "request", r.Op, "panic", fmt.Sprint(p))
			resp = helperResponse{ID: r.ID, Code: codeFailed, Error: "internal error in " + r.Op}
		}
	}()
	h := helperHandlers[r.Op]
	if h == nil {
		c.h.noteUnknown(r.Op)
		c.log.Warn("the agent asked for a root job this installed agent doesn't know; install the agent again", "request", truncateStr(fmt.Sprintf("%q", r.Op), 60))
		return helperResponse{ID: r.ID, Code: codeUnknown, Error: "unknown request"}
	}
	v, err := h(ctx, c, r.Body)
	if err != nil {
		resp.Code, resp.Error = codeFailed, err.Error()
		var d *deniedError
		if errors.As(err, &d) {
			resp.Code = codeDenied
			c.log.Warn("refused a root job", "request", r.Op, "reason", err)
		}
		return resp
	}
	if resp.Body, err = json.Marshal(v); err != nil {
		return helperResponse{ID: r.ID, Code: codeFailed, Error: err.Error()}
	}
	if len(resp.Body) > maxHelperResponse-1024 {
		return helperResponse{ID: r.ID, Code: codeFailed, Error: "the result is too large"}
	}
	return resp
}

func (c *helperConn) reply(r helperResponse) {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	_ = c.conn.SetWriteDeadline(time.Now().Add(30 * time.Second))
	if err := writeMessage(c.conn, r); err != nil {
		c.conn.Close() // an agent that doesn't read its answers
	}
}

func opNames() []string {
	out := make([]string, 0, len(helperHandlers))
	for n := range helperHandlers {
		out = append(out, n)
	}
	slices.Sort(out)
	return out
}
