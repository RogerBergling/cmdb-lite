package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"sync"
)

// rpcClient owns the cmdb-rpc child process. The C core is single-connection
// and not thread-safe, so every call is serialized.
type rpcClient struct {
	cmd    *exec.Cmd
	stdin  io.WriteCloser
	stdout *bufio.Reader
	mu     sync.Mutex
	next   int

	// gateMu/gateCond give interactive callers priority over background feed
	// sync calls. fgPending counts foreground calls (waiting or in flight) so a
	// background call only starts when no interactive request needs the child.
	gateMu    sync.Mutex
	gateCond  *sync.Cond
	fgPending int
	bgWaiting int

	path           string
	args           []string
	dbPath         string
	dbPassphrase   string
	reconnectReady bool
}

func launchRPC(path string, args []string) (*exec.Cmd, io.WriteCloser, *bufio.Reader, error) {
	cmd := exec.Command(path, args...)
	cmd.Stderr = os.Stderr
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, nil, nil, err
	}
	stdoutPipe, err := cmd.StdoutPipe()
	if err != nil {
		_ = stdin.Close()
		return nil, nil, nil, err
	}
	if err := cmd.Start(); err != nil {
		_ = stdin.Close()
		return nil, nil, nil, err
	}
	return cmd, stdin, bufio.NewReaderSize(stdoutPipe, 64*1024), nil
}

func startRPC(path string) (*rpcClient, error) {
	return startRPCCommand(path)
}

func startRPCCommand(path string, args ...string) (*rpcClient, error) {
	cmd, stdin, stdout, err := launchRPC(path, args)
	if err != nil {
		return nil, err
	}
	return &rpcClient{
		cmd:    cmd,
		stdin:  stdin,
		stdout: stdout,
		path:   path,
		args:   args,
	}, nil
}

// setReconnect records the database credentials needed to reopen the database
// if the C bridge exits unexpectedly.
func (r *rpcClient) setReconnect(dbPath, passphrase string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.dbPath = dbPath
	r.dbPassphrase = passphrase
	r.reconnectReady = dbPath != ""
}

type rpcError struct {
	Code    string
	Message string
	Detail  string
}

func (e *rpcError) Error() string {
	message := e.Message
	if message == "" {
		message = "RPC request failed"
	}
	if e.Detail != "" {
		message += ": " + e.Detail
	}
	return message
}

func (r *rpcClient) callOnceLocked(method string, params map[string]any,
	actor string) (json.RawMessage, bool, bool, error) {
	r.next++
	request := map[string]any{
		"id":     r.next,
		"method": method,
		"params": params,
		"actor":  actor,
	}
	payload, err := json.Marshal(request)
	if err != nil {
		return nil, false, false, err
	}
	if r.stdin == nil || r.stdout == nil {
		return nil, false, true, errors.New("RPC channel is closed")
	}
	if _, err := r.stdin.Write(append(payload, '\n')); err != nil {
		return nil, false, true, err
	}
	line, err := r.stdout.ReadBytes('\n')
	if err != nil {
		return nil, true, true, err
	}
	var response map[string]any
	if err := json.Unmarshal(line, &response); err != nil {
		return nil, true, false, fmt.Errorf("invalid RPC response: %w", err)
	}
	ok, _ := response["ok"].(bool)
	if !ok {
		failure := &rpcError{Message: "RPC request failed"}
		if e, exists := response["error"].(map[string]any); exists {
			if code, exists := e["code"].(string); exists {
				failure.Code = code
			}
			if m, exists := e["message"].(string); exists && m != "" {
				failure.Message = m
			}
			if d, exists := e["detail"].(string); exists && d != "" {
				failure.Detail = d
			}
		}
		return nil, true, false, failure
	}
	result, exists := response["result"]
	if !exists {
		return json.RawMessage("null"), true, false, nil
	}
	raw, err := json.Marshal(result)
	if err != nil {
		return nil, true, false, err
	}
	return raw, true, false, nil
}

func (r *rpcClient) closeProcessLocked() {
	if r.stdin != nil {
		_ = r.stdin.Close()
		r.stdin = nil
	}
	if r.cmd != nil {
		if r.cmd.Process != nil {
			_ = r.cmd.Process.Kill()
		}
		_ = r.cmd.Wait()
		r.cmd = nil
	}
	r.stdout = nil
}

func (r *rpcClient) restartLocked() error {
	if r.path == "" || r.dbPath == "" {
		return errors.New("RPC reconnect is not configured")
	}
	r.closeProcessLocked()
	cmd, stdin, stdout, err := launchRPC(r.path, r.args)
	if err != nil {
		return err
	}
	r.cmd = cmd
	r.stdin = stdin
	r.stdout = stdout
	_, _, _, err = r.callOnceLocked("db.open", map[string]any{
		"path":       r.dbPath,
		"passphrase": r.dbPassphrase,
	}, "system")
	if err != nil {
		r.closeProcessLocked()
		return fmt.Errorf("reopen database: %w", err)
	}
	return nil
}

// idempotentAfterDelivery reports whether a request that reached a child that
// exited before replying can be safely sent again to a restarted child.
func idempotentAfterDelivery(method string) bool {
	return method == "auth.state.set" || method == "auth.state.get"
}

// rpcCallIsBackground reports whether an RPC request belongs to the periodic
// vulnerability feed sync. Background calls yield the RPC channel between
// import chunks so interactive requests (login, pages, API) stay responsive.
func rpcCallIsBackground(actor string) bool {
	return actor == "cve-sync"
}

func (r *rpcClient) acquireCall(background bool) {
	r.gateMu.Lock()
	if background {
		if r.gateCond == nil {
			r.gateCond = sync.NewCond(&r.gateMu)
		}
		for r.fgPending > 0 {
			r.bgWaiting++
			r.gateCond.Wait()
			r.bgWaiting--
		}
		r.gateMu.Unlock()
	} else {
		r.fgPending++
		r.gateMu.Unlock()
	}
	r.mu.Lock()
}

func (r *rpcClient) releaseCall(background bool) {
	r.mu.Unlock()
	if background {
		return
	}
	r.gateMu.Lock()
	r.fgPending--
	if r.fgPending == 0 && r.gateCond != nil {
		r.gateCond.Broadcast()
	}
	r.gateMu.Unlock()
}

func (r *rpcClient) call(method string, params map[string]any, actor string) (json.RawMessage, error) {
	background := rpcCallIsBackground(actor)
	r.acquireCall(background)
	defer r.releaseCall(background)
	if r.stdin == nil || r.stdout == nil {
		if !r.reconnectReady {
			return nil, errors.New("RPC channel is closed")
		}
		if err := r.restartLocked(); err != nil {
			return nil, err
		}
	}
	raw, delivered, ioFailure, err := r.callOnceLocked(method, params, actor)
	if err == nil {
		return raw, nil
	}
	if !ioFailure || !r.reconnectReady {
		return nil, err
	}
	if delivered && !idempotentAfterDelivery(method) {
		if restartErr := r.restartLocked(); restartErr != nil {
			log.Printf("cmdb-rpc: request %s failed after delivery (%v); reconnect failed: %v",
				method, err, restartErr)
			return nil, err
		}
		log.Printf("cmdb-rpc: request %s failed after delivery (%v); restarted RPC child",
			method, err)
		return nil, err
	}
	log.Printf("cmdb-rpc: request %s failed: %v; restarting RPC child", method, err)
	if restartErr := r.restartLocked(); restartErr != nil {
		log.Printf("cmdb-rpc: reconnect failed: %v", restartErr)
		return nil, fmt.Errorf("%v; reconnect failed: %v", err, restartErr)
	}
	raw, _, ioFailure, retryErr := r.callOnceLocked(method, params, actor)
	if retryErr != nil && ioFailure {
		r.closeProcessLocked()
	}
	return raw, retryErr
}

func (r *rpcClient) callResult(method string, params map[string]any, actor string, out any) error {
	raw, err := r.call(method, params, actor)
	if err != nil {
		return err
	}
	return json.Unmarshal(raw, out)
}

func (r *rpcClient) close() {
	if r == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.reconnectReady = false
	r.closeProcessLocked()
	r.dbPassphrase = ""
}
