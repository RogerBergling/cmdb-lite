package main

import (
	"bufio"
	"encoding/json"
	"io"
	"testing"
	"time"
)

type pipeRPC struct {
	client     *rpcClient
	requests   *bufio.Reader
	responses  *io.PipeWriter
	reqWriter  *io.PipeWriter
	respReader *io.PipeReader
}

func newPipeRPC(t *testing.T) *pipeRPC {
	t.Helper()
	reqReader, reqWriter := io.Pipe()
	respReader, respWriter := io.Pipe()
	p := &pipeRPC{
		client: &rpcClient{
			stdin:  reqWriter,
			stdout: bufio.NewReader(respReader),
		},
		requests:   bufio.NewReader(reqReader),
		responses:  respWriter,
		reqWriter:  reqWriter,
		respReader: respReader,
	}
	t.Cleanup(func() {
		_ = reqWriter.Close()
		_ = respWriter.Close()
		_ = respReader.Close()
	})
	return p
}

func (p *pipeRPC) readRequest(t *testing.T) map[string]any {
	t.Helper()
	line, err := p.requests.ReadBytes('\n')
	if err != nil {
		t.Fatalf("read RPC request: %v", err)
	}
	var request map[string]any
	if err := json.Unmarshal(line, &request); err != nil {
		t.Fatalf("decode RPC request: %v", err)
	}
	return request
}

func (p *pipeRPC) respond(t *testing.T, id any, result any) {
	t.Helper()
	payload, err := json.Marshal(map[string]any{
		"id": id, "ok": true, "result": result,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.responses.Write(append(payload, '\n')); err != nil {
		t.Fatalf("write RPC response: %v", err)
	}
}

func waitForRPCCondition(t *testing.T, check func() bool) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if check() {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatal("timed out waiting for RPC gate condition")
}

type rpcTestResult struct {
	raw json.RawMessage
	err error
}

func TestRPCForegroundPreemptsBackgroundSync(t *testing.T) {
	p := newPipeRPC(t)

	// Simulate an RPC already in flight so arrivals queue at the gate.
	p.client.mu.Lock()

	fg1 := make(chan rpcTestResult, 1)
	go func() {
		raw, err := p.client.call("fg-one", map[string]any{}, "alice")
		fg1 <- rpcTestResult{raw: raw, err: err}
	}()
	waitForRPCCondition(t, func() bool {
		p.client.gateMu.Lock()
		defer p.client.gateMu.Unlock()
		return p.client.fgPending == 1
	})

	bg := make(chan rpcTestResult, 1)
	go func() {
		raw, err := p.client.call("bg-chunk", map[string]any{}, "cve-sync")
		bg <- rpcTestResult{raw: raw, err: err}
	}()
	waitForRPCCondition(t, func() bool {
		p.client.gateMu.Lock()
		defer p.client.gateMu.Unlock()
		return p.client.bgWaiting == 1
	})

	p.client.mu.Unlock()

	req := p.readRequest(t)
	if req["method"] != "fg-one" {
		t.Fatalf("first RPC after foreground arrival = %v, want fg-one", req["method"])
	}

	// A second interactive request queues while the first is still running;
	// the background sync must remain parked until both foreground calls finish.
	fg2 := make(chan rpcTestResult, 1)
	go func() {
		raw, err := p.client.call("fg-two", map[string]any{}, "alice")
		fg2 <- rpcTestResult{raw: raw, err: err}
	}()
	waitForRPCCondition(t, func() bool {
		p.client.gateMu.Lock()
		defer p.client.gateMu.Unlock()
		return p.client.fgPending == 2
	})

	p.respond(t, req["id"], map[string]any{"n": 1})
	select {
	case res := <-fg1:
		if res.err != nil {
			t.Fatalf("fg-one failed: %v", res.err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for fg-one")
	}

	req = p.readRequest(t)
	if req["method"] != "fg-two" {
		t.Fatalf("second RPC = %v, want fg-two", req["method"])
	}
	p.respond(t, req["id"], map[string]any{"n": 2})
	select {
	case res := <-fg2:
		if res.err != nil {
			t.Fatalf("fg-two failed: %v", res.err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for fg-two")
	}

	req = p.readRequest(t)
	if req["method"] != "bg-chunk" || req["actor"] != "cve-sync" {
		t.Fatalf("background RPC = %v actor %v, want bg-chunk cve-sync",
			req["method"], req["actor"])
	}
	p.respond(t, req["id"], map[string]any{"chunk": true})
	select {
	case res := <-bg:
		if res.err != nil {
			t.Fatalf("background call failed: %v", res.err)
		}
		var result map[string]any
		if err := json.Unmarshal(res.raw, &result); err != nil || result["chunk"] != true {
			t.Fatalf("background result = %s (%v)", res.raw, err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for background call")
	}
}

func TestRPCBackgroundRunsWhenIdle(t *testing.T) {
	p := newPipeRPC(t)
	done := make(chan rpcTestResult, 1)
	go func() {
		raw, err := p.client.call("cve.import_file", map[string]any{},
			"cve-sync")
		done <- rpcTestResult{raw: raw, err: err}
	}()
	req := p.readRequest(t)
	if req["method"] != "cve.import_file" {
		t.Fatalf("method = %v, want cve.import_file", req["method"])
	}
	p.respond(t, req["id"], map[string]any{"ok": true})
	select {
	case res := <-done:
		if res.err != nil {
			t.Fatalf("background call failed: %v", res.err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for background call")
	}
}
