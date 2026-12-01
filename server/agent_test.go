package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func validAgentHost() agentHost {
	return agentHost{
		DisplayName:   "app01",
		Hostname:      "app01",
		MachineID:     "machine-1",
		OSFamily:      "linux",
		OSName:        "Ubuntu",
		OSVersion:     "24.04",
		Architecture:  "x86_64",
		AgentVersion:  "0.7.0",
		IPAddress:     "10.20.0.10",
		SerialNumber:  "SN-0001",
		CPUCores:      8,
		MemoryMB:      16384,
		KernelVersion: "6.8.0",
	}
}

type countingBody struct {
	reads int
}

func (b *countingBody) Read([]byte) (int, error) {
	b.reads++
	return 0, io.EOF
}

func (b *countingBody) Close() error {
	return nil
}

func TestAgentReportAuthenticatesBeforeReadingBody(t *testing.T) {
	requests, requestsWriter := io.Pipe()
	responsesReader, responsesWriter := io.Pipe()
	defer requests.Close()
	defer requestsWriter.Close()
	defer responsesReader.Close()
	defer responsesWriter.Close()

	rpc := &rpcClient{stdin: requestsWriter, stdout: bufio.NewReader(responsesReader)}
	go func() {
		scanner := bufio.NewScanner(requests)
		for scanner.Scan() {
			var call map[string]any
			if err := json.Unmarshal(scanner.Bytes(), &call); err != nil {
				return
			}
			id := call["id"]
			method, _ := call["method"].(string)
			if method == "agents.auth" {
				fmt.Fprintf(responsesWriter,
					`{"id":%v,"ok":false,"error":{"code":"auth","message":"invalid token"}}`+"\n",
					id)
				continue
			}
			fmt.Fprintf(responsesWriter, `{"id":%v,"ok":true,"result":{}}`+"\n", id)
		}
	}()

	s := &server{
		rpc:              rpc,
		state:            authState{Users: []userRecord{{ID: "user-1", Username: "admin"}}},
		agentReportIP:    newAttemptLimiter(10, time.Minute),
		agentReportToken: newAttemptLimiter(10, time.Minute),
	}
	body := &countingBody{}
	request := httptest.NewRequest("POST", "/api/v1/agent/report", body)
	request.RemoteAddr = "127.0.0.1:12345"
	request.Header.Set("Authorization", "Bearer "+strings.Repeat("ab", 32))
	recorder := httptest.NewRecorder()

	s.handleAgentReport(recorder, request)

	if recorder.Code != 401 {
		t.Fatalf("status = %d, want 401", recorder.Code)
	}
	if body.reads != 0 {
		t.Fatalf("request body was read %d time(s) before token authentication", body.reads)
	}
}

func TestAgentHostValidation(t *testing.T) {
	host := validAgentHost()
	if err := host.validate(); err != nil {
		t.Fatalf("valid host rejected: %v", err)
	}
	host.Hostname = "bad\nhost"
	if err := host.validate(); err == nil {
		t.Fatal("control character accepted")
	}
	host = validAgentHost()
	host.IPAddress = "not-an-ip"
	if err := host.validate(); err == nil {
		t.Fatal("invalid IP address accepted")
	}
	host = validAgentHost()
	host.CPUCores = -1
	if err := host.validate(); err == nil {
		t.Fatal("negative CPU count accepted")
	}
	host = agentHost{}
	if err := host.validate(); err == nil {
		t.Fatal("empty host accepted")
	}
	if agentTextOK("a\u202eb", 10) {
		t.Fatal("Unicode format character accepted")
	}
}

func TestAgentReportValidation(t *testing.T) {
	report := agentReportRequest{
		Host: validAgentHost(),
		Apps: []agentApp{
			{Key: "deb:bash:amd64", Name: "bash", Version: "5.2", SizeKB: 10},
		},
	}
	if err := report.validate(); err != nil {
		t.Fatalf("valid report rejected: %v", err)
	}
	report.Apps[0].Key = ""
	if err := report.validate(); err == nil {
		t.Fatal("missing app key accepted")
	}
	report.Apps[0].Key = "deb:bash:amd64"
	report.Apps[0].Name = strings.Repeat("x", 512)
	if err := report.validate(); err == nil {
		t.Fatal("oversized app name accepted")
	}
	report.Apps = make([]agentApp, agentMaxApps+1)
	if err := report.validate(); err == nil {
		t.Fatal("oversized application list accepted")
	}
}

func TestAgentTokenFormat(t *testing.T) {
	if !validAgentToken(strings.Repeat("ab", 32)) {
		t.Fatal("valid token rejected")
	}
	if validAgentToken("abc") {
		t.Fatal("short token accepted")
	}
	if validAgentToken(strings.Repeat("zz", 32)) {
		t.Fatal("non-hex token accepted")
	}
}

func TestAgentCredentialKeyDoesNotExposeToken(t *testing.T) {
	token := strings.Repeat("ab", 32)
	key := agentCredentialKey(token)
	if key == "" || strings.Contains(key, token) || len(key) != 16 {
		t.Fatalf("credential key = %q", key)
	}
}

func TestBearerToken(t *testing.T) {
	token := strings.Repeat("ab", 32)
	for _, header := range []string{"Bearer " + token, "bearer " + token} {
		request := httptest.NewRequest("POST", "/api/v1/agent/report", nil)
		request.Header.Set("Authorization", header)
		if got := bearerToken(request); got != token {
			t.Fatalf("bearerToken(%q) = %q", header, got)
		}
	}
	for _, header := range []string{"", "Basic abc", "Bearer"} {
		request := httptest.NewRequest("POST", "/api/v1/agent/report", nil)
		if header != "" {
			request.Header.Set("Authorization", header)
		}
		if got := bearerToken(request); got != "" {
			t.Fatalf("bearerToken(%q) = %q, want empty", header, got)
		}
	}
	request := httptest.NewRequest("POST", "/api/v1/agent/report", nil)
	request.Header.Set("Authorization", "Bearer short")
	if got := bearerToken(request); got != "short" {
		t.Fatalf("bearerToken(short) = %q", got)
	}
	if validAgentToken("short") {
		t.Fatal("short bearer token accepted by format validation")
	}
}
