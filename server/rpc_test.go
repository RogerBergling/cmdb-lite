package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"testing"
	"time"
)

func TestRPCChildHelper(t *testing.T) {
	if os.Getenv("CMDB_RPC_TEST_HELPER") != "1" {
		return
	}
	reader := bufio.NewReader(os.Stdin)
	opened := false
	for {
		line, err := reader.ReadBytes('\n')
		if err != nil {
			os.Exit(0)
		}
		var request struct {
			ID     int            `json:"id"`
			Method string         `json:"method"`
			Params map[string]any `json:"params"`
		}
		if err := json.Unmarshal(line, &request); err != nil {
			os.Exit(2)
		}
		respond := func(result any) {
			payload, _ := json.Marshal(map[string]any{
				"id": request.ID, "ok": true, "result": result,
			})
			_, _ = fmt.Fprintf(os.Stdout, "%s\n", payload)
		}
		respondError := func(code, message string) {
			payload, _ := json.Marshal(map[string]any{
				"id": request.ID, "ok": false,
				"error": map[string]any{"code": code, "message": message},
			})
			_, _ = fmt.Fprintf(os.Stdout, "%s\n", payload)
		}
		switch request.Method {
		case "db.open":
			opened = true
			respond(map[string]any{"migrated": false})
		case "ping":
			if !opened {
				respondError("database", "database is not open")
				continue
			}
			respond(map[string]any{"method": "ping"})
		case "arm-exit":
			respond(map[string]any{"armed": true})
			go func() {
				time.Sleep(150 * time.Millisecond)
				os.Exit(0)
			}()
		case "die":
			os.Exit(1)
		default:
			respond(map[string]any{"method": request.Method})
		}
	}
}

func TestRPCReconnectAfterChildExit(t *testing.T) {
	t.Setenv("CMDB_RPC_TEST_HELPER", "1")
	client, err := startRPCCommand(os.Args[0], "-test.run=TestRPCChildHelper")
	if err != nil {
		t.Fatal(err)
	}
	defer client.close()
	if _, err := client.call("db.open", map[string]any{
		"path": "test.cmdb", "passphrase": "test",
	}, "system"); err != nil {
		t.Fatal(err)
	}
	client.setReconnect("test.cmdb", "test")

	checkPing := func() {
		t.Helper()
		raw, err := client.call("ping", map[string]any{}, "test")
		if err != nil {
			t.Fatalf("ping failed: %v", err)
		}
		var result map[string]any
		if err := json.Unmarshal(raw, &result); err != nil || result["method"] != "ping" {
			t.Fatalf("ping result = %s (%v)", raw, err)
		}
	}
	checkPing()

	// The request reaches the child and it exits before responding.
	if _, err := client.call("die", map[string]any{}, "test"); err == nil {
		t.Fatal("die call unexpectedly succeeded")
	}
	checkPing()

	// The child exits while idle, so the next write hits a broken pipe.
	if _, err := client.call("arm-exit", map[string]any{}, "test"); err != nil {
		t.Fatalf("arm-exit failed: %v", err)
	}
	time.Sleep(350 * time.Millisecond)
	checkPing()
}
