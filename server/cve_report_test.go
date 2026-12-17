package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestCVEReportRejectsInvalidFormat(t *testing.T) {
	s := &server{}
	request := httptest.NewRequest(http.MethodGet,
		"/api/v1/cve/report?format=xml", nil)
	recorder := httptest.NewRecorder()
	s.handleCVEReport(recorder, request)
	if recorder.Code != http.StatusBadRequest {
		t.Fatalf("invalid format status = %d, want 400", recorder.Code)
	}
	var body map[string]any
	if err := json.Unmarshal(recorder.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body["ok"] != false {
		t.Fatalf("unexpected body: %v", body)
	}
}

func TestCVEReportUnavailableWithoutRPC(t *testing.T) {
	s := &server{}
	request := httptest.NewRequest(http.MethodGet,
		"/api/v1/cve/report?format=pdf", nil)
	recorder := httptest.NewRecorder()
	s.handleCVEReport(recorder, request)
	if recorder.Code != http.StatusServiceUnavailable {
		t.Fatalf("unavailable status = %d, want 503", recorder.Code)
	}
}
