package handler

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"openbao-project/internal/controller"
	v1alpha1 "openbao-project/pkg/apis/openbao-project/v1alpha1"

	"github.com/rs/zerolog"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

type mockReconciler struct {
	status           v1alpha1.OpenBaoNamespaceStatus
	reconcileErr     error
	cleanupErr       error
	bulkRotateResult controller.TcxBulkRotateResult
	bulkRotateCalled bool
}

func (m *mockReconciler) Reconcile(_ context.Context, _ *v1alpha1.OpenBaoNamespace) (v1alpha1.OpenBaoNamespaceStatus, error) {
	return m.status, m.reconcileErr
}

func (m *mockReconciler) Cleanup(_ context.Context, _ *v1alpha1.OpenBaoNamespace) error {
	return m.cleanupErr
}

func (m *mockReconciler) RotateAllTcxTokens(_ context.Context) controller.TcxBulkRotateResult {
	m.bulkRotateCalled = true
	return m.bulkRotateResult
}

func newTestHandler(rc controller.Reconciler) *HandlerService {
	return NewHandler(rc, zerolog.Nop())
}

func syncBody(t *testing.T, ob *v1alpha1.OpenBaoNamespace) *bytes.Buffer {
	t.Helper()
	b, err := json.Marshal(Request{Object: ob})
	if err != nil {
		t.Fatalf("failed to marshal request: %v", err)
	}
	return bytes.NewBuffer(b)
}

func minimalOBNamespace() *v1alpha1.OpenBaoNamespace {
	return &v1alpha1.OpenBaoNamespace{
		ObjectMeta: metav1.ObjectMeta{Name: "test-ns", Namespace: "default"},
	}
}

// HandleSync: JSON request/response and status codes.
func TestHandleSync(t *testing.T) {
	tests := []struct {
		name             string
		body             func() *bytes.Buffer
		reconciler       *mockReconciler
		wantStatusCode   int
		wantBodyContains string
		checkResponse    func(t *testing.T, resp Response)
	}{
		{
			name: "success — reconciler status is propagated",
			body: func() *bytes.Buffer { return syncBody(t, minimalOBNamespace()) },
			reconciler: &mockReconciler{
				status: v1alpha1.OpenBaoNamespaceStatus{Status: "Success"},
			},
			wantStatusCode: http.StatusOK,
			checkResponse: func(t *testing.T, resp Response) {
				if resp.Status == nil {
					t.Fatal("expected non-nil Status")
				}
				if resp.Status.Status != "Success" {
					t.Errorf("Status = %q, want Success", resp.Status.Status)
				}
			},
		},
		{
			name: "success — URL and memberships are propagated",
			body: func() *bytes.Buffer { return syncBody(t, minimalOBNamespace()) },
			reconciler: &mockReconciler{
				status: v1alpha1.OpenBaoNamespaceStatus{
					Status:     "Success",
					URL:        "https://openbao.example.com/ui/vault/auth?namespace=test-ns",
					IngressVIP: "10.0.0.1",
					Memberships: []v1alpha1.MembershipStatus{
						{Name: "alice@example.com", Status: "Success"},
					},
				},
			},
			wantStatusCode: http.StatusOK,
			checkResponse: func(t *testing.T, resp Response) {
				if resp.Status == nil {
					t.Fatal("expected non-nil Status")
				}
				if resp.Status.URL == "" {
					t.Error("expected non-empty URL in status")
				}
				if resp.Status.IngressVIP != "10.0.0.1" {
					t.Errorf("IngressVIP = %q, want 10.0.0.1", resp.Status.IngressVIP)
				}
				if len(resp.Status.Memberships) != 1 {
					t.Errorf("Memberships len = %d, want 1", len(resp.Status.Memberships))
				}
			},
		},
		{
			name: "reconcile error — handler overrides status to Failed",
			body: func() *bytes.Buffer { return syncBody(t, minimalOBNamespace()) },
			reconciler: &mockReconciler{
				reconcileErr: errors.New("openbao unavailable"),
			},
			wantStatusCode: http.StatusOK,
			checkResponse: func(t *testing.T, resp Response) {
				if resp.Status == nil {
					t.Fatal("expected non-nil Status")
				}
				if resp.Status.Status != "Failed" {
					t.Errorf("Status = %q, want Failed", resp.Status.Status)
				}
			},
		},
		{
			name:             "malformed JSON body returns 400",
			body:             func() *bytes.Buffer { return bytes.NewBufferString("{bad json}") },
			reconciler:       &mockReconciler{},
			wantStatusCode:   http.StatusBadRequest,
			wantBodyContains: "invalid JSON",
		},
		{
			name:             "empty body returns 400",
			body:             func() *bytes.Buffer { return bytes.NewBuffer(nil) },
			reconciler:       &mockReconciler{},
			wantStatusCode:   http.StatusBadRequest,
			wantBodyContains: "invalid JSON",
		},
		{
			name:             "null object in request returns 400",
			body:             func() *bytes.Buffer { return bytes.NewBufferString(`{"object": null}`) },
			reconciler:       &mockReconciler{},
			wantStatusCode:   http.StatusBadRequest,
			wantBodyContains: "missing object",
		},
		{
			name:             "request with no object field returns 400",
			body:             func() *bytes.Buffer { return bytes.NewBufferString(`{}`) },
			reconciler:       &mockReconciler{},
			wantStatusCode:   http.StatusBadRequest,
			wantBodyContains: "missing object",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			h := newTestHandler(tc.reconciler)
			w := httptest.NewRecorder()
			r := httptest.NewRequest(http.MethodPost, "/sync", tc.body())

			h.HandleSync(w, r)

			if w.Code != tc.wantStatusCode {
				t.Errorf("status code = %d, want %d", w.Code, tc.wantStatusCode)
			}
			if tc.wantBodyContains != "" {
				if body := w.Body.String(); !strings.Contains(body, tc.wantBodyContains) {
					t.Errorf("response body %q does not contain %q", body, tc.wantBodyContains)
				}
			}
			if tc.checkResponse != nil {
				var resp Response
				if err := json.NewDecoder(w.Body).Decode(&resp); err != nil {
					t.Fatalf("failed to decode response: %v", err)
				}
				tc.checkResponse(t, resp)
			}
		})
	}
}

func TestHandleSync_BulkTcxRotate(t *testing.T) {
	rc := &mockReconciler{
		bulkRotateResult: controller.TcxBulkRotateResult{
			Rotated: 2,
			Failed:  1,
			Errors:  []string{"default/bad: boom"},
		},
	}
	h := newTestHandler(rc)
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/sync?rotate-tcx-token=true", nil)
	h.HandleSync(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", w.Code)
	}
	if !rc.bulkRotateCalled {
		t.Fatal("expected RotateAllTcxTokens to be called")
	}
	var got controller.TcxBulkRotateResult
	if err := json.NewDecoder(w.Body).Decode(&got); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if got.Rotated != 2 || got.Failed != 1 || len(got.Errors) != 1 {
		t.Fatalf("got %+v", got)
	}
}

// HandleFinalize: cleanup and finalized flag.
func TestHandleFinalize(t *testing.T) {
	tests := []struct {
		name             string
		body             func() *bytes.Buffer
		reconciler       *mockReconciler
		wantStatusCode   int
		wantBodyContains string
		checkResponse    func(t *testing.T, resp Response)
	}{
		{
			name:           "success — Finalized is true",
			body:           func() *bytes.Buffer { return syncBody(t, minimalOBNamespace()) },
			reconciler:     &mockReconciler{},
			wantStatusCode: http.StatusOK,
			checkResponse: func(t *testing.T, resp Response) {
				if !resp.Finalized {
					t.Error("Finalized should be true on success")
				}
				if resp.Status != nil {
					t.Error("Status should be nil on successful finalization")
				}
			},
		},
		{
			name: "cleanup error — returns 500 with error message",
			body: func() *bytes.Buffer { return syncBody(t, minimalOBNamespace()) },
			reconciler: &mockReconciler{
				cleanupErr: errors.New("namespace deletion failed"),
			},
			wantStatusCode:   http.StatusInternalServerError,
			wantBodyContains: "namespace deletion failed",
		},
		{
			name:             "malformed JSON body returns 400",
			body:             func() *bytes.Buffer { return bytes.NewBufferString("not json") },
			reconciler:       &mockReconciler{},
			wantStatusCode:   http.StatusBadRequest,
			wantBodyContains: "invalid JSON",
		},
		{
			name:             "empty body returns 400",
			body:             func() *bytes.Buffer { return bytes.NewBuffer(nil) },
			reconciler:       &mockReconciler{},
			wantStatusCode:   http.StatusBadRequest,
			wantBodyContains: "invalid JSON",
		},
		{
			name:             "null object in request returns 400",
			body:             func() *bytes.Buffer { return bytes.NewBufferString(`{"object": null}`) },
			reconciler:       &mockReconciler{},
			wantStatusCode:   http.StatusBadRequest,
			wantBodyContains: "missing object",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			h := newTestHandler(tc.reconciler)
			w := httptest.NewRecorder()
			r := httptest.NewRequest(http.MethodPost, "/finalize", tc.body())

			h.HandleFinalize(w, r)

			if w.Code != tc.wantStatusCode {
				t.Errorf("status code = %d, want %d", w.Code, tc.wantStatusCode)
			}
			if tc.wantBodyContains != "" {
				if body := w.Body.String(); !strings.Contains(body, tc.wantBodyContains) {
					t.Errorf("response body %q does not contain %q", body, tc.wantBodyContains)
				}
			}
			if tc.checkResponse != nil {
				var resp Response
				if err := json.NewDecoder(w.Body).Decode(&resp); err != nil {
					t.Fatalf("failed to decode response: %v", err)
				}
				tc.checkResponse(t, resp)
			}
		})
	}
}

// writeJSON: Content-Type and JSON body.
func TestWriteJSON(t *testing.T) {
	tests := []struct {
		name           string
		response       interface{}
		statusCode     int
		wantStatusCode int
	}{
		{
			name:           "writes 200 with finalized response",
			response:       Response{Finalized: true},
			statusCode:     http.StatusOK,
			wantStatusCode: http.StatusOK,
		},
		{
			name: "writes 200 with status response",
			response: Response{
				Status: &v1alpha1.OpenBaoNamespaceStatus{Status: "Success"},
			},
			statusCode:     http.StatusOK,
			wantStatusCode: http.StatusOK,
		},
		{
			name:           "propagates non-200 status code",
			response:       Response{Finalized: false},
			statusCode:     http.StatusInternalServerError,
			wantStatusCode: http.StatusInternalServerError,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			h := newTestHandler(&mockReconciler{})
			w := httptest.NewRecorder()

			h.writeJSON(w, tc.response, tc.statusCode)

			if w.Code != tc.wantStatusCode {
				t.Errorf("status code = %d, want %d", w.Code, tc.wantStatusCode)
			}
			if ct := w.Header().Get("Content-Type"); ct != "application/json" {
				t.Errorf("Content-Type = %q, want application/json", ct)
			}
			var decoded Response
			if err := json.NewDecoder(w.Body).Decode(&decoded); err != nil {
				t.Errorf("response body is not valid JSON: %v", err)
			}
		})
	}
}
