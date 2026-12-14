package handler

import (
	"encoding/json"
	"net/http"
	"strings"

	"github.com/rs/zerolog"
	"openbao-project/internal/controller"
	v1alpha1 "openbao-project/pkg/apis/openbao-project/v1alpha1"
)

const rotateTcxTokenQuery = "rotate-tcx-token"

type Request struct {
	Object *v1alpha1.OpenBaoNamespace `json:"object,omitempty"`
}

type Response struct {
	Status    *v1alpha1.OpenBaoNamespaceStatus `json:"status,omitempty"`
	Finalized bool                             `json:"finalized,omitempty"`
}

type HandlerService struct {
	logger     zerolog.Logger
	reconciler controller.Reconciler
}

func NewHandler(rc controller.Reconciler, l zerolog.Logger) *HandlerService {
	return &HandlerService{
		reconciler: rc,
		logger:     l,
	}
}

func (h *HandlerService) HandleSync(w http.ResponseWriter, r *http.Request) {
	h.logger.Info().Str("method", r.Method).Str("path", r.URL.Path).Str("raw_query", r.URL.RawQuery).Msg("received sync request")

	if strings.EqualFold(r.URL.Query().Get(rotateTcxTokenQuery), "true") {
		h.handleBulkTcxRotate(w, r)
		return
	}

	var request Request
	if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
		h.logger.Error().Err(err).Msg("failed to decode sync request body")
		http.Error(w, "invalid JSON: "+err.Error(), http.StatusBadRequest)
		return
	}

	ob := request.Object
	if ob == nil {
		http.Error(w, "missing object in request", http.StatusBadRequest)
		return
	}
	status, err := h.reconciler.Reconcile(r.Context(), ob)
	if err != nil {
		h.logger.Error().Err(err).Str("namespace", ob.Name).Msg("Reconcile failed")
		status.Status = "Failed"
	}

	h.logger.Info().Msg("Setting Response status")
	response := Response{Status: &status}
	h.writeJSON(w, response, http.StatusOK)
	h.logger.Info().Msg("Request Processed sucessfully")
}

func (h *HandlerService) handleBulkTcxRotate(w http.ResponseWriter, r *http.Request) {
	h.logger.Info().Msg("bulk TCX token rotate requested via sync query param")
	result := h.reconciler.RotateAllTcxTokens(r.Context())
	// Always 200 so PingSource does not retry the whole list; failures are in the body/logs.
	h.writeJSON(w, result, http.StatusOK)
	h.logger.Info().
		Int("rotated", result.Rotated).
		Int("failed", result.Failed).
		Msg("bulk TCX token rotate response written")
}

func (h *HandlerService) HandleFinalize(w http.ResponseWriter, r *http.Request) {
	h.logger.Info().Str("method", r.Method).Str("path", r.URL.Path).Msg("received finalize request")
	var request Request

	if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
		h.logger.Error().Err(err).Msg("failed to decode finalize request body")
		http.Error(w, "invalid JSON: "+err.Error(), http.StatusBadRequest)
		return
	}

	ob := request.Object
	if ob == nil {
		http.Error(w, "missing object in finalize request", http.StatusBadRequest)
		return
	}
	if err := h.reconciler.Cleanup(r.Context(), ob); err != nil {
		h.logger.Error().Err(err).Msg("Cleanup failed")
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

	response := &Response{Finalized: true}
	h.writeJSON(w, response, http.StatusOK)
}

func (h *HandlerService) writeJSON(w http.ResponseWriter, data interface{}, statusCode int) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(statusCode)
	if err := json.NewEncoder(w).Encode(data); err != nil {
		h.logger.Error().Err(err).Msg("Failed to encode response")
	}
}
