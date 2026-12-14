package metrics

import "context"

// Metrics records openbao-project automation error metrics.
type Metrics interface {
	RecordReconcileError(ctx context.Context, openbaoNamespace string)
	RecordMembershipReconcileError(ctx context.Context, openbaoNamespace, membership string)
	Shutdown(ctx context.Context) error
}

type noopMetrics struct{}

func (noopMetrics) RecordReconcileError(context.Context, string)              {}
func (noopMetrics) RecordMembershipReconcileError(context.Context, string, string) {}
func (noopMetrics) Shutdown(context.Context) error                 { return nil }

// Noop returns a Metrics implementation that discards all recordings.
func Noop() Metrics { return noopMetrics{} }
