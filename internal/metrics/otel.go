// OpenBao project automation: push reconcile error metrics to the cluster collector via OTLP.
package metrics

import (
	"context"
	"fmt"
	"os"
	"time"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/exporters/otlp/otlpmetric/otlpmetricgrpc"
	"go.opentelemetry.io/otel/metric"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/resource"
	semconv "go.opentelemetry.io/otel/semconv/v1.21.0"
)

const otelExportInterval = 2 * time.Second

const attrOpenBaoNamespace = "openbao_namespace"

type OTelMetrics struct {
	reconcileErrorsTotal           metric.Int64Counter
	membershipReconcileErrorsTotal metric.Int64Counter
	provider                       *sdkmetric.MeterProvider
}

func NewOTelMetrics(ctx context.Context) (*OTelMetrics, error) {
	endpoint := os.Getenv("OTEL_COLLECTOR_ENDPOINT")
	if endpoint == "" {
		return nil, fmt.Errorf("OTEL_COLLECTOR_ENDPOINT environment variable is not set")
	}

	res, err := resource.New(ctx,
		resource.WithAttributes(semconv.ServiceName("openbao-project")),
	)
	if err != nil {
		return nil, fmt.Errorf("create otel resource: %w", err)
	}

	metricExp, err := otlpmetricgrpc.New(ctx,
		otlpmetricgrpc.WithInsecure(),
		otlpmetricgrpc.WithEndpoint(endpoint),
	)
	if err != nil {
		return nil, fmt.Errorf("create otlp metric exporter: %w", err)
	}

	provider := sdkmetric.NewMeterProvider(
		sdkmetric.WithResource(res),
		sdkmetric.WithReader(sdkmetric.NewPeriodicReader(metricExp, sdkmetric.WithInterval(otelExportInterval))),
	)
	otel.SetMeterProvider(provider)

	meter := provider.Meter("openbao-project")
	m := &OTelMetrics{provider: provider}

	m.reconcileErrorsTotal, err = meter.Int64Counter("openbao_project_reconcile_errors_total",
		metric.WithDescription("Failed OpenBao namespace automation reconcile runs"))
	if err != nil {
		return nil, err
	}
	m.membershipReconcileErrorsTotal, err = meter.Int64Counter("openbao_project_membership_reconcile_errors_total",
		metric.WithDescription("Failed OpenBao namespace membership reconcile runs"))
	if err != nil {
		return nil, err
	}

	return m, nil
}

func (m *OTelMetrics) Shutdown(ctx context.Context) error {
	if m.provider == nil {
		return nil
	}
	return m.provider.Shutdown(ctx)
}

func (m *OTelMetrics) RecordReconcileError(ctx context.Context, openbaoNamespace string) {
	m.reconcileErrorsTotal.Add(ctx, 1, metric.WithAttributes(
		attribute.String(attrOpenBaoNamespace, openbaoNamespace),
	))
}

func (m *OTelMetrics) RecordMembershipReconcileError(ctx context.Context, openbaoNamespace, membership string) {
	m.membershipReconcileErrorsTotal.Add(ctx, 1, metric.WithAttributes(
		attribute.String(attrOpenBaoNamespace, openbaoNamespace),
		attribute.String("membership", membership),
	))
}
