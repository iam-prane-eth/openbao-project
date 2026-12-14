package main

import (
	"context"
	"log"
	"net/http"
	"os"
	"strings"

	"github.com/rs/zerolog"
	"openbao-project/internal/config"
	"openbao-project/internal/controller"
	"openbao-project/internal/handler"
	"openbao-project/internal/metrics"
)

func main() {
	// Load configuration from env vars and flags.
	cfg, err := config.Load()
	if err != nil {
		log.Printf("ERROR: failed to load config: %v\n", err)
		os.Exit(1)
	}
	// Initialize a structured logger.
	//zerolog.TimeFieldFormat = cfg.LogTimeFormat
	logLevel, err := zerolog.ParseLevel(strings.ToLower(cfg.LogLevel))
	if err != nil {
		logLevel = zerolog.InfoLevel
	}
	logger := zerolog.New(os.Stderr).With().Timestamp().Logger().Level(logLevel)

	logger.Info().Msgf("LogLevel set to %s", logLevel.String())

	ctx := context.Background()
	otelMetrics, err := metrics.NewOTelMetrics(ctx)
	if err != nil {
		logger.Error().Err(err).Msg("failed to initialize otel metrics")
		os.Exit(1)
	}
	defer func() {
		if err := otelMetrics.Shutdown(context.Background()); err != nil {
			logger.Error().Err(err).Msg("otel metrics shutdown failed")
		}
	}()

	// Initialize reconciler (handles OpenBao automation steps)
	reconciler, err := controller.NewReconciler(cfg, logger, otelMetrics)
	if err != nil {
		logger.Error().Err(err).Msg("failed to initialize reconciler")
		os.Exit(1)
	}
	// Set up HTTP handler (metacontroller calls this)
	eventHandler := handler.NewHandler(reconciler, logger)

	http.HandleFunc("/sync", eventHandler.HandleSync)
	http.HandleFunc("/finalize", eventHandler.HandleFinalize)

	// Start the server.
	logger.Info().Msg("server started, listening on :8080")
	if err := http.ListenAndServe(":8080", nil); err != nil {
		logger.Error().Err(err).Msg("failed to start server — exiting")
		os.Exit(1)
	}
}
