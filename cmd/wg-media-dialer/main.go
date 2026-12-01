// Command wg-media-dialer is the media plane of one device: it listens on TCP
// (RTSP from a mediamtx relay) and splices every connection through ONE shared
// hub session to the device's nvr-live service. See package mediadialer.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/teknoir/wg-tunnel/pkg/api"
	"github.com/teknoir/wg-tunnel/pkg/mediadialer"
	"github.com/teknoir/wg-tunnel/pkg/version"
	"github.com/teknoir/wg-tunnel/pkg/wgclient"
)

func main() {
	if len(os.Args) > 1 && (os.Args[1] == "version" || os.Args[1] == "--version") {
		fmt.Println(version.Version)
		return
	}
	if err := run(os.Args[1:]); err != nil {
		slog.New(slog.NewJSONHandler(os.Stderr, nil)).Error("wg-media-dialer failed", "err", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	fs := flag.NewFlagSet("wg-media-dialer", flag.ContinueOnError)
	var (
		hubURL     = fs.String("hub-url", "http://wg-hub.teknoir-ztna.svc.cluster.local:8081", "hub internal session API")
		namespace  = fs.String("namespace", "", "teamspace of the device (required)")
		device     = fs.String("device", "", "name of the device (required)")
		service    = fs.String("service", api.ServiceNVRLiveID, "media service id on the device")
		tokenFile  = fs.String("token-file", "/var/run/ztna-media/token", "projected service account token (audience teknoir-ztna-media)")
		listen     = fs.String("listen", ":8554", "TCP address to accept RTSP connections on")
		healthAddr = fs.String("health", ":8096", "address of the health and metrics server")
		idle       = fs.Duration("idle-close", 60*time.Second, "close the hub session after this long without connections")
		dialTime   = fs.Duration("dial-timeout", 10*time.Second, "time one connection may wait for the session and its dial")
		level      = fs.String("log-level", "info", "debug, info, warn or error")
	)
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("unexpected argument %q", fs.Arg(0))
	}
	if *namespace == "" || *device == "" {
		return errors.New("--namespace and --device are required")
	}
	var lvl slog.Level
	if err := lvl.UnmarshalText([]byte(*level)); err != nil {
		lvl = slog.LevelInfo
	}
	log := slog.New(slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{Level: lvl}))
	slog.SetDefault(log)

	create, err := mediadialer.WGSessionFactory(mediadialer.FactoryConfig{
		HubURL: *hubURL, Namespace: *namespace, Device: *device, Service: *service,
		TokenFile: *tokenFile, Version: version.Version,
		WGOptions: func(o *wgclient.Options) {
			o.Logger = log.With("component", "wgclient")
		},
	})
	if err != nil {
		return fmt.Errorf("invalid configuration: %w", err)
	}
	met := mediadialer.NewMetrics(nil)
	d, err := mediadialer.New(mediadialer.Config{
		Create:      create,
		IdleClose:   *idle,
		DialTimeout: *dialTime,
		Log:         log,
		Metrics:     met,
	})
	if err != nil {
		return err
	}
	defer func() { _ = d.Close() }()

	ln, err := net.Listen("tcp", *listen)
	if err != nil {
		return fmt.Errorf("cannot listen on %s: %w", *listen, err)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK) // the listener is bound; the hub is not needed
	})
	mux.Handle("/metrics", met.Handler())
	hsrv := &http.Server{Addr: *healthAddr, Handler: mux, ReadHeaderTimeout: 5 * time.Second}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	errc := make(chan error, 2)
	go func() { errc <- hsrv.ListenAndServe() }()
	go func() { errc <- d.Serve(ctx, ln) }()
	log.Info("wg-media-dialer starting", "version", version.Version, "namespace", *namespace, "device", *device,
		"service", *service, "listen", *listen, "health", *healthAddr)

	pending := 2
	var serveErr error
	record := func(err error) {
		if err != nil && !errors.Is(err, http.ErrServerClosed) && serveErr == nil {
			serveErr = err
		}
	}
	select {
	case <-ctx.Done():
		log.Info("shutting down")
	case err := <-errc:
		pending--
		record(err)
	}
	stop()
	_ = d.Close()
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = hsrv.Shutdown(shutdownCtx)
	// Reap the backend that did not return first.
	for pending > 0 {
		select {
		case err := <-errc:
			pending--
			record(err)
		case <-shutdownCtx.Done():
			return serveErr
		}
	}
	return serveErr
}
