package server

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"syscall"
	"time"

	"github.com/jateeter/RealityEngine_GO/internal/engine"
	"github.com/jateeter/RealityEngine_GO/internal/instance"
	"github.com/jateeter/RealityEngine_GO/internal/lanetls"
	"github.com/jateeter/RealityEngine_GO/internal/pe"
	"github.com/jateeter/RealityEngine_GO/internal/surface"
)

const version = "0.0.3-dev"

// Run starts a component's service (surface.RE or surface.PE) until the
// context is cancelled.
func Run(ctx context.Context, component, portVariable string) error {
	port, err := portFromEnv(portVariable)
	if err != nil {
		return err
	}
	// The lane's TLS material is read first: a partial or unreadable set
	// refuses to start, and never falls back to plaintext.
	material, err := lanetls.FromEnvironment()
	if err != nil {
		return err
	}
	var serverTLS *tls.Config
	if material != nil {
		if serverTLS, err = material.Server(); err != nil {
			return err
		}
	}
	h, err := handler(component)
	if err != nil {
		return err
	}

	host, err := bindHost(serverTLS != nil)
	if err != nil {
		return err
	}
	address := net.JoinHostPort(host, port)
	listener, err := net.Listen("tcp", address)
	if err != nil {
		return fmt.Errorf("listen on %s: %w", address, err)
	}
	scheme := "http"
	if serverTLS != nil {
		listener, scheme = tls.NewListener(listener, serverTLS), "https"
	}
	log.Printf("bootstrap service listening on %s://%s", scheme, listener.Addr())
	return serve(ctx, listener, h)
}

// bindHost is the address the listener binds: RE_BIND_HOST, default
// 127.0.0.1 (RealityEngine_CI#968).
//
// Off the TLS lane any IP literal is allowed, so a container can publish the
// engine (0.0.0.0) and a host's containers can reach a native one. On the lane
// it must be a loopback address: crypto/tls cannot restrict TLS 1.3 suites, so
// a Go listener is never the public one there. RealityEngine_CI's
// lib/tls_front.py serves the profile in front of it (Go#6;
// TRANSPORT_SECURITY.md, Go services), and a non-loopback bind refuses to
// start rather than expose a listener outside the profile.
func bindHost(laneTLS bool) (string, error) {
	value := os.Getenv("RE_BIND_HOST")
	if value == "" {
		return "127.0.0.1", nil
	}
	ip := net.ParseIP(value)
	if ip == nil {
		return "", fmt.Errorf("RE_BIND_HOST must be an IP address, got %q", value)
	}
	if laneTLS && !ip.IsLoopback() {
		return "", fmt.Errorf("RE_BIND_HOST=%s with lane TLS on: a Go listener stays on loopback behind the TLS front (RealityEngine_GO#6)", value)
	}
	return value, nil
}

func portFromEnv(name string) (string, error) {
	value := os.Getenv(name)
	if value == "" {
		return "", fmt.Errorf("%s must be set to a port from 1 to 65535", name)
	}
	for _, c := range value {
		if c < '0' || c > '9' {
			return "", fmt.Errorf("%s must be a port from 1 to 65535, got %q", name, value)
		}
	}
	port, err := strconv.Atoi(value)
	if err != nil || port < 1 || port > 65535 {
		return "", fmt.Errorf("%s must be a port from 1 to 65535, got %q", name, value)
	}
	return strconv.Itoa(port), nil
}

// NewHandler builds the HTTP handler for component ("RE" or "PE") using env config.
func NewHandler(component string) (http.Handler, error) {
	return handler(component)
}

// handler serves the component's implemented routes and answers every other
// route the specification defines for it with the 501 unsupported envelope
// (SURFACE_SPEC "An unimplemented route answers unsupported"). Any other path
// is a plain 404.
func handler(component string) (http.Handler, error) {
	layers := surface.Layers(component)
	if layers == nil {
		return nil, fmt.Errorf("unknown component %q", component)
	}
	inv, err := surface.Load()
	if err != nil {
		return nil, err
	}
	health := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(w).Encode(struct {
			Status    string `json:"status"`
			Timestamp int64  `json:"timestamp"`
			Version   string `json:"version"`
		}{"healthy", time.Now().UnixMilli(), version}); err != nil {
			log.Printf("write health response: %v", err)
		}
	})
	handlers := map[string]http.Handler{}
	// contractRoutes are routes another contract defines and SURFACE_SPEC.md
	// does not list, keyed "METHOD /path": the PE's GET /api/metrics
	// (docs/PE_METRICS_CONTRACT.md). They are served ahead of the router.
	contractRoutes := map[string]http.Handler{}
	// The participant clock this process ticks on every receive and send
	// (RealityEngine_CI#600): the RE's instance clock, or the PE's own.
	var clock *instance.Clock
	switch component {
	case surface.RE:
		handlers["RE GET /api/health"] = health
		eng, err := engine.FromEnvironment()
		if err != nil {
			return nil, err
		}
		clock = eng.InstanceClock()
		// The K-line store's budget warnings, when there are any: an unexported
		// population is kept, never dropped, and the store still writes, so
		// status stays (SURFACE_SPEC "The K-line store").
		handlers["RE GET /api/health"] = http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			body := map[string]any{"status": "healthy", "timestamp": time.Now().UnixMilli(), "version": version}
			if warnings := eng.KlineWarnings(); len(warnings) > 0 {
				body["warnings"] = warnings
			}
			writeJSON(w, http.StatusOK, body)
		})
		for id, h := range machineRoutes(eng) {
			handlers[id] = h
		}
		handlers["RE POST /api/machines/:id/prepare"] = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			key := r.PathValue("id")
			body, err := jsonBody(r)
			if err != nil {
				writeError(w, err)
				return
			}
			out, err := eng.Prepare(key, body)
			if err != nil {
				writeError(w, err)
				return
			}
			writeJSON(w, http.StatusOK, out)
		})
		handlers["RE GET /api/machines/:id/prepared"] = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			key := r.PathValue("id")
			out, err := eng.Prepared(key)
			if err != nil {
				writeError(w, err)
				return
			}
			writeJSON(w, http.StatusOK, out)
		})
		handlers["RE POST /api/machines/:id/swap"] = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			key := r.PathValue("id")
			body, err := jsonBody(r)
			if err != nil {
				writeError(w, err)
				return
			}
			out, err := eng.Swap(key, body)
			if err != nil {
				writeError(w, err)
				return
			}
			writeJSON(w, http.StatusOK, out)
		})
		// Domain fail-safe vector (s_safe, GOV-R25; SURFACE_SPEC.md).
		contractRoutes["GET /api/engine/failsafe"] = http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			writeJSON(w, http.StatusOK, eng.FailSafe())
		})
		contractRoutes["PUT /api/engine/failsafe"] = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			body, err := jsonBody(r)
			if err != nil {
				writeError(w, err)
				return
			}
			out, err := eng.SetFailSafe(body)
			if err != nil {
				writeError(w, err)
				return
			}
			writeJSON(w, http.StatusOK, out)
		})
		contractRoutes["POST /api/engine/failsafe/activate"] = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			body, _ := jsonBody(r)
			out, err := eng.ActivateFailSafe(body)
			if err != nil {
				writeError(w, err)
				return
			}
			writeJSON(w, http.StatusOK, out)
		})
		contractRoutes["POST /api/engine/failsafe/release"] = http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			writeJSON(w, http.StatusOK, eng.ReleaseFailSafe())
		})
	case surface.PE:
		handlers["PE GET /api/health"] = health
		material, err := lanetls.FromEnvironment()
		if err != nil {
			return nil, err
		}
		var clientTLS *tls.Config
		if material != nil {
			if clientTLS, err = material.Client(); err != nil {
				return nil, err
			}
		}
		perception, err := pe.FromEnvironment(clientTLS)
		if err != nil {
			return nil, err
		}
		clock = perception.Clock()
		// The ISRE composition store's budget warnings, when there are any.
		handlers["PE GET /api/health"] = http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			body := map[string]any{"status": "healthy", "timestamp": time.Now().UnixMilli(), "version": version}
			if warnings := perception.IsreWarnings(); len(warnings) > 0 {
				body["warnings"] = warnings
			}
			writeJSON(w, http.StatusOK, body)
		})
		// The PE half of K-lines (#603): SURFACE_SPEC's "ISRE Composition"
		// table (RealityEngine_CI#907).
		handlers["PE GET /api/isre-composition"] = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			whole := func(key string) (int64, bool) {
				v := r.URL.Query().Get(key)
				if v == "" {
					return -1, true
				}
				n, err := strconv.ParseUint(v, 10, 63)
				return int64(n), err == nil
			}
			from, okFrom := whole("from")
			to, okTo := whole("to")
			limit, okLimit := whole("limit")
			if !okFrom || !okTo || !okLimit {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "from, to and limit are non-negative integers"})
				return
			}
			writeJSON(w, http.StatusOK, perception.IsreComposition(uint64(max(from, 0)), to, int(max(limit, 0))))
		})
		handlers["PE GET /api/isre-composition/stats"] = http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			writeJSON(w, http.StatusOK, perception.IsreStats())
		})
		handlers["PE POST /api/isre-composition/export"] = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			body, _ := jsonBody(r)
			var from uint64
			to := int64(-1)
			if f, ok := body["from"].(float64); ok && f > 0 {
				from = uint64(f)
			}
			if f, ok := body["to"].(float64); ok && f >= 0 {
				to = int64(f)
			}
			bundle, err := perception.IsreExport(from, to)
			if err != nil {
				writeError(w, err)
				return
			}
			w.Header().Set("Content-Type", "application/x-ndjson")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(bundle))
		})
		for id, h := range peRoutes(perception) {
			handlers[id] = h
		}
		handlers["PE POST /api/machines/:id/mutation"] = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			key := r.PathValue("id")
			body, err := io.ReadAll(r.Body)
			if err != nil {
				writeError(w, err)
				return
			}
			code, out := perception.AcceptMutation(key, body)
			writeJSON(w, code, out)
		})
		// The frame starter (SURFACE_SPEC "Frame starter", #972).
		handlers["PE GET /api/frames/started"] = http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			writeJSON(w, http.StatusOK, perception.FramesStarted())
		})
		handlers["PE POST /api/frames/requests"] = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var body map[string]any
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]any{"error": "a JSON object is required"})
				return
			}
			code, out := perception.FrameRequest(body)
			writeJSON(w, code, out)
		})
		contractRoutes["GET /api/metrics"] = http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			if _, err := io.WriteString(w, perception.Metrics()); err != nil {
				log.Printf("write metrics response: %v", err)
			}
		})
	}
	router, err := surface.NewRouter(inv, layers, surface.Implemented, handlers)
	if err != nil {
		return nil, err
	}
	// Anything else, including a specified path with a method the
	// specification doesn't give it, is a plain 404 with the error envelope.
	router.NotFound = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusNotFound)
		if err := json.NewEncoder(w).Encode(map[string]string{"error": "Not found"}); err != nil {
			log.Printf("write not-found response: %v", err)
		}
	})
	if len(contractRoutes) == 0 {
		return instance.Middleware(clock, router), nil
	}
	return instance.Middleware(clock, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if h, ok := contractRoutes[r.Method+" "+r.URL.Path]; ok {
			h.ServeHTTP(w, r)
			return
		}
		router.ServeHTTP(w, r)
	})), nil
}

func serve(ctx context.Context, listener net.Listener, h http.Handler) error {
	srv := &http.Server{
		Handler:           h,
		ReadHeaderTimeout: 5 * time.Second,
	}
	done := make(chan error, 1)
	go func() {
		done <- srv.Serve(listener)
	}()

	select {
	case err := <-done:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return fmt.Errorf("serve HTTP: %w", err)
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := srv.Shutdown(shutdownCtx); err != nil {
			closeErr := srv.Close()
			return fmt.Errorf("shut down HTTP server: %w", errors.Join(err, closeErr))
		}
		err := <-done
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			return fmt.Errorf("serve HTTP: %w", err)
		}
		return nil
	}
}

// Main runs a bootstrap service and reports startup or shutdown errors.
func Main(component, portVariable string) {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := Run(ctx, component, portVariable); err != nil {
		log.Print(err)
		os.Exit(1)
	}
}
