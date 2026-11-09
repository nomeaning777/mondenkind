// Command mondenkind-tailnetd runs ProxyBox's Tailscale nodes.
//
// ProxyBox starts it as a child and talks to it over Unix sockets in --socket-dir; it can
// also be run on its own (a sidecar container, a systemd unit) as long as ProxyBox finds
// the sockets. The nodes' keys live under --state-dir, one directory per node.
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
	"path/filepath"
	"strconv"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
	"tailscale.com/envknob"

	"github.com/nomeaning777/mondenkind/internal/tailnetd"
)

func main() {
	socketDir := flag.String("socket-dir", "/run/mondenkind/tailnet", "directory for the sockets ProxyBox talks to")
	stateDir := flag.String("state-dir", "/var/lib/mondenkind/tailnet", "directory the nodes keep their keys under")
	inboundSocket := flag.String("inbound-socket", "", "ProxyBox's socket to hand accepted connections to (default: inbound.sock in --socket-dir)")
	parentPID := flag.Int("parent-pid", 0, "exit when this process, the parent, is gone (for running as ProxyBox's child)")
	verbose := flag.Bool("verbose", false, "log what tsnet logs, at debug level")
	mtu := flag.Int("mtu", 0, "the nodes' tunnel MTU; 0 for tsnet's default (1280), less where the network drops packets of 1340 bytes")
	flag.Parse()

	if *mtu != 0 {
		// tsnet reads the MTU from the environment and from nowhere else.
		envknob.Setenv("TS_DEBUG_MTU", strconv.Itoa(*mtu))
	}

	level := slog.LevelInfo
	if *verbose {
		level = slog.LevelDebug
	}
	log := slog.New(slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{Level: level}))

	if *inboundSocket == "" {
		*inboundSocket = filepath.Join(*socketDir, "inbound.sock")
	}
	if err := run(log, *socketDir, *stateDir, *inboundSocket, *parentPID); err != nil {
		log.Error("exiting", "error", err)
		os.Exit(1)
	}
}

func run(log *slog.Logger, socketDir, stateDir, inboundSocket string, parentPID int) error {
	if parentPID != 0 {
		// The signal is delivered when the parent exits; a parent that exited before this
		// point is seen as a different parent (the reaper). Comparing with the pid given
		// rather than with 1 matters in a container, where the parent may well be pid 1.
		if err := unix.Prctl(unix.PR_SET_PDEATHSIG, uintptr(unix.SIGTERM), 0, 0, 0); err != nil {
			return fmt.Errorf("PR_SET_PDEATHSIG: %w", err)
		}
		if got := os.Getppid(); got != parentPID {
			return fmt.Errorf("the parent (pid %d) is gone already; the parent is now pid %d", parentPID, got)
		}
	}
	if err := os.MkdirAll(socketDir, 0o700); err != nil {
		return fmt.Errorf("socket directory: %w", err)
	}
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		return fmt.Errorf("state directory: %w", err)
	}

	nodes := tailnetd.NewNodes(stateDir, inboundSocket, log)
	defer nodes.Close()

	controlPath := filepath.Join(socketDir, "control.sock")
	controlListener, err := listenUnix(controlPath)
	if err != nil {
		return err
	}
	dialPath := filepath.Join(socketDir, "dial.sock")
	dialListener, err := listenUnix(dialPath)
	if err != nil {
		return err
	}
	server := &http.Server{
		Handler:           tailnetd.NewHandler(nodes, log),
		ReadHeaderTimeout: 10 * time.Second,
	}
	dials := tailnetd.NewDialServer(nodes, log)

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	errs := make(chan error, 2)
	go func() { errs <- server.Serve(controlListener) }()
	go func() {
		if err := dials.Serve(dialListener); err != nil {
			errs <- fmt.Errorf("dial socket: %w", err)
		}
	}()
	log.Info("serving", "control", controlPath, "dial", dialPath, "inbound", inboundSocket, "state_dir", stateDir)

	select {
	case <-ctx.Done():
		log.Info("stopping")
	case err := <-errs:
		return fmt.Errorf("control socket: %w", err)
	}
	dialListener.Close()
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return server.Shutdown(shutdownCtx)
}

// listenUnix listens on a Unix socket only its owner may connect to, replacing a socket
// file left behind by an earlier run.
func listenUnix(path string) (net.Listener, error) {
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("removing stale %s: %w", path, err)
	}
	listener, err := net.Listen("unix", path)
	if err != nil {
		return nil, fmt.Errorf("listening on %s: %w", path, err)
	}
	if err := os.Chmod(path, 0o600); err != nil {
		listener.Close()
		return nil, fmt.Errorf("chmod %s: %w", path, err)
	}
	return listener, nil
}
