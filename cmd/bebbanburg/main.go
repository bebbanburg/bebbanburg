package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	stdlog "log"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"runtime/debug"
	"syscall"
	"time"

	"github.com/bebbanburg/bebbanburg/internal/allowlist"
	"github.com/bebbanburg/bebbanburg/internal/challenge"
	"github.com/bebbanburg/bebbanburg/internal/dataset"
	"github.com/bebbanburg/bebbanburg/internal/engine"
	"github.com/bebbanburg/bebbanburg/internal/feeds"
	"github.com/bebbanburg/bebbanburg/internal/goodbots"
	"github.com/bebbanburg/bebbanburg/internal/gpu"
	"github.com/bebbanburg/bebbanburg/internal/store"
	"github.com/bebbanburg/fingerprint/listener"
)

func main() {
	cfgPath := flag.String("config", "bebbanburg.json", "config file")
	flag.Usage = func() {
		fmt.Fprintln(os.Stderr, `usage:
  bebbanburg [-config bebbanburg.json]                      run the proxy
  bebbanburg [-config bebbanburg.json] feeds list           show feed status
  bebbanburg [-config bebbanburg.json] feeds update [-force] [name...]
                                                      download feeds now
  bebbanburg [-config bebbanburg.json] config versions   configuration history
  bebbanburg [-config bebbanburg.json] config diff ID [AGAINST]
  bebbanburg [-config bebbanburg.json] config restore ID roll back to version ID`)
	}
	flag.Parse()

	log := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	var err error
	switch args := flag.Args(); {
	case len(args) == 0 || args[0] == "serve":
		err = run(*cfgPath, log)
	case args[0] == "feeds":
		err = feedsCmd(*cfgPath, log, args[1:])
	case args[0] == "config":
		err = configCmd(*cfgPath, os.Stdout, args[1:])
	default:
		flag.Usage()
		os.Exit(2)
	}
	if err != nil {
		log.Error("fatal", "err", err)
		os.Exit(1)
	}
}

func openStore(ctx context.Context, cfg *Config) (*store.Store, error) {
	if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil {
		return nil, err
	}
	return store.Open(ctx, filepath.Join(cfg.DataDir, "bebbanburg.db"))
}

func run(cfgPath string, log *slog.Logger) error {
	cfg, err := loadConfig(cfgPath)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	st, err := openStore(ctx, cfg)
	if err != nil {
		return err
	}
	defer st.Close()
	st.Warn = func(err error) { log.Warn("rules", "err", err) }
	al, err := allowlist.New(ctx, st.DB)
	if err != nil {
		return err
	}
	secret, err := loadSecret(filepath.Join(cfg.DataDir, "secret.key"))
	if err != nil {
		return err
	}
	iss, err := challenge.NewIssuer(secret, challenge.Config{})
	if err != nil {
		return err
	}
	var eng *engine.Engine // declared early: static pages take the beacon and honeypot from it
	next, err := backend(cfg, func() (string, string) { return eng.PageInject() })
	if err != nil {
		return err
	}
	runner := &feeds.Runner{DB: st.DB, Fetch: feeds.NewFetcher(), Log: log}
	scripts := challenge.NewScripts(secret)
	if _, err := scripts.Script(); err != nil {
		return err
	}
	eng = &engine.Engine{Store: st, Allow: al, DNS: goodbots.New(), Iss: iss, Scripts: scripts, Feeds: runner, Next: next, Log: log,
		BeaconEnforce: cfg.StaticDir != "" || cfg.Beacon, GPU: gpu.NewStore(st.DB)}
	if err := eng.GPU.Reload(ctx, st.Rules().Settings.GPUMinSources); err != nil {
		return err
	}
	eng.Apply(st.Rules())
	if err := eng.LoadStrikes(ctx); err != nil {
		return err
	}
	data, err := dataset.Load(ctx, st.DB, st.Rules().Settings.BotCacheSize)
	if err != nil {
		return err
	}
	eng.SetData(data)
	debug.FreeOSMemory() // return the load-time peak right away
	log.Info("datasets loaded", "summary", data.Summary())

	onErr := func(what string) func(error) {
		return func(err error) { log.Error(what, "err", err) }
	}
	go st.RunEventWriter(ctx, onErr("events"))
	go al.RunFlusher(ctx, 10*time.Second, onErr("observed"))
	go rulesLoop(ctx, st, al, eng, log)
	go eng.RunAlerts(ctx)
	go runner.Run(ctx, 15*time.Minute, func() bool { return st.Rules().Settings.FeedsEnabled })

	tlsCfg, httpHandler, err := tlsConfig(cfg)
	if err != nil {
		return err
	}
	eng.HostAllowed = hostPolicy(cfg, tlsCfg)
	lc := net.ListenConfig{Control: listener.ListenControl} // TCP_SAVE_SYN on Linux
	ln, err := lc.Listen(ctx, "tcp", cfg.Listen)
	if err != nil {
		return err
	}
	var protos http.Protocols
	protos.SetHTTP1(true)
	protos.SetUnencryptedHTTP2(true) // TLS is terminated by the fingerprint listener; h2 arrives decrypted
	srv := newServer(eng, slog.NewLogLogger(log.Handler(), slog.LevelDebug))
	srv.Protocols = &protos
	servers := []*http.Server{srv}
	nl := listener.New(ln, tlsCfg)
	nl.Admit = eng.AdmitConn
	nl.FollowPath = engine.VerifyPath
	go rotateTicketKeys(ctx, nl, secret)
	go serve(log, "https", func() error { return srv.Serve(nl) })

	if cfg.HTTPListen != "" {
		hs := &http.Server{Addr: cfg.HTTPListen, Handler: httpHandler, ReadHeaderTimeout: 10 * time.Second}
		servers = append(servers, hs)
		go serve(log, "http", hs.ListenAndServe)
	}
	if cfg.AdminListen != "" {
		if cfg.AdminToken == "" && !isLoopback(cfg.AdminListen) {
			return errors.New("admin_listen is not loopback: set admin_token")
		}
		as := &http.Server{Addr: cfg.AdminListen, Handler: eng.AdminHandler(cfg.AdminToken), ReadHeaderTimeout: 10 * time.Second}
		servers = append(servers, as)
		go serve(log, "admin", as.ListenAndServe)
	}
	log.Info("bebbanburg started", "listen", cfg.Listen, "mode", modeName(st.Rules()), "admin", cfg.AdminListen)

	<-ctx.Done()
	log.Info("shutting down")
	sctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	for _, s := range servers {
		_ = s.Shutdown(sctx)
	}
	return nil
}

// No ReadTimeout: it covers the whole request body, and on HTTP/1.1 its
// deadline also cancels a response still streaming (SSE, long downloads,
// slow uploads past it fail). Slow clients are bounded by the per-client
// connection cap, and the verify endpoint sets its own deadline.
func newServer(h http.Handler, errLog *stdlog.Logger) *http.Server {
	return &http.Server{
		Handler:           h,
		ConnContext:       listener.WithState,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    64 << 10,
		ErrorLog:          errLog,
	}
}
