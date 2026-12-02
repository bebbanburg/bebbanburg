package main

import (
	"context"
	"crypto/ed25519"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/bebbanburg/bebbanburg/internal/feeds"
	"github.com/bebbanburg/bebbanburg/internal/store"
)

func feedsCmd(cfgPath string, log *slog.Logger, args []string) error {
	if len(args) > 0 && args[0] == "export" {
		return exportCmd(log, args[1:])
	}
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
	runner := &feeds.Runner{DB: st.DB, Fetch: feeds.NewFetcher(), Log: log}
	if len(args) == 0 {
		args = []string{"list"}
	}
	switch args[0] {
	case "list":
		list, err := runner.List(ctx)
		if err != nil {
			return err
		}
		tw := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
		fmt.Fprintln(tw, "NAME\tKIND\tON\tCATEGORY\tSCORE\tRECORDS\tLAST OK\tERROR")
		total := 0
		for _, f := range list {
			on := "-"
			if f.Enabled {
				on = "y"
			}
			total += f.LastCount
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%d\t%d\t%s\t%.60s\n", f.Name, f.Kind, on, f.Category, f.Score, f.LastCount, f.LastSuccess, f.LastError)
		}
		tw.Flush()
		fmt.Printf("%d feeds, %d records\n", len(list), total)
		return nil
	case "update":
		fs := flag.NewFlagSet("update", flag.ExitOnError)
		force := fs.Bool("force", false, "ignore refresh interval and ETags")
		fs.Parse(args[1:])
		start := time.Now()
		n, err := runner.Update(ctx, fs.Args(), *force)
		log.Info("feeds updated", "changed", n, "took", time.Since(start).String())
		return err
	}
	return fmt.Errorf("unknown feeds command %q", args[0])
}

// exportCmd fetches every enabled feed into a throwaway database and writes the
// parsed records as a signed bundle, the way bebbanburg/intel publishes them.
func exportCmd(log *slog.Logger, args []string) error {
	fs := flag.NewFlagSet("export", flag.ExitOnError)
	dir := fs.String("dir", "bundle", "output directory")
	prev := fs.String("prev", "", "previous bundle, URL or directory: feeds not due yet, or whose source fails, are copied from it")
	base := fs.String("base", "", "URL the files will be served from, when not beside the manifest")
	keyEnv := fs.String("key-env", "INTEL_SIGNING_KEY", "environment variable holding the base64 Ed25519 seed")
	fs.Parse(args)
	key, err := feeds.ParseSigningKey(os.Getenv(*keyEnv))
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := os.MkdirAll(*dir, 0o755); err != nil {
		return err
	}
	tmp, err := os.MkdirTemp("", "bebbanburg-export")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	st, err := store.Open(ctx, filepath.Join(tmp, "export.db"))
	if err != nil {
		return err
	}
	defer st.Close()
	if _, err := st.DB.ExecContext(ctx, "UPDATE settings SET value = 'direct' WHERE key = 'feeds_source'"); err != nil {
		return err
	}
	x := &feeds.Exporter{Dir: *dir, Key: key, Base: *base}
	runner := &feeds.Runner{DB: st.DB, Fetch: feeds.NewFetcher(), Log: log, Export: x.Add}
	if *prev != "" {
		b, err := feeds.OpenBundle(ctx, runner.Fetch, *prev, key.Public().(ed25519.PublicKey))
		if err != nil {
			log.Warn("previous bundle unavailable; fetching every source", "err", err)
		} else {
			runner.Carry = b
		}
	}
	start := time.Now()
	if _, err := runner.Update(ctx, nil, false); err != nil && ctx.Err() == nil {
		log.Warn("some feeds failed", "err", err)
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	failed := map[string]string{}
	rs, err := st.DB.QueryContext(ctx, "SELECT name, last_error FROM feeds WHERE enabled = 1 AND format != 'child' AND last_error != ''")
	if err != nil {
		return err
	}
	for rs.Next() {
		var n, e string
		if err := rs.Scan(&n, &e); err != nil {
			rs.Close()
			return err
		}
		if !x.Has(n) {
			failed[n] = e
		}
	}
	rs.Close()
	if x.Len() == 0 {
		return errors.New("no feed could be exported")
	}
	if err := x.Finish(failed); err != nil {
		return err
	}
	log.Info("bundle written", "dir", *dir, "feeds", x.Len(), "failed", len(failed), "took", time.Since(start).Round(time.Second).String())
	return nil
}
