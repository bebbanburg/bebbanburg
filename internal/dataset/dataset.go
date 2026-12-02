package dataset

import (
	"context"
	"database/sql"
	"time"

	"github.com/bebbanburg/bebbanburg/internal/asn"
	"github.com/bebbanburg/bebbanburg/internal/bots"
	"github.com/bebbanburg/bebbanburg/internal/feeds"
	"github.com/bebbanburg/bebbanburg/internal/geo"
	"github.com/bebbanburg/bebbanburg/internal/iprep"
	"github.com/bebbanburg/bebbanburg/internal/knownfp"
	"github.com/bebbanburg/fingerprint/tcp"
)

type Data struct {
	IP      *iprep.Index
	ASN     *asn.Index
	Bots    *bots.Matcher
	Known   *knownfp.Index
	TCP     *tcp.Index
	Geo     *geo.Index
	Version int64
	Loaded  time.Time
	Took    time.Duration
}

func Load(ctx context.Context, db *sql.DB, botCache int) (*Data, error) {
	start := time.Now()
	v, err := feeds.DataVersion(ctx, db)
	if err != nil {
		return nil, err
	}
	d := &Data{Version: v}
	if d.IP, err = iprep.Load(ctx, db); err != nil {
		return nil, err
	}
	if d.ASN, err = asn.Load(ctx, db); err != nil {
		return nil, err
	}
	if d.Bots, err = bots.Load(ctx, db, botCache); err != nil {
		return nil, err
	}
	if d.Known, err = knownfp.Load(ctx, db); err != nil {
		return nil, err
	}
	if d.TCP, err = loadTCP(ctx, db); err != nil {
		return nil, err
	}
	if d.Geo, err = geo.Load(ctx, db); err != nil {
		return nil, err
	}
	d.Loaded, d.Took = time.Now(), time.Since(start)
	return d, nil
}

func (d *Data) Summary() map[string]any {
	if d == nil {
		return nil
	}
	return map[string]any{
		"version":            d.Version,
		"ip_ranges":          d.IP.Total(),
		"ip_feeds":           len(d.IP.Sizes()),
		"asn_ranges":         d.ASN.Len(),
		"bots":               d.Bots.Stats,
		"known_fingerprints": d.Known.Len(),
		"tcp_signatures":     d.TCP.Len(),
		"country_ranges":     d.Geo.Len(),
		"loaded":             d.Loaded,
		"load_ms":            d.Took.Milliseconds(),
	}
}

func loadTCP(ctx context.Context, db *sql.DB) (*tcp.Index, error) {
	rs, err := db.QueryContext(ctx, "SELECT engine, sig, label, os, tool, specific FROM tcp_signatures")
	if err != nil {
		return nil, err
	}
	defer rs.Close()
	var sigs []tcp.Signature
	for rs.Next() {
		var s tcp.Signature
		if err := rs.Scan(&s.Engine, &s.Sig, &s.Label, &s.OS, &s.Tool, &s.Specific); err != nil {
			return nil, err
		}
		sigs = append(sigs, s)
	}
	return tcp.NewIndex(sigs), rs.Err()
}
