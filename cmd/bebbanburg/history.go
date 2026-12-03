package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
	"text/tabwriter"
)

const configUsage = "usage: bebbanburg config versions [-n 20] | diff ID [AGAINST] | restore ID"

// configCmd works on the database directly, so a configuration that locks
// the operator out can be rolled back without the admin port.
func configCmd(cfgPath string, out io.Writer, args []string) error {
	if len(args) == 0 {
		return errors.New(configUsage)
	}
	cfg, err := loadConfig(cfgPath)
	if err != nil {
		return err
	}
	ctx := context.Background()
	st, err := openStore(ctx, cfg)
	if err != nil {
		return err
	}
	defer st.Close()
	ids := make([]int64, 0, 2)
	for _, a := range args[1:] {
		if a == "-n" {
			continue
		}
		n, err := strconv.ParseInt(a, 10, 64)
		if err != nil {
			return fmt.Errorf("%q is not a number; %s", a, configUsage)
		}
		ids = append(ids, n)
	}
	switch {
	case args[0] == "versions" && len(ids) <= 1:
		limit := int64(20)
		if len(ids) == 1 {
			limit = ids[0]
		}
		vs, err := st.Versions(ctx, int(limit))
		if err != nil {
			return err
		}
		tw := tabwriter.NewWriter(out, 0, 2, 2, ' ', 0)
		fmt.Fprintln(tw, "ID\tCREATED (UTC)\tSOURCE\tSUMMARY")
		for _, v := range vs {
			fmt.Fprintf(tw, "%d\t%s\t%s\t%s\n", v.ID, v.Created.UTC().Format("2006-01-02 15:04:05"), v.Source, v.Summary)
		}
		return tw.Flush()
	case args[0] == "diff" && (len(ids) == 1 || len(ids) == 2):
		against := int64(0)
		if len(ids) == 2 {
			against = ids[1]
		}
		d, err := st.VersionDiff(ctx, ids[0], against)
		if err != nil {
			return err
		}
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		return enc.Encode(d)
	case args[0] == "restore" && len(ids) == 1:
		if _, err := st.RestoreVersion(ctx, ids[0]); err != nil {
			return err
		}
		vs, err := st.Versions(ctx, 1)
		if err != nil {
			return err
		}
		fmt.Fprintf(out, "restored #%d as #%d; a running server applies it within 5 seconds\n", ids[0], vs[0].ID)
		return nil
	}
	return errors.New(configUsage)
}
