package main

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"strconv"
	"strings"
)

type OutputPayload struct {
	SortBy  string         `json:"sort_by"`
	Winner  TunnelResult   `json:"winner"`
	Results []TunnelResult `json:"results"`
}

func RenderResults(w io.Writer, format string, sortBy string, results []TunnelResult) error {
	switch strings.ToLower(strings.TrimSpace(format)) {
	case "", "table":
		_, _ = fmt.Fprintln(w, "\n==================== RANKED TUNNEL RESULTS ====================")
		for i, r := range results {
			_, _ = fmt.Fprintf(w, "%d. %-22s | %6.2f Mbps | ping %5.1f ms | loss %4.1f%% | colo %s/%s | %s\n",
				i+1, r.Endpoint, r.DlMbps, r.TunnelPingMs, r.TunnelLossPct, r.Colo, r.Loc, r.MTU)
		}
		_, _ = fmt.Fprintln(w, "=================================================================")
		if len(results) > 0 {
			best := results[0]
			_, _ = fmt.Fprintf(w, "Best Pick: %s (%.2f Mbps, %.1f ms, colo %s)\n", best.Endpoint, best.DlMbps, best.TunnelPingMs, best.Colo)
		}
		return nil

	case "json":
		var winner TunnelResult
		if len(results) > 0 {
			winner = results[0]
		}
		safeResults := results
		if safeResults == nil {
			safeResults = []TunnelResult{}
		}
		payload := OutputPayload{
			SortBy:  sortBy,
			Winner:  winner,
			Results: safeResults,
		}
		data, err := json.MarshalIndent(payload, "", "  ")
		if err != nil {
			return err
		}
		_, err = fmt.Fprintln(w, string(data))
		return err

	case "csv":
		cw := csv.NewWriter(w)
		if err := cw.Write([]string{
			"endpoint", "mtu", "dl_mbps", "tunnel_ping_ms", "tunnel_loss_pct",
			"handshake_rtt_ms", "probe_loss_pct", "warp_status", "colo", "loc", "stream_ok",
		}); err != nil {
			return err
		}
		for _, r := range results {
			if err := cw.Write([]string{
				r.Endpoint, r.MTU,
				strconv.FormatFloat(r.DlMbps, 'f', 2, 64),
				strconv.FormatFloat(r.TunnelPingMs, 'f', 2, 64),
				strconv.FormatFloat(r.TunnelLossPct, 'f', 1, 64),
				strconv.FormatFloat(r.HandshakeRTT, 'f', 2, 64),
				strconv.FormatFloat(r.ProbeLossPct, 'f', 1, 64),
				r.WarpStatus, r.Colo, r.Loc, strconv.FormatBool(r.StreamOK),
			}); err != nil {
				return err
			}
		}
		cw.Flush()
		return cw.Error()

	default:
		return fmt.Errorf("unsupported -format %q (use table, json, or csv)", format)
	}
}
