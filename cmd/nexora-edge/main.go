// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"syscall"

	"github.com/nexora-net/nexora/internal/config"
	"github.com/nexora-net/nexora/internal/daemon/edge"
	"github.com/nexora-net/nexora/internal/platform/linux"
	"github.com/nexora-net/nexora/internal/version"
)

func main() {
	cfgPath := flag.String("config", "/etc/nexora/edge.json", "path to Edge JSON configuration")
	dryRun := flag.Bool("dry-run", false, "validate config and exit")
	printNetplan := flag.Bool("print-netplan", false, "print reviewable nftables/iproute2 plan and exit")
	showVer := flag.Bool("version", false, "print version and exit")
	flag.Parse()
	if flag.NArg() > 0 {
		log.Fatalf("unexpected positional arguments: %v", flag.Args())
	}

	if *showVer {
		fmt.Println(version.String())
		return
	}

	cfg, err := config.LoadFile(*cfgPath)
	if err != nil {
		log.Fatalf("load config %s: %v", *cfgPath, err)
	}
	if cfg.Role != "edge" {
		log.Fatalf("config role is %q; expected 'edge'", cfg.Role)
	}
	if *printNetplan {
		plan := linux.BuildNetPlan(cfg)
		enc, _ := json.MarshalIndent(plan, "", "  ")
		fmt.Println(string(enc))
		return
	}
	if *dryRun {
		fmt.Printf("config %s valid (version=%d wans=%d gateways=%d egresses=%d)\n",
			*cfgPath, cfg.Version, len(cfg.WANs), len(cfg.Gateways), len(cfg.Egresses))
		return
	}

	d, err := edge.NewEdgeDaemon(cfg)
	if err != nil {
		log.Fatalf("init edge daemon: %v", err)
	}
	d.SetConfigPath(*cfgPath)

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	go func() {
		<-ctx.Done()
		stop() // allow a second SIGINT/SIGTERM to force immediate termination
	}()

	if err := d.Run(ctx); err != nil {
		fmt.Fprintf(os.Stderr, "edge daemon failed: %v\n", err)
		os.Exit(1)
	}
}
