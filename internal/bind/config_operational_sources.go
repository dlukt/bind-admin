package bind

import (
	"context"
	"net/netip"
	"strconv"
)

// ConfiguredLogFile identifies a file-channel destination under a read root.
// Use OpenRead to reopen Path before consuming the log.
type ConfiguredLogFile struct {
	Path   string
	Source Source
}

func (b *Instance) ConfiguredLogFiles(ctx context.Context) ([]ConfiguredLogFile, error) {
	scan, err := b.scanConfig(ctx)
	if err != nil {
		return nil, err
	}
	return b.configuredLogFiles(ctx, scan), ctx.Err()
}

func (b *Instance) configuredLogFiles(ctx context.Context, scan *configScan) []ConfiguredLogFile {
	var files []ConfiguredLogFile
	scan.serviceFiles(func(ref configServiceFile, stmt configStatement) {
		if ref.kind == "log" && ctx.Err() == nil {
			path, err := b.read.resolvePath("", ref.path, true)
			if err == nil && (path.info == nil || path.info.Mode().IsRegular()) {
				files = append(files, ConfiguredLogFile{Path: ref.path, Source: stmt.source()})
			}
		}
	})
	return files
}

// StatisticsListener reports a configured bind address and port. A wildcard
// describes a listen address only. The caller must select an approved local
// endpoint when making an HTTP request.
type StatisticsListener struct {
	Address netip.AddrPort
	Source  Source
}

func (b *Instance) StatisticsListeners(ctx context.Context) ([]StatisticsListener, error) {
	scan, err := b.scanConfig(ctx)
	if err != nil {
		return nil, err
	}
	var listeners []StatisticsListener
	for _, stmt := range scan.statements {
		if stmt.keyword != "statistics-channels" {
			continue
		}
		for _, child := range stmt.body {
			if child.keyword != "inet" {
				continue
			}
			input, ok := readStatisticChannel(child)
			if !ok {
				continue
			}
			addr, _ := netip.ParseAddr(input.Value)
			if input.Value == "*" {
				addr = netip.IPv4Unspecified()
			}
			port := uint64(80)
			if input.Port != "" {
				port, _ = strconv.ParseUint(input.Port, 10, 16)
			}
			listeners = append(listeners, StatisticsListener{Address: netip.AddrPortFrom(addr, uint16(port)), Source: child.source()})
		}
	}
	return listeners, ctx.Err()
}

// The parsed declaration contains a secret operand. This projection is for
// server-side use within the selected top-level or view block.
type configTSIGDeclaration struct {
	name      string
	algorithm configStatement
	secret    configStatement
}

func configTSIGDeclarations(statements []configStatement) []configTSIGDeclaration {
	var keys []configTSIGDeclaration
	for _, stmt := range statements {
		if stmt.keyword != "key" {
			continue
		}
		name, ok := configBlockName(stmt)
		if !ok {
			continue
		}
		options := collectOptions(stmt.body)
		algorithm, algorithmErr := options.single("algorithm")
		secret, secretErr := options.single("secret")
		if algorithmErr == nil && secretErr == nil && algorithm != nil && secret != nil {
			keys = append(keys, configTSIGDeclaration{name: name, algorithm: algorithm.statement, secret: secret.statement})
		}
	}
	return keys
}
