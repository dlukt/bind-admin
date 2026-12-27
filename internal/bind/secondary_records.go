package bind

import (
	"context"
	"errors"
	"os"
	"strings"

	"github.com/dlukt/namedzone"
	"github.com/miekg/dns"
)

var (
	ErrSecondaryFileMissing = errors.New("no secondary transfer file is configured")
	ErrSecondaryReadOnly    = errors.New("secondary records are managed by the primary")
)

// ReadSecondaryFile reads the local transfer copy under the configured path
// grants. This snapshot can lag DNS and includes no journal updates.
func (b *Instance) ReadSecondaryFile(ctx context.Context, workingDir string, zone Zone) (*MasterFile, error) {
	if zone.Type != namedzone.ZoneSecondary {
		return nil, ErrZoneStatusTarget
	}
	if zone.MasterFile == nil {
		return nil, ErrSecondaryFileMissing
	}
	return b.readStoredZoneFile(ctx, workingDir, zone, "raw")
}

func (b *Instance) readStoredZoneFile(ctx context.Context, workingDir string, zone Zone, format string) (*MasterFile, error) {
	if options := zone.EffectiveOptions["masterfile-format"]; len(options) == 1 {
		word, err := options[0].statement.word()
		if err != nil {
			return nil, ErrMasterSyntax
		}
		format = strings.ToLower(word)
	}
	switch format {
	case "text":
		return b.ReadMasterFile(ctx, workingDir, zone.ID, zone.MasterFile.Path)
	case "raw":
		return b.readRawZoneFile(ctx, workingDir, zone)
	default:
		return nil, ErrMasterSyntax
	}
}

func (b *Instance) readRawZoneFile(ctx context.Context, workingDir string, zone Zone) (*MasterFile, error) {
	file, path, err := b.OpenRead(workingDir, zone.MasterFile.Path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return nil, err
	}
	if info.Size() > masterReadLimit {
		return nil, ErrMasterLimit
	}
	// BIND is the reader for its raw format. Pass the approved descriptor
	// so the tool never resolves an unchecked path or opens text includes.
	return b.decodeStoredZone(ctx, zone.ID, path, "raw", "/proc/self/fd/3", []*os.File{file})
}

func (b *Instance) decodeStoredZone(ctx context.Context, id ZoneID, path, format, operand string, files []*os.File, journalArgs ...string) (*MasterFile, error) {
	runner := b.runner
	runner.outputLimit = masterReadLimit
	args := []string{"-q", "-D", "-i", "none", "-k", "ignore", "-f", format, "-F", "text", "-o", "-", "-c", id.Class}
	args = append(args, journalArgs...)
	output, err := runner.runCaptured(ctx, "/", files, b.cfg.Tools.CheckZone, append(args, "--", id.Name, operand)...)

	if errors.Is(err, ErrOutputLimit) {
		return nil, ErrMasterLimit
	}
	if err != nil {
		return nil, err
	}
	master, err := scanMasterFile(ctx, id, path, func(requested string, _ int64) (string, string, error) {
		if requested != path {
			return "", "", ErrMasterSyntax
		}
		return path, output.stdout, nil
	})
	if err != nil {
		return nil, err
	}
	master.syntheticPositions = true
	return master, nil
}

func (m *MasterFile) SOASerial() *uint32 {
	apices := apexSOAs(m)
	if len(apices) != 1 {
		return nil
	}
	return new(apices[0].rr.(*dns.SOA).Serial)
}
