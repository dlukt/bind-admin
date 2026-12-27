package http

import (
	"errors"
	"io/fs"
	"net/http"

	"github.com/dlukt/bind-admin/internal/bind"
	"github.com/dlukt/bind-admin/internal/views/pages"
)

func (h *handler) operationLogs(r *http.Request) *pages.OperationLogs {
	logs, err := h.bind.ReadOperationalLogs(r.Context())
	data := &pages.OperationLogs{Limited: logs.Limited}
	if err != nil {
		data.Problem = bindProblemMessage(err, "BindOperationalLogsUnavailable")
		return data
	}
	for _, log := range logs.Files {
		problem := bindProblemMessage(log.Err, "BindOperationalLogUnavailable")
		if errors.Is(log.Err, fs.ErrNotExist) {
			problem = "BindOperationalLogMissing"
		}
		data.Files = append(data.Files, pages.OperationLogFile{
			Name: log.Name, Events: log.Events, Limited: log.Limited,
			Problem: problem,
		})
	}
	return data
}

func (h *handler) operationStatistics(r *http.Request) *pages.OperationStatistics {
	stats, err := h.bind.ReadServerStatistics(r.Context())
	data := &pages.OperationStatistics{Statistics: stats}
	switch {
	case errors.Is(err, bind.ErrNoStatisticsChannel):
		data.Problem = "BindStatisticsNotConfigured"
	case errors.Is(err, bind.ErrStatisticsFormat):
		data.Problem = "BindStatisticsFormat"
	case errors.Is(err, bind.ErrOutputLimit):
		data.Problem = "BindStatisticsOutputLimit"
	default:
		data.Problem = bindProblemMessage(err, "BindStatisticsUnavailable")
	}
	return data
}
