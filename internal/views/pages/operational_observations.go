package pages

import "github.com/dlukt/bind-admin/internal/bind"

type OperationLogs struct {
	Files   []OperationLogFile
	Problem string
	Limited bool
}

type OperationLogFile struct {
	Name    string
	Events  []bind.LogEvent
	Problem string
	Limited bool
}

type OperationStatistics struct {
	Statistics bind.ServerStatistics
	Problem    string
}
