package pages

import "time"

const JournalMaxTerm = 256

func journalDateInput(date time.Time) string {
	if date.IsZero() {
		return ""
	}
	return date.Format(time.DateOnly)
}

func journalThroughInput(until time.Time) string {
	if until.IsZero() {
		return ""
	}
	return until.AddDate(0, 0, -1).Format(time.DateOnly)
}

func journalTime(at time.Time, language string) string {
	if language == "de" {
		return at.Format("02.01.2006 15:04:05")
	}
	return at.Format("2006-01-02 15:04:05")
}
