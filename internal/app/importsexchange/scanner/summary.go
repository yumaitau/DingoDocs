package scanner

import (
	"fmt"
	"strings"
)

// DiffItem mirrors ImportDiffItem (only the fingerprint is compared).
type DiffItem struct {
	Fingerprint string
	Title       string
}

// Diff mirrors diffImports (src/lib/imports/diff.ts).
func Diff(left, right []DiffItem) (added, removed, unchanged []DiffItem) {
	leftSet, rightSet := map[string]bool{}, map[string]bool{}
	for _, item := range left {
		leftSet[item.Fingerprint] = true
	}
	for _, item := range right {
		rightSet[item.Fingerprint] = true
	}
	added, removed, unchanged = []DiffItem{}, []DiffItem{}, []DiffItem{}
	for _, item := range right {
		if !leftSet[item.Fingerprint] {
			added = append(added, item)
		}
	}
	for _, item := range left {
		if rightSet[item.Fingerprint] {
			unchanged = append(unchanged, item)
		} else {
			removed = append(removed, item)
		}
	}
	return added, removed, unchanged
}

// SummaryItem mirrors IngestSummaryItem.
type SummaryItem struct {
	Title           string
	Severity        string
	Action          string
	AssetIdentifier *string
}

// IngestSummary mirrors the summariseScannerIngest result (JSON key order kept).
type IngestSummary struct {
	Note       string `json:"note"`
	Timeline   string `json:"timeline"`
	Created    int    `json:"created"`
	Duplicates int    `json:"duplicates"`
}

// SummariseIngest mirrors summariseScannerIngest (src/lib/imports/ingest-summary.ts).
func SummariseIngest(adapter, filename string, items []SummaryItem, appliedCount int) IngestSummary {
	created, duplicates := 0, 0
	for _, item := range items {
		switch item.Action {
		case "create":
			created++
		case "duplicate":
			duplicates++
		}
	}
	var lines []string
	for i, item := range items {
		if i == 50 {
			break
		}
		asset := ""
		if item.AssetIdentifier != nil && *item.AssetIdentifier != "" {
			asset = " on " + *item.AssetIdentifier
		}
		lines = append(lines, fmt.Sprintf("- [%s] %s%s (%s)", item.Action, item.Title, asset, item.Severity))
	}
	if len(items) > 50 {
		lines = append(lines, fmt.Sprintf("- … %d additional records omitted", len(items)-50))
	}
	note := append([]string{
		"Scanner ingest: " + adapter,
		"Source: " + filename,
		fmt.Sprintf("Records: %d (%d new drafts, %d duplicates skipped)", len(items), appliedCount, duplicates),
		"Imported findings remain draft. They are not client-visible until they complete review and publication.",
		"",
	}, lines...)
	plural := "s"
	if appliedCount == 1 {
		plural = ""
	}
	return IngestSummary{
		Note:       strings.Join(note, "\n"),
		Timeline:   fmt.Sprintf("%s ingest from %s applied %d draft finding%s (%d selected creates, %d duplicates skipped).", adapter, filename, appliedCount, plural, created, duplicates),
		Created:    created,
		Duplicates: duplicates,
	}
}
