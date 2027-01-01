package engagements

import "dingodocs/internal/detection"

// detectionSummary counts every entry of the log, internal ones included, for
// the Detection view that staff see.
func detectionSummary(timeline []TimelineEvent) detection.Summary {
	entries := make([]detection.Entry, len(timeline))
	for i, e := range timeline {
		entries[i] = detection.Entry{
			ID: e.ID, Techniques: detection.ParseTechniques(e.AttackMappings),
			Outcome: deref(e.DetectionStatus), TimeToDetectSeconds: e.TimeToDetectSeconds,
		}
	}
	return detection.Summarise(entries)
}
