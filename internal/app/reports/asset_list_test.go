package reports

import (
	"fmt"
	"testing"
)

func TestAffectedAssetsReadWellAtAnySize(t *testing.T) {
	text := func(names []string) string {
		for _, block := range FindingFieldBlocks(FindingModel{AffectedAssets: names}) {
			if block.Label == "Affected assets" {
				return block.Text
			}
		}
		return "missing"
	}
	if got := text([]string{"10.0.0.10", "10.0.0.9"}); got != "10.0.0.9\n10.0.0.10" {
		t.Fatalf("%q", got)
	}
	var names []string
	want := ""
	for i := range 60 {
		names = append([]string{fmt.Sprintf("10.0.0.%d", i)}, names...)
		if i > 0 {
			want += ", "
		}
		want += fmt.Sprintf("10.0.0.%d", i)
	}
	if got := text(names); got != want {
		t.Fatalf("%q", got)
	}
	if names[0] != "10.0.0.59" {
		t.Fatal("the model's own order changed")
	}
}
