package importsexchange

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"dingodocs/internal/app/importsexchange/scanner"
)

// A combined finding stays within the 20,000 characters the editor accepts,
// with room for a note. Every asset is linked to the finding, so a long list
// of targets is shortened first.
const (
	maxCombinedDetail  = 19_000
	maxListedTargets   = 50
	maxTargetCharacter = 200
)

// findingGroup is one finding to create and the records it covers.
type findingGroup struct {
	pendingItem
	members []pendingItem
}

// groupPending makes one group per record or, when combining, one per title
// and severity: scanners report the same weakness once for every host.
func groupPending(items []pendingItem, combine bool) []findingGroup {
	var groups []findingGroup
	index := map[string]int{}
	for _, p := range items {
		key := strings.ToLower(strings.TrimSpace(p.item.Title)) + "\x00" + p.item.Severity
		if i, ok := index[key]; ok && combine {
			groups[i].members = append(groups[i].members, p)
			continue
		}
		index[key] = len(groups)
		groups = append(groups, findingGroup{pendingItem: p, members: []pendingItem{p}})
	}
	for i := range groups {
		if len(groups[i].members) > 1 {
			groups[i].item = combineItems(groups[i].members)
		}
	}
	return groups
}

// combineItems merges records of one weakness. Text that differs between
// records is kept under the targets it came from.
func combineItems(members []pendingItem) scanner.Item {
	out := members[0].item
	var refs, remediations, details []string
	targets := map[string][]string{}
	for _, m := range members {
		if m.item.References != nil {
			for _, ref := range *m.item.References {
				if !slices.Contains(refs, ref) {
					refs = append(refs, ref)
				}
			}
		}
		if text := trimmed(m.item.Remediation); text != "" && !slices.Contains(remediations, text) {
			remediations = append(remediations, text)
		}
		detail := trimmed(m.item.Description)
		if _, seen := targets[detail]; !seen {
			details = append(details, detail)
			targets[detail] = []string{}
		}
		if target := targetLabel(m.item); target != "" && !slices.Contains(targets[detail], target) {
			targets[detail] = append(targets[detail], target)
		}
		if score, ok := scanner.NumberValue(m.item.CvssScore); ok {
			if best, has := scanner.NumberValue(out.CvssScore); !has || score > best {
				out.CvssScore = m.item.CvssScore
			}
		}
	}
	if refs != nil {
		out.References = &refs
	}
	if len(remediations) > 0 {
		out.Remediation = limited(remediations)
	}
	var blocks []string
	for _, detail := range details {
		list := ""
		if len(targets[detail]) > 0 {
			listed := slices.SortedFunc(slices.Values(targets[detail]), naturalCompare)
			if len(listed) > maxListedTargets {
				listed = append(slices.Clone(listed[:maxListedTargets]), fmt.Sprintf("%d more, linked to this finding as assets", len(listed)-maxListedTargets))
			}
			list = "Affected:\n\n- " + strings.Join(listed, "\n- ")
		}
		if block := strings.Trim(list+"\n\n"+detail, "\n"); block != "" {
			blocks = append(blocks, block)
		}
	}
	out.Description = nil
	if len(blocks) > 0 {
		out.Description = limited(blocks)
	}
	return out
}

// naturalCompare orders 10.0.0.9 before 10.0.0.10.
func naturalCompare(a, b string) int {
	digit := func(c byte) bool { return c >= '0' && c <= '9' }
	for a != "" && b != "" {
		if !digit(a[0]) || !digit(b[0]) {
			if a[0] != b[0] {
				return strings.Compare(a[:1], b[:1])
			}
			a, b = a[1:], b[1:]
			continue
		}
		i, j := 0, 0
		for i < len(a) && digit(a[i]) {
			i++
		}
		for j < len(b) && digit(b[j]) {
			j++
		}
		x, y := strings.TrimLeft(a[:i], "0"), strings.TrimLeft(b[:j], "0")
		if len(x) != len(y) {
			return len(x) - len(y)
		}
		if c := strings.Compare(x, y); c != 0 {
			return c
		}
		a, b = a[i:], b[j:]
	}
	return len(a) - len(b)
}

func trimmed(text *string) string {
	if text == nil {
		return ""
	}
	return strings.TrimSpace(*text)
}

func targetLabel(item scanner.Item) string {
	label := trimmed(item.AssetIdentifier)
	if port, ok := scanner.NumberValue(item.Port); ok && port > 0 && label != "" {
		label = shorten(label, maxTargetCharacter) + " port " + strconv.FormatFloat(port, 'f', -1, 64)
	}
	return shorten(label, maxTargetCharacter+20)
}

func shorten(text string, limit int) string {
	if utf8.RuneCountInString(text) <= limit {
		return text
	}
	return string([]rune(text)[:limit]) + "..."
}

// limited joins whole blocks up to maxCombinedDetail and says how many it
// left out. The source file stays in evidence.
func limited(blocks []string) *string {
	out := shorten(blocks[0], maxCombinedDetail)
	size := utf8.RuneCountInString(out)
	for i, block := range blocks[1:] {
		size += utf8.RuneCountInString(block) + 2
		if size > maxCombinedDetail {
			out += fmt.Sprintf("\n\n%d more variations are in the imported scanner file.", len(blocks)-1-i)
			break
		}
		out += "\n\n" + block
	}
	return &out
}
