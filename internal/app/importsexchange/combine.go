package importsexchange

import (
	"context"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"dingodocs/internal/app/importsexchange/scanner"
	"dingodocs/internal/authz"
	"dingodocs/internal/naturalsort"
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
		key := weaknessKey(p.item.Title, p.item.Severity)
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

func weaknessKey(title, severity string) string {
	return strings.ToLower(strings.TrimSpace(title)) + "\x00" + severity
}

// OpenFinding is a finding that new records of the same weakness can join.
type OpenFinding struct {
	ID         string `json:"id"`
	Identifier string `json:"identifier"`
}

// openFindings returns, by weaknessKey, the findings that earlier imports on
// this engagement created and someone is still writing. One already in review
// or shared with the client is left alone, and so is a weakness with several
// open findings, because there is no telling which one a record belongs to.
func (s *service) openFindings(ctx context.Context, organisationID, engagementID string, lock bool) (map[string]OpenFinding, error) {
	q := s.d.DB.Q(ctx)
	sql := `select id::text, identifier from findings
where organisation_id = $1 and engagement_id = $2 and deleted_at is null and status in ('draft', 'in_progress', 'changes_requested')
  and id in (select i.finding_id from import_items i join import_runs r on r.id = i.import_run_id and r.organisation_id = i.organisation_id
             where i.organisation_id = $1 and r.engagement_id = $2 and i.finding_id is not null)
order by id`
	if lock {
		sql += " for update"
	}
	rows, err := q.Query(ctx, sql, organisationID, engagementID)
	if err != nil {
		return nil, err
	}
	open := map[string]OpenFinding{}
	var ids []string
	for rows.Next() {
		var f OpenFinding
		if err := rows.Scan(&f.ID, &f.Identifier); err != nil {
			rows.Close()
			return nil, err
		}
		open[f.ID] = f
		ids = append(ids, f.ID)
	}
	rows.Close()
	if err := rows.Err(); err != nil || len(ids) == 0 {
		return nil, err
	}
	rows, err = q.Query(ctx, `select distinct title, severity, finding_id::text from import_items where organisation_id = $1 and finding_id = any($2::uuid[])`, organisationID, ids)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out, several := map[string]OpenFinding{}, map[string]bool{}
	for rows.Next() {
		var title, severity, id string
		if err := rows.Scan(&title, &severity, &id); err != nil {
			return nil, err
		}
		key := weaknessKey(title, severity)
		if known, ok := out[key]; ok && known.ID != id {
			several[key] = true
		}
		out[key] = open[id]
	}
	for key := range several {
		delete(out, key)
	}
	return out, rows.Err()
}

// addToOpenFinding records what a later scan said as a team comment, so the
// author's own text is never rewritten.
func (s *service) addToOpenFinding(ctx context.Context, actor authz.Actor, run Run, findingID string, group findingGroup) error {
	records := "1 more record"
	if n := len(group.members); n > 1 {
		records = fmt.Sprintf("%d more records", n)
	}
	body := fmt.Sprintf("%s import (%s) found %s of this weakness and added the affected assets.", run.Adapter, shorten(run.SourceFilename, 200), records)
	if detail := trimmed(combineItems(group.members).Description); detail != "" {
		body += "\n\n" + detail
	}
	_, err := s.d.DB.Q(ctx).Exec(ctx, `insert into comments (organisation_id, target_type, target_id, body, visibility, author_id) values ($1, 'finding', $2, $3, 'team', $4)`,
		actor.OrganisationID, findingID, body, nullable(actor.UserID))
	return err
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
		if score, ok := scanner.NumberValue(m.item.CvssScore); ok && score >= 0 && score <= 10 {
			if best, has := scanner.NumberValue(out.CvssScore); !has || best < 0 || best > 10 || score > best {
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
			listed := slices.SortedFunc(slices.Values(targets[detail]), naturalsort.Compare)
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
