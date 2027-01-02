package audit

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"

	"dingodocs/internal/db"
)

// ResendSIEM queues the events again that delivery has given up
// (dead_letter), for all organisations or for one, and returns how many. With
// dryRun it only counts. Every organisation concerned gets an audit entry in
// the same transaction; events without an organisation get one without.
func (l *Logger) ResendSIEM(ctx context.Context, organisationID string, dryRun bool) (int, error) {
	total := 0
	err := l.DB.Tx(db.WithoutScope(ctx), func(ctx context.Context) error {
		query := `with again as (
  update siem_deliveries
  set status = 'queued', attempts = 0, content_refusals = 0, available_at = now(), locked_at = null, failed_at = null, last_error = null
  where status = 'dead_letter' and ($1 = '' or organisation_id::text = $1)
  returning organisation_id
)
select coalesce(organisation_id::text, ''), count(*)::int from again group by 1 order by 1`
		if dryRun {
			query = `select coalesce(organisation_id::text, ''), count(*)::int from siem_deliveries
where status = 'dead_letter' and ($1 = '' or organisation_id::text = $1) group by 1 order by 1`
		}
		rows, err := l.DB.Q(ctx).Query(ctx, query, organisationID)
		if err != nil {
			return err
		}
		counts := map[string]int{}
		for rows.Next() {
			var id string
			var n int
			if err := rows.Scan(&id, &n); err != nil {
				rows.Close()
				return err
			}
			counts[id] = n
			total += n
		}
		rows.Close()
		if err := rows.Err(); err != nil || dryRun {
			return err
		}
		for id, n := range counts {
			if err := l.Record(ctx, RequestMeta{}, Event{
				OrganisationID: id,
				Action:         "siem.events_resent",
				TargetType:     "siem_delivery",
				Metadata:       map[string]any{"events": n, "source": "command line"},
			}); err != nil {
				return err
			}
		}
		return nil
	})
	return total, err
}

// ResendSIEMUsage is the help text of dingodocs siem-resend.
const ResendSIEMUsage = `usage: dingodocs siem-resend [--organisation <uuid>] [--dry-run]

Queues the audit events again that were given up, for example after the SIEM was
unreachable for more than a week. The running server then delivers them. Events
that were delivered are not sent again.

  --organisation <uuid>  only the events of one organisation
  --dry-run              only say how many there are
`

// RunResendSIEM is the command dingodocs siem-resend.
func RunResendSIEM(ctx context.Context, l *Logger, args []string, out io.Writer) error {
	flags := flag.NewFlagSet("siem-resend", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	organisation := flags.String("organisation", "", "")
	dryRun := flags.Bool("dry-run", false, "")
	err := flags.Parse(args)
	if errors.Is(err, flag.ErrHelp) {
		_, err = fmt.Fprint(out, ResendSIEMUsage)
		return err
	}
	if err != nil || flags.NArg() > 0 {
		return errors.New(ResendSIEMUsage)
	}
	id := strings.ToLower(strings.TrimSpace(*organisation))
	given := false
	flags.Visit(func(f *flag.Flag) { given = given || f.Name == "organisation" })
	if given && !db.IsUUID(id) {
		return errors.New("--organisation must be the UUID of an organisation")
	}
	n, err := l.ResendSIEM(ctx, id, *dryRun)
	if err != nil {
		return err
	}
	if *dryRun {
		_, err = fmt.Fprintf(out, "%d given-up event(s) can be sent again\n", n)
		return err
	}
	if _, err = fmt.Fprintf(out, "%d event(s) queued again\n", n); err == nil && n > 0 && strings.TrimSpace(l.SIEMWebhookURL) == "" {
		_, err = fmt.Fprintln(out, "SIEM_WEBHOOK_URL is not set here. The events wait until a server runs with it.")
	}
	return err
}
