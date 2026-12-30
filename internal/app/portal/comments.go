package portal

// Port of src/server/services/comments.ts. Also implements the app.Comments
// port consumed by findings and reports.

import (
	"context"
	"regexp"
	"strings"
	"time"

	"dingodocs/internal/app"
	"dingodocs/internal/apperr"
	"dingodocs/internal/audit"
	"dingodocs/internal/authz"
	"dingodocs/internal/db"
	"dingodocs/internal/events"
)

// CommentError mirrors CommentError.
type CommentError struct{ Message string }

func (e *CommentError) Error() string { return e.Message }

// CommentRecord mirrors CommentRecord.
type CommentRecord struct {
	ID             string   `json:"id"`
	OrganisationID string   `json:"organisationId"`
	TargetType     string   `json:"targetType"`
	TargetID       string   `json:"targetId"`
	Body           string   `json:"body"`
	Visibility     string   `json:"visibility"`
	ParentID       *string  `json:"parentId"`
	Mentions       []string `json:"mentions"`
	AuthorID       *string  `json:"authorId"`
	CreatedAt      db.Time  `json:"createdAt"`
	EditedAt       *db.Time `json:"editedAt"`
}

// ThreadedComment mirrors ThreadedComment.
type ThreadedComment struct {
	CommentRecord
	Replies []CommentRecord `json:"replies"`
}

const commentColumns = `id, organisation_id, target_type, target_id, body, visibility, parent_id, mentions, author_id, created_at, edited_at`

func scanComment(row interface{ Scan(...any) error }) (CommentRecord, error) {
	var c CommentRecord
	err := row.Scan(&c.ID, &c.OrganisationID, &c.TargetType, &c.TargetID, &c.Body, &c.Visibility, &c.ParentID, &c.Mentions, &c.AuthorID, &c.CreatedAt, &c.EditedAt)
	if c.Mentions == nil {
		c.Mentions = []string{}
	}
	return c, err
}

var mentionPattern = regexp.MustCompile(`@([a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,})`)

// ParseMentionEmails mirrors parseMentionEmails (unique, lower-case, in
// first-seen order).
func ParseMentionEmails(body string) []string {
	out := []string{}
	seen := map[string]bool{}
	for _, m := range mentionPattern.FindAllStringSubmatch(body, -1) {
		email := strings.ToLower(strings.TrimSpace(m[1]))
		if email != "" && !seen[email] {
			seen[email] = true
			out = append(out, email)
		}
	}
	return out
}

// Comments is the comment-thread service.
type Comments struct{ D *app.Deps }

func (c *Comments) q(ctx context.Context) db.Querier { return c.D.DB.Q(ctx) }

func (c *Comments) resolveMentions(ctx context.Context, organisationID, body string) ([]string, error) {
	emails := ParseMentionEmails(body)
	if len(emails) == 0 {
		return []string{}, nil
	}
	// organisation_members/users: no RLS.
	rows, err := c.q(ctx).Query(ctx, `select u.email from organisation_members m join users u on u.id = m.user_id
where m.organisation_id = $1 and m.deleted_at is null
  and u.disabled_at is null and not (u.banned and (u.ban_expires is null or u.ban_expires > now()))
  and lower(u.email) = any($2)`, organisationID, emails)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []string{}
	seen := map[string]bool{}
	for rows.Next() {
		var email string
		if err := rows.Scan(&email); err != nil {
			return nil, err
		}
		e := strings.ToLower(strings.TrimSpace(email))
		if e != "" && !seen[e] {
			seen[e] = true
			out = append(out, e)
		}
	}
	return out, rows.Err()
}

func (c *Comments) targetEngagementID(ctx context.Context, organisationID, targetType, targetID string) (string, error) {
	var query string
	switch targetType {
	case "finding":
		query = `select f.engagement_id from findings f
join engagements e on e.id = f.engagement_id and e.organisation_id = f.organisation_id
join clients c on c.id = e.client_id and c.organisation_id = e.organisation_id
where f.id = $1 and f.organisation_id = $2 and f.deleted_at is null and e.deleted_at is null and c.deleted_at is null limit 1`
	case "report":
		query = `select r.engagement_id from reports r
join engagements e on e.id = r.engagement_id and e.organisation_id = r.organisation_id
join clients c on c.id = e.client_id and c.organisation_id = e.organisation_id
where r.id = $1 and r.organisation_id = $2 and e.deleted_at is null and c.deleted_at is null limit 1`
	default:
		return "", nil
	}
	var id string
	err := c.q(ctx).QueryRow(ctx, query, targetID, organisationID).Scan(&id)
	if db.IsNoRows(err) {
		return "", nil
	}
	return id, err
}

// commentSubject is what a comment is about, as a notification describes it.
type commentSubject struct {
	label, staffURL string
	clientCanOpen   bool
}

func (c *Comments) subject(ctx context.Context, organisationID, targetType, targetID string) (commentSubject, error) {
	var s commentSubject
	var err error
	switch targetType {
	case "finding":
		err = c.q(ctx).QueryRow(ctx, `select identifier, '/engagements/' || engagement_id || '?view=findings&finding=' || id,
  client_visible and published_at is not null and status::text = any($3)
from findings where id = $1 and organisation_id = $2 and deleted_at is null`, targetID, organisationID, visibleFindingStatuses).Scan(&s.label, &s.staffURL, &s.clientCanOpen)
	case "report":
		err = c.q(ctx).QueryRow(ctx, `select coalesce(v.title, r.title), '/reports/' || r.id, coalesce(v.visible, false)
from reports r
left join lateral (
  select `+issuedTitleSQL+` as title, true as visible
  from report_versions rv
  where rv.report_id = r.id and rv.organisation_id = r.organisation_id
    and r.status <> 'archived' and rv.client_visible = true and rv.status::text = any($3)
  order by rv.version desc limit 1
) v on true
where r.id = $1 and r.organisation_id = $2`, targetID, organisationID, portalReportStatuses).Scan(&s.label, &s.staffURL, &s.clientCanOpen)
	}
	if db.IsNoRows(err) {
		err = nil
	}
	return s, err
}

func (c *Comments) requireComment(ctx context.Context, organisationID, commentID string) (CommentRecord, error) {
	rec, err := scanComment(c.q(ctx).QueryRow(ctx, `select `+commentColumns+` from comments
where id = $1 and organisation_id = $2 and deleted_at is null limit 1`, commentID, organisationID))
	if db.IsNoRows(err) {
		return rec, &CommentError{"Comment was not found"}
	}
	return rec, err
}

// CreateInput mirrors createComment input.
type CreateInput struct {
	TargetType, TargetID, Body, Visibility, Title, ActionURL string
}

func truncate160(s string) string {
	r := []rune(s)
	if len(r) > 160 {
		return string(r[:160])
	}
	return s
}

// CreateComment mirrors createComment; the returned events are emitted by
// the caller after commit.
func (c *Comments) CreateComment(ctx context.Context, a Actor, in CreateInput) (CommentRecord, []events.Event, error) {
	body := strings.TrimSpace(in.Body)
	if body == "" {
		return CommentRecord{}, nil, &CommentError{"Comment body is required"}
	}
	mentions, err := c.resolveMentions(ctx, a.OrganisationID, body)
	if err != nil {
		return CommentRecord{}, nil, err
	}
	rec, err := scanComment(c.q(ctx).QueryRow(ctx, `insert into comments (organisation_id, target_type, target_id, body, visibility, mentions, author_id, created_at)
values ($1, $2, $3, $4, $5, $6, $7, clock_timestamp()) returning `+commentColumns, a.OrganisationID, in.TargetType, in.TargetID, body, in.Visibility, mentions, a.UserID))
	if err != nil {
		return CommentRecord{}, nil, err
	}
	var evs []events.Event
	if in.Visibility != "private" {
		engagementID, err := c.targetEngagementID(ctx, a.OrganisationID, in.TargetType, in.TargetID)
		if err != nil {
			return CommentRecord{}, nil, err
		}
		title := in.Title
		if title == "" {
			title = "Comment added"
		}
		subject, err := c.subject(ctx, a.OrganisationID, in.TargetType, in.TargetID)
		if err != nil {
			return CommentRecord{}, nil, err
		}
		clientSafe := in.Visibility == "client" && subject.clientCanOpen
		if clientSafe {
			title = "Comment on " + subject.label
		}
		evs = append(evs, events.Event{
			OrganisationID: a.OrganisationID, ActorUserID: a.UserID, EventType: "comment.created",
			Title: truncate160(title), ActionURL: in.ActionURL, EngagementID: engagementID, ClientSafe: &clientSafe,
			Payload: map[string]any{"commentId": rec.ID, "targetType": in.TargetType, "targetId": in.TargetID, "visibility": in.Visibility},
		})
	}
	return rec, evs, nil
}

// ReplyInput mirrors replyComment input.
type ReplyInput struct {
	ParentID, Body, TargetType, TargetID, Visibility, Title, ActionURL string
}

func checkReplyVisibility(root CommentRecord, actorUserID, replyVisibility string) error {
	if replyVisibility == "client" && root.Visibility != "client" {
		return &CommentError{"Comment was not found"}
	}
	if root.Visibility == "private" && (root.AuthorID == nil || *root.AuthorID != actorUserID) {
		return &CommentError{"Comment was not found"}
	}
	return nil
}

// ReplyComment mirrors replyComment.
func (c *Comments) ReplyComment(ctx context.Context, a Actor, in ReplyInput) (CommentRecord, []events.Event, error) {
	body := strings.TrimSpace(in.Body)
	if body == "" {
		return CommentRecord{}, nil, &CommentError{"Comment body is required"}
	}
	parent, err := c.requireComment(ctx, a.OrganisationID, in.ParentID)
	if err != nil {
		return CommentRecord{}, nil, err
	}
	rootParentID := parent.ID
	root := parent
	if parent.ParentID != nil {
		rootParentID = *parent.ParentID
		if root, err = c.requireComment(ctx, a.OrganisationID, *parent.ParentID); err != nil {
			return CommentRecord{}, nil, err
		}
	}
	if err := checkReplyVisibility(root, a.UserID, in.Visibility); err != nil {
		return CommentRecord{}, nil, err
	}
	if (in.TargetType != "" && root.TargetType != in.TargetType) || (in.TargetID != "" && root.TargetID != in.TargetID) {
		return CommentRecord{}, nil, &CommentError{"Reply parent must belong to the same target"}
	}
	visibility := in.Visibility
	if visibility == "" {
		visibility = root.Visibility
	}
	mentions, err := c.resolveMentions(ctx, a.OrganisationID, body)
	if err != nil {
		return CommentRecord{}, nil, err
	}
	rec, err := scanComment(c.q(ctx).QueryRow(ctx, `insert into comments (organisation_id, target_type, target_id, body, visibility, parent_id, mentions, author_id, created_at)
values ($1, $2, $3, $4, $5, $6, $7, $8, clock_timestamp()) returning `+commentColumns,
		a.OrganisationID, root.TargetType, root.TargetID, body, visibility, rootParentID, mentions, a.UserID))
	if err != nil {
		return CommentRecord{}, nil, err
	}
	// Private replies are author-only; never fan them out.
	if visibility == "private" {
		return rec, nil, nil
	}
	engagementID, err := c.targetEngagementID(ctx, a.OrganisationID, root.TargetType, root.TargetID)
	if err != nil {
		return CommentRecord{}, nil, err
	}
	payload := func() map[string]any {
		return map[string]any{"commentId": rec.ID, "parentId": rootParentID, "targetType": root.TargetType, "targetId": root.TargetID, "visibility": visibility}
	}
	subject, err := c.subject(ctx, a.OrganisationID, root.TargetType, root.TargetID)
	if err != nil {
		return CommentRecord{}, nil, err
	}
	title, actionURL := in.Title, in.ActionURL
	if title == "" {
		title = strings.TrimSpace("Reply on " + subject.label)
	}
	if actionURL == "" {
		actionURL = subject.staffURL
	}
	title = truncate160(title)
	// Only client-visible threads on something the client can open may reach
	// portal users.
	clientSafe := root.Visibility == "client" && visibility == "client" && subject.clientCanOpen
	return rec, []events.Event{
		{OrganisationID: a.OrganisationID, ActorUserID: a.UserID, EventType: "comment.created", Title: title,
			ActionURL: actionURL, EngagementID: engagementID, Payload: payload(), WebhookOnly: true},
		{OrganisationID: a.OrganisationID, ActorUserID: a.UserID, EventType: "comment.replied", Title: title,
			ActionURL: actionURL, EngagementID: engagementID, ClientSafe: &clientSafe, Payload: payload()},
	}, nil
}

// ChangeComment replaces a comment's text, or removes it when body is nil. The
// earlier text is kept in comment_revisions, and removal is a soft delete.
func (s *Service) ChangeComment(ctx context.Context, a authz.Actor, commentID string, body *string) error {
	c := &Comments{D: s.D}
	return s.D.DB.Tx(ctx, func(ctx context.Context) error {
		q := c.q(ctx)
		notFound := apperr.NotFound("Comment was not found")
		current, err := scanComment(q.QueryRow(ctx, `select `+commentColumns+` from comments
where id = $1 and organisation_id = $2 and target_type in ('finding', 'report') and deleted_at is null
  and (visibility <> 'private' or author_id = $3) limit 1 for update`, commentID, a.OrganisationID, a.UserID))
		if db.IsNoRows(err) {
			return notFound
		}
		if err != nil {
			return err
		}
		engagementID, err := c.targetEngagementID(ctx, a.OrganisationID, current.TargetType, current.TargetID)
		if err != nil {
			return err
		}
		if engagementID == "" {
			return notFound
		}
		var roles []authz.Role
		if a.IsClient() {
			if current.Visibility != "client" {
				return notFound
			}
			if _, err := s.requireWritablePortalEngagement(ctx, actorOf(a), engagementID); err != nil {
				return err
			}
			switch current.TargetType {
			case "finding":
				var findingStatus string
				err := q.QueryRow(ctx, `select status::text from findings
where id = $1 and organisation_id = $2 and engagement_id = $3 and client_visible = true
  and published_at is not null and status::text = any($4) and deleted_at is null limit 1 for share`,
					current.TargetID, a.OrganisationID, engagementID, visibleFindingStatuses).Scan(&findingStatus)
				if db.IsNoRows(err) {
					return notFound
				}
				if err != nil {
					return err
				}
				if findingStatus == "closed" || findingStatus == "resolved" {
					return apperr.Domain("Comments cannot be changed on a " + findingStatus + " finding")
				}
			case "report":
				var reportStatus string
				var lockedByPriorVersion bool
				err := q.QueryRow(ctx, `select rv.status::text,
exists (
  select 1 from report_versions pv
  where pv.report_id = r.id
    and pv.organisation_id = r.organisation_id
    and pv.version < rv.version
    and (pv.immutable or pv.status::text in ('approved', 'published', 'superseded'))
    and ($5 <= coalesce(pv.published_at, pv.client_approved_at, pv.approved_at, rv.created_at) or $5 < rv.created_at)
)
from reports r
join report_versions rv on rv.report_id = r.id and rv.organisation_id = r.organisation_id and rv.version = r.current_version
where r.id = $1 and r.organisation_id = $2 and r.engagement_id = $3 and r.status <> 'archived'
  and rv.client_visible = true and rv.status::text = any($4) limit 1 for share of r, rv`,
					current.TargetID, a.OrganisationID, engagementID, portalReportStatuses, current.CreatedAt.Time).Scan(&reportStatus, &lockedByPriorVersion)
				if db.IsNoRows(err) {
					return notFound
				}
				if err != nil {
					return err
				}
				if reportStatus != "client_review" {
					return apperr.Domain("Comments cannot be changed after a report has left client review")
				}
				if lockedByPriorVersion {
					return apperr.Domain("Comments from an earlier accepted or published report version cannot be changed")
				}
			}
		} else {
			if roles, err = s.D.Checker.AssertEngagementAccess(ctx, a.UserID, a.OrganisationID, engagementID); err != nil {
				return err
			}
			var status string
			var archivedAt *time.Time
			if err := q.QueryRow(ctx, `select status::text, archived_at from engagements where id = $1 and organisation_id = $2`,
				engagementID, a.OrganisationID).Scan(&status, &archivedAt); err != nil {
				return err
			}
			if err := assertEngagementWritable(status, archivedAt); err != nil {
				return err
			}
		}
		facts := authz.CommentFacts{Visibility: current.Visibility}
		if current.AuthorID != nil {
			facts.AuthorID = *current.AuthorID
		}
		if err := q.QueryRow(ctx, `select exists (select 1 from organisation_members where organisation_id = $1 and user_id = $2 and role::text = any($3)),
  exists (select 1 from comments where organisation_id = $1 and parent_id = $4 and deleted_at is null)`,
			a.OrganisationID, current.AuthorID, []string{string(authz.ClientUser), string(authz.ClientAdministrator)}, current.ID).Scan(&facts.FromClient, &facts.HasReplies); err != nil {
			return err
		}
		edit, remove := authz.CommentChanges(facts, a.UserID, roles)
		action := "comment.edited"
		if body == nil {
			action = "comment.removed"
			if facts.HasReplies {
				return apperr.Domain("This comment has replies, so it cannot be removed. Its author can still edit it.")
			}
			if !remove {
				return apperr.Domain("You cannot remove this comment")
			}
			_, err = q.Exec(ctx, `update comments set deleted_at = now() where id = $1 and organisation_id = $2`, current.ID, a.OrganisationID)
		} else {
			if !edit {
				return apperr.Domain("You cannot edit this comment")
			}
			if *body == current.Body {
				return nil
			}
			var mentions []string
			if mentions, err = c.resolveMentions(ctx, a.OrganisationID, *body); err != nil {
				return err
			}
			if _, err := q.Exec(ctx, `insert into comment_revisions (organisation_id, comment_id, body, edited_by) values ($1, $2, $3, $4)`,
				a.OrganisationID, current.ID, current.Body, a.UserID); err != nil {
				return err
			}
			_, err = q.Exec(ctx, `update comments set body = $1, mentions = $2, edited_at = now() where id = $3 and organisation_id = $4`,
				*body, mentions, current.ID, a.OrganisationID)
		}
		if err != nil {
			return err
		}
		return s.insertAudit(ctx, audit.Event{
			OrganisationID: a.OrganisationID, ActorID: a.UserID, Action: action, TargetType: "comment", TargetID: current.ID,
			Metadata: map[string]any{"targetType": current.TargetType, "targetId": current.TargetID, "engagementId": engagementID, "visibility": current.Visibility},
		})
	})
}

// ListComments mirrors listComments (roots with replies, oldest first).
func (c *Comments) ListComments(ctx context.Context, a Actor, targetType, targetID string, visibility []string) ([]ThreadedComment, error) {
	var args db.Args
	conds := []string{
		"organisation_id = " + args.Add(a.OrganisationID),
		"target_type = " + args.Add(targetType),
		"target_id = " + args.Add(targetID),
		"deleted_at is null",
	}
	if a.UserID != "" {
		conds = append(conds, "(visibility <> 'private' or author_id = "+args.Add(a.UserID)+")")
	} else {
		conds = append(conds, "visibility <> 'private'")
	}
	if len(visibility) > 0 {
		conds = append(conds, "visibility = any("+args.Add(visibility)+")")
	}
	rows, err := c.q(ctx).Query(ctx, `select `+commentColumns+` from comments where `+db.And(conds...)+` order by created_at asc, id asc`, args.Values()...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var all []CommentRecord
	for rows.Next() {
		rec, err := scanComment(rows)
		if err != nil {
			return nil, err
		}
		all = append(all, rec)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	out := []ThreadedComment{}
	for _, root := range all {
		if root.ParentID != nil {
			continue
		}
		t := ThreadedComment{CommentRecord: root, Replies: []CommentRecord{}}
		for _, r := range all {
			if r.ParentID != nil && *r.ParentID == root.ID {
				t.Replies = append(t.Replies, r)
			}
		}
		out = append(out, t)
	}
	return out, nil
}

// commentsPort adapts Comments to app.Comments. It emits events after the
// call returns; callers inside a transaction should prefer the domain
// methods (CreateComment/ReplyComment) and emit after commit themselves.
type commentsPort struct{ c *Comments }

func (p commentsPort) Create(ctx context.Context, a authz.Actor, in app.CommentInput) (string, error) {
	rec, evs, err := p.c.CreateComment(ctx, actorOf(a), CreateInput{TargetType: in.TargetType, TargetID: in.TargetID,
		Body: in.Body, Visibility: in.Visibility, Title: in.Title, ActionURL: in.ActionURL})
	if err != nil {
		return "", err
	}
	emitAll(ctx, p.c.D, evs)
	return rec.ID, nil
}

func (p commentsPort) Reply(ctx context.Context, a authz.Actor, parentID, body string) (string, error) {
	rec, evs, err := p.c.ReplyComment(ctx, actorOf(a), ReplyInput{ParentID: parentID, Body: body})
	if err != nil {
		return "", err
	}
	emitAll(ctx, p.c.D, evs)
	return rec.ID, nil
}

func emitAll(ctx context.Context, d *app.Deps, evs []events.Event) {
	for _, e := range evs {
		d.Events.Emit(db.WithoutScope(ctx), e)
	}
}
