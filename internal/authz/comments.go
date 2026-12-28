package authz

// CommentFacts is what decides who may change a comment.
type CommentFacts struct {
	AuthorID   string // "" when the author's account is gone
	FromClient bool
	Visibility string
	HasReplies bool
}

// CommentChanges reports whether a viewer may edit or remove a comment on an
// engagement that is still open. Authors may do both. Staff need approval
// rights to change what clients read, and with them may also remove a
// colleague's comment. Nobody else changes a client's comment, and a comment
// with replies stays so that the thread keeps its meaning. Clients pass no
// roles.
func CommentChanges(c CommentFacts, userID string, roles []Role) (edit, remove bool) {
	author := userID != "" && c.AuthorID == userID
	approver := false
	for _, r := range roles {
		approver = approver || HasPermission(r, FindingApprove)
	}
	edit = author && (c.FromClient || c.Visibility != "client" || approver)
	remove = !c.HasReplies && (author || (approver && !c.FromClient && c.Visibility != "private"))
	return edit, remove
}
