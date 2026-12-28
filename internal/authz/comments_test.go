package authz

import "testing"

func TestCommentChanges(t *testing.T) {
	approver, tester := []Role{EngagementManager}, []Role{Consultant}
	for _, c := range []struct {
		name         string
		facts        CommentFacts
		roles        []Role
		edit, remove bool
	}{
		{"own team comment", CommentFacts{AuthorID: "me", Visibility: "team"}, tester, true, true},
		{"own comment with replies", CommentFacts{AuthorID: "me", Visibility: "team", HasReplies: true}, tester, true, false},
		{"own client comment without approval rights", CommentFacts{AuthorID: "me", Visibility: "client"}, tester, false, true},
		{"own client comment", CommentFacts{AuthorID: "me", Visibility: "client"}, approver, true, true},
		{"a colleague's comment", CommentFacts{AuthorID: "them", Visibility: "team"}, tester, false, false},
		{"a colleague's comment, as approver", CommentFacts{AuthorID: "them", Visibility: "client"}, approver, false, true},
		{"a colleague's private comment", CommentFacts{AuthorID: "them", Visibility: "private"}, approver, false, false},
		{"a client's comment, as approver", CommentFacts{AuthorID: "them", FromClient: true, Visibility: "client"}, approver, false, false},
		{"a client's own comment", CommentFacts{AuthorID: "me", FromClient: true, Visibility: "client"}, nil, true, true},
		{"a former member's comment", CommentFacts{Visibility: "team"}, tester, false, false},
	} {
		if edit, remove := CommentChanges(c.facts, "me", c.roles); edit != c.edit || remove != c.remove {
			t.Errorf("%s: edit %v remove %v, want %v %v", c.name, edit, remove, c.edit, c.remove)
		}
	}
}
