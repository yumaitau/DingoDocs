package db

import (
	"strings"
	"unicode/utf8"
)

// SearchQuery returns the SQL tsquery for text a person typed into a search
// box. It keeps websearch syntax (quotes, or, -word) and also matches words by
// their beginning, so "north" finds "Northstar" while it is being typed.
func SearchQuery(args *Args, query string) string {
	expr := "websearch_to_tsquery('simple', " + args.Add(query) + ")"
	if prefix := prefixQuery(query); prefix != "" {
		expr = "(" + expr + " || to_tsquery('simple', " + args.Add(prefix) + "))"
	}
	return expr
}

var searchTermEscaper = strings.NewReplacer(`\`, `\\`, `'`, `''`)

// prefixQuery writes query as a to_tsquery expression in which every word is a
// prefix. It returns "" when the text uses websearch operators, whose meaning
// a second, looser query would undo.
func prefixQuery(query string) string {
	if strings.Contains(query, `"`) {
		return ""
	}
	var terms []string
	for _, word := range strings.Fields(query) {
		if strings.HasPrefix(word, "-") || strings.EqualFold(word, "or") {
			return ""
		}
		// Quoted text goes through the same parser as the indexed text, so
		// references and host names split alike.
		term := "'" + searchTermEscaper.Replace(word) + "'"
		if utf8.RuneCountInString(word) > 1 {
			term += ":*"
		}
		terms = append(terms, term)
	}
	return strings.Join(terms, " & ")
}
