package server

import (
	"net/http"

	"github.com/go-chi/chi/v5"
)

// recorder wraps a chi.Router and records every full pattern a domain
// registers so ownership can be checked. Group()/With() keep recording.
type recorder struct {
	chi.Router
	prefix   string
	patterns *[]string
}

func newRecorder(r chi.Router) (*recorder, *[]string) {
	var ps []string
	return &recorder{Router: r, patterns: &ps}, &ps
}

func (r *recorder) add(p string) { *r.patterns = append(*r.patterns, r.prefix+p) }

func (r *recorder) wrap(c chi.Router, prefix string) *recorder {
	return &recorder{Router: c, prefix: prefix, patterns: r.patterns}
}

func (r *recorder) With(m ...func(http.Handler) http.Handler) chi.Router {
	return r.wrap(r.Router.With(m...), r.prefix)
}

func (r *recorder) Group(fn func(chi.Router)) chi.Router {
	var inner chi.Router
	out := r.Router.Group(func(c chi.Router) {
		inner = r.wrap(c, r.prefix)
		fn(inner)
	})
	return r.wrap(out, r.prefix)
}

func (r *recorder) Route(pattern string, fn func(chi.Router)) chi.Router {
	return r.Router.Route(pattern, func(c chi.Router) { fn(r.wrap(c, r.prefix+pattern)) })
}

func (r *recorder) Mount(pattern string, h http.Handler) {
	r.add(pattern + "/")
	r.Router.Mount(pattern, h)
}

func (r *recorder) Handle(p string, h http.Handler)         { r.add(p); r.Router.Handle(p, h) }
func (r *recorder) HandleFunc(p string, h http.HandlerFunc) { r.add(p); r.Router.HandleFunc(p, h) }
func (r *recorder) Method(m, p string, h http.Handler)      { r.add(p); r.Router.Method(m, p, h) }
func (r *recorder) MethodFunc(m, p string, h http.HandlerFunc) {
	r.add(p)
	r.Router.MethodFunc(m, p, h)
}
func (r *recorder) Connect(p string, h http.HandlerFunc) { r.add(p); r.Router.Connect(p, h) }
func (r *recorder) Delete(p string, h http.HandlerFunc)  { r.add(p); r.Router.Delete(p, h) }
func (r *recorder) Get(p string, h http.HandlerFunc)     { r.add(p); r.Router.Get(p, h) }
func (r *recorder) Head(p string, h http.HandlerFunc)    { r.add(p); r.Router.Head(p, h) }
func (r *recorder) Options(p string, h http.HandlerFunc) { r.add(p); r.Router.Options(p, h) }
func (r *recorder) Patch(p string, h http.HandlerFunc)   { r.add(p); r.Router.Patch(p, h) }
func (r *recorder) Post(p string, h http.HandlerFunc)    { r.add(p); r.Router.Post(p, h) }
func (r *recorder) Put(p string, h http.HandlerFunc)     { r.add(p); r.Router.Put(p, h) }
func (r *recorder) Trace(p string, h http.HandlerFunc)   { r.add(p); r.Router.Trace(p, h) }
