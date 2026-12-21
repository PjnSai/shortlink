// Package web renders the pages the Go server serves itself. The Vue app
// gets added here later.
package web

import (
	"bytes"
	_ "embed"
	"html/template"
	"net/http"
)

//go:embed page.html
var pageHTML string

var pageTmpl = template.Must(template.New("page").Parse(pageHTML))

type Page struct {
	Title   string
	Message string
}

var (
	NotFound = Page{
		Title:   "Link not found",
		Message: "There's no short link at this address. Check that it was copied in full.",
	}
	Disabled = Page{
		Title:   "Link disabled",
		Message: "This short link has been turned off and no longer goes anywhere.",
	}
	Expired = Page{
		Title:   "Link expired",
		Message: "This short link has expired and no longer goes anywhere.",
	}
	TooManyRequests = Page{
		Title:   "Too many requests",
		Message: "Too many links have been opened from your network in a short time. Please wait a moment and try again.",
	}
	ServerError = Page{
		Title:   "Something went wrong",
		Message: "The link couldn't be opened just now. Please try again in a moment.",
	}
)

// WritePage renders into a buffer first, so a template error can't leave a
// half-written page behind a 200 status.
func WritePage(w http.ResponseWriter, status int, p Page) error {
	var buf bytes.Buffer
	if err := pageTmpl.Execute(&buf, p); err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return err
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_, err := w.Write(buf.Bytes())
	return err
}
