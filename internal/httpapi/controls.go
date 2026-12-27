package httpapi

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/PjnSai/shortlink/internal/cache"
	"github.com/PjnSai/shortlink/internal/codegen"
	"github.com/PjnSai/shortlink/internal/config"
	"github.com/PjnSai/shortlink/internal/invites"
	"github.com/PjnSai/shortlink/internal/store"
	"github.com/PjnSai/shortlink/internal/validate"
)

const (
	// maxReason is the CHECK constraint on the reasons in links.
	maxReason = 500
	maxSearch = 200
	// maxPageSize caps what a request can ask for.
	maxPageSize = 100
)

// ControlStore is the part of store.Links only the admin uses.
type ControlStore interface {
	Search(ctx context.Context, f store.LinkFilter, page, size int) ([]store.AdminLink, bool, error)
	Totals(ctx context.Context, day time.Time) (store.Totals, error)
	Disable(ctx context.Context, code, reason string) error
	Enable(ctx context.Context, code string) error
	Hold(ctx context.Context, code string, keepFor time.Duration, reason string) error
	ReleaseHold(ctx context.Context, code string) error
	DeleteByAdmin(ctx context.Context, code string) error
	CountBulk(ctx context.Context, t store.BulkTarget) (int, error)
	BulkDisable(ctx context.Context, t store.BulkTarget, reason string) (int64, []string, error)
	UndoBulk(ctx context.Context, id int64) ([]string, int, error)
	DeletedPage(ctx context.Context, page, size int) ([]store.DeletedLink, bool, error)
	DeletedCode(ctx context.Context, id int64) (string, error)
	EraseDeleted(ctx context.Context, id int64) error
	BlockedDomains(ctx context.Context) (blocked, unblocked []store.BlockedDomain, err error)
	EraseUnblocked(ctx context.Context, id int64) error
	UnblockDomain(ctx context.Context, domain string) error
}

// InviteStore is store.Invites, made for the admin pages.
type InviteStore interface {
	Create(ctx context.Context, n store.NewInvite) (store.Invite, error)
	List(ctx context.Context) ([]store.Invite, error)
	Revoke(ctx context.Context, id int64) error
	ClearLabel(ctx context.Context, id int64) error
}

// SwitchStore is store.Settings, made for the admin pages.
type SwitchStore interface {
	CreationPaused(ctx context.Context) (bool, error)
	InviteMode(ctx context.Context) (*bool, error)
	Change(ctx context.Context, c store.SwitchChange) error
}

// LinkChanger runs a change to links and clears the cache to match. In
// production it's the cache.
type LinkChanger interface {
	Change(ctx context.Context, change func(ctx context.Context) ([]string, error)) (cleared bool, err error)
	Remove(ctx context.Context, code string, remove func(ctx context.Context) error) error
}

// noCache is the LinkChanger for a server with no cache.
type noCache struct{}

func (noCache) Change(ctx context.Context, change func(ctx context.Context) ([]string, error)) (bool, error) {
	_, err := change(ctx)
	return true, err
}

func (noCache) Remove(ctx context.Context, _ string, remove func(ctx context.Context) error) error {
	return remove(ctx)
}

func addControls(routes map[string]adminHandler, d Deps) {
	for pattern, h := range map[string]adminHandler{
		"GET stats":                         handleTotals(d),
		"GET links":                         handleSearch(d),
		"DELETE links/{code}":               handleAdminDelete(d),
		"POST links/{code}/disable":         handleDisable(d),
		"POST links/{code}/enable":          handleEnable(d),
		"POST links/{code}/hold":            handleHold(d),
		"DELETE links/{code}/hold":          handleReleaseHold(d),
		"POST links/bulk-disable":           handleBulkDisable(d),
		"POST links/bulk-disable/{id}/undo": handleUndoBulk(d),
		"GET deleted-links":                 handleDeletedLinks(d),
		"DELETE deleted-links/{id}":         handleEraseDeleted(d),
		"GET blocked-domains":               handleBlockedDomains(d),
		"DELETE blocked-domains/{domain}":   handleUnblock(d),
		"DELETE unblocked-domains/{id}":     handleEraseUnblocked(d),
		"GET invites":                       handleListInvites(d),
		"POST invites":                      handleCreateInvite(d),
		"POST invites/{id}/revoke":          handleInviteChange(d, "revoking invite", d.Admin.Invites.Revoke),
		"POST invites/{id}/clear-label":     handleInviteChange(d, "clearing invite label", d.Admin.Invites.ClearLabel),
		"GET settings":                      handleSettings(d),
		"PUT settings":                      handleChangeSettings(d),
	} {
		method, path, _ := strings.Cut(pattern, " ")
		routes[method+" "+adminPath+path] = h
	}
}

// adminError answers for errors from the admin routes. Anything it doesn't
// know is logged and hidden.
func adminError(w http.ResponseWriter, d Deps, doing string, err error) {
	var invalid *validate.Error
	switch {
	case errors.As(err, &invalid):
		writeError(w, http.StatusBadRequest, invalid.Code, invalid.Message)
	case errors.Is(err, store.ErrNotFound), errors.Is(err, store.ErrInviteNotFound):
		writeError(w, http.StatusNotFound, "not_found", "There's nothing with that code or id.")
	case errors.Is(err, store.ErrNotDisabled):
		writeError(w, http.StatusConflict, "not_disabled", "Only a disabled link can be changed like this.")
	case errors.Is(err, store.ErrOnHold):
		writeError(w, http.StatusConflict, "on_hold", "This link is on hold. Release it before deleting it.")
	case errors.Is(err, store.ErrNoCreator):
		writeError(w, http.StatusConflict, "creator_unknown", "This link is too old to find others by the same creator.")
	case errors.Is(err, cache.ErrNotCleared):
		d.Logger.Warn(doing, "err", err)
		writeUnavailable(w)
	default:
		d.Logger.Error(doing, "err", err)
		writeUnavailable(w)
	}
}

func badRequest(w http.ResponseWriter, message string) {
	writeError(w, http.StatusBadRequest, "invalid_request", message)
}

// pathCode reads a link's code. One that can't exist gets the same answer as
// one that doesn't.
func pathCode(w http.ResponseWriter, r *http.Request, d Deps) (string, bool) {
	code := r.PathValue("code")
	if !codegen.Valid(code) {
		adminError(w, d, "", store.ErrNotFound)
		return "", false
	}
	return code, true
}

func pathID(w http.ResponseWriter, r *http.Request, d Deps) (int64, bool) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id < 1 {
		adminError(w, d, "", store.ErrNotFound)
		return 0, false
	}
	return id, true
}

// cleanReason requires a reason someone can read later.
func cleanReason(w http.ResponseWriter, typed string) (string, bool) {
	reason := strings.TrimSpace(typed)
	if reason == "" || utf8.RuneCountInString(reason) > maxReason || strings.ContainsFunc(reason, unicode.IsControl) {
		badRequest(w, fmt.Sprintf("Give a reason on one line, up to %d characters.", maxReason))
		return "", false
	}
	return reason, true
}

// pageOf reads page and page_size.
func pageOf(w http.ResponseWriter, q url.Values, defaultSize int) (page, size int, ok bool) {
	page, size = 1, defaultSize
	for name, limit := range map[string]int{"page": maxAuditPage, "page_size": maxPageSize} {
		raw := q.Get(name)
		if raw == "" {
			continue
		}
		n, err := strconv.Atoi(raw)
		if err != nil || n < 1 || n > limit {
			badRequest(w, fmt.Sprintf("%s must be a whole number from 1 to %d.", name, limit))
			return 0, 0, false
		}
		if name == "page" {
			page = n
		} else {
			size = n
		}
	}
	return page, size, true
}

type usage struct {
	Used int64 `json:"used"`
	Cap  int64 `json:"cap"`
}

type totalsResponse struct {
	Links             usage `json:"links"`
	Disabled          int64 `json:"disabled_links"`
	ClicksToday       int64 `json:"clicks_today"`
	CreatedToday      usage `json:"links_created_today"`
	NewReferrersToday usage `json:"new_referrers_today"`
}

func handleTotals(d Deps) adminHandler {
	return func(w http.ResponseWriter, r *http.Request, _ adminSession) {
		t, err := d.Admin.Links.Totals(r.Context(), utcDay(d.Now()))
		if err != nil {
			adminError(w, d, "reading totals", err)
			return
		}
		writeJSON(w, http.StatusOK, totalsResponse{
			Links:             usage{t.Links, d.Caps.Stored},
			Disabled:          t.Disabled,
			ClicksToday:       t.ClicksToday,
			CreatedToday:      usage{t.CreatedToday, d.Caps.Daily},
			NewReferrersToday: usage{t.ReferrersToday, d.Admin.ReferrerCap},
		})
	}
}

type searchResponse struct {
	Links []store.AdminLink `json:"links"`
	Page  int               `json:"page"`
	More  bool              `json:"more"`
}

func handleSearch(d Deps) adminHandler {
	return func(w http.ResponseWriter, r *http.Request, _ adminSession) {
		q := r.URL.Query()
		page, size, ok := pageOf(w, q, d.Admin.ListPageSize)
		if !ok {
			return
		}
		f := store.LinkFilter{Text: strings.TrimSpace(q.Get("q")), Status: q.Get("status")}
		if !utf8.ValidString(f.Text) || strings.ContainsRune(f.Text, 0) || utf8.RuneCountInString(f.Text) > maxSearch {
			badRequest(w, fmt.Sprintf("Search text can be at most %d characters.", maxSearch))
			return
		}
		if f.Status != "" && f.Status != store.StatusActive && f.Status != store.StatusDisabled {
			badRequest(w, "status must be active or disabled.")
			return
		}
		if raw := q.Get("domain"); raw != "" {
			domain, err := validate.Domain(raw)
			if err != nil {
				adminError(w, d, "searching links", err)
				return
			}
			f.Domain = domain
		}
		if raw := q.Get("invite"); raw != "" {
			id, err := strconv.ParseInt(raw, 10, 64)
			if err != nil || id < 1 {
				badRequest(w, "invite must be an invite's id.")
				return
			}
			f.InviteID = id
		}

		links, more, err := d.Admin.Links.Search(r.Context(), f, page, size)
		if err != nil {
			adminError(w, d, "searching links", err)
			return
		}
		for i := range links {
			links[i].EraseAt = d.eraseAt(links[i].DisabledAt, links[i].HoldUntil)
		}
		writeJSON(w, http.StatusOK, searchResponse{Links: links, Page: page, More: more})
	}
}

// eraseAt is when a disabled link can be erased, or nil if it isn't disabled.
func (d Deps) eraseAt(disabledAt, holdUntil *time.Time) *time.Time {
	if disabledAt == nil {
		return nil
	}
	at := disabledAt.Add(d.DisabledRetention)
	if holdUntil != nil && holdUntil.After(at) {
		at = *holdUntil
	}
	return &at
}

// changedResponse answers a change that has been saved. If cache_cleared is
// false, a link may take a little longer to follow it.
type changedResponse struct {
	CacheCleared bool `json:"cache_cleared"`
}

// changeLink runs a change to one link. Its code is cleared from the cache
// unless the store says nothing changed.
func changeLink(w http.ResponseWriter, r *http.Request, d Deps, doing, code string, change func(ctx context.Context) error) {
	cleared, err := d.Admin.Cache.Change(r.Context(), func(ctx context.Context) ([]string, error) {
		err := change(ctx)
		if errors.Is(err, store.ErrNotFound) || errors.Is(err, store.ErrNotDisabled) {
			return nil, err
		}
		return []string{code}, err
	})
	if err != nil {
		adminError(w, d, doing, err)
		return
	}
	writeJSON(w, http.StatusOK, changedResponse{CacheCleared: cleared})
}

type reasonRequest struct {
	Reason string `json:"reason"`
}

func handleDisable(d Deps) adminHandler {
	return func(w http.ResponseWriter, r *http.Request, _ adminSession) {
		code, ok := pathCode(w, r, d)
		if !ok {
			return
		}
		var req reasonRequest
		if !decodeJSON(w, r, &req) {
			return
		}
		reason, ok := cleanReason(w, req.Reason)
		if !ok {
			return
		}
		changeLink(w, r, d, "disabling link", code, func(ctx context.Context) error {
			return d.Admin.Links.Disable(ctx, code, reason)
		})
	}
}

func handleEnable(d Deps) adminHandler {
	return func(w http.ResponseWriter, r *http.Request, _ adminSession) {
		code, ok := pathCode(w, r, d)
		if !ok {
			return
		}
		changeLink(w, r, d, "enabling link", code, func(ctx context.Context) error {
			return d.Admin.Links.Enable(ctx, code)
		})
	}
}

type holdRequest struct {
	// Days counts from when the link was disabled.
	Days   int    `json:"days"`
	Reason string `json:"reason"`
}

func handleHold(d Deps) adminHandler {
	const day = 24 * time.Hour
	usual, longest := int(d.DisabledRetention/day), int(config.MaxHold/day)
	return func(w http.ResponseWriter, r *http.Request, _ adminSession) {
		code, ok := pathCode(w, r, d)
		if !ok {
			return
		}
		var req holdRequest
		if !decodeJSON(w, r, &req) {
			return
		}
		if req.Days <= usual || req.Days > longest {
			badRequest(w, fmt.Sprintf("days counts from when the link was disabled and must be from %d to %d.", usual+1, longest))
			return
		}
		reason, ok := cleanReason(w, req.Reason)
		if !ok {
			return
		}
		if err := d.Admin.Links.Hold(r.Context(), code, time.Duration(req.Days)*day, reason); err != nil {
			adminError(w, d, "holding link", err)
			return
		}
		writeNoContent(w)
	}
}

func handleReleaseHold(d Deps) adminHandler {
	return func(w http.ResponseWriter, r *http.Request, _ adminSession) {
		code, ok := pathCode(w, r, d)
		if !ok {
			return
		}
		if err := d.Admin.Links.ReleaseHold(r.Context(), code); err != nil {
			adminError(w, d, "releasing hold", err)
			return
		}
		writeNoContent(w)
	}
}

func handleAdminDelete(d Deps) adminHandler {
	return func(w http.ResponseWriter, r *http.Request, _ adminSession) {
		code, ok := pathCode(w, r, d)
		if !ok {
			return
		}
		err := d.Admin.Cache.Remove(r.Context(), code, func(ctx context.Context) error {
			return d.Admin.Links.DeleteByAdmin(ctx, code)
		})
		if err != nil {
			adminError(w, d, "deleting link", err)
			return
		}
		writeNoContent(w)
	}
}

type bulkRequest struct {
	// By is invite, domain or creator, and Value the invite's id, the domain,
	// or the code of one of the creator's links.
	By     string `json:"by"`
	Value  string `json:"value"`
	Reason string `json:"reason"`
	DryRun bool   `json:"dry_run"`
}

type bulkResponse struct {
	DryRun bool `json:"dry_run"`
	Links  int  `json:"links"`
	// ActionID undoes the action. A dry run has none.
	ActionID     int64 `json:"action_id,omitempty"`
	CacheCleared bool  `json:"cache_cleared"`
}

func bulkTarget(by, value string) (store.BulkTarget, error) {
	switch by {
	case "invite":
		id, err := strconv.ParseInt(value, 10, 64)
		if err != nil || id < 1 {
			return store.BulkTarget{}, store.ErrInviteNotFound
		}
		return store.BulkTarget{InviteID: id}, nil
	case "domain":
		domain, err := validate.Domain(value)
		return store.BulkTarget{Domain: domain}, err
	case "creator":
		if !codegen.Valid(value) {
			return store.BulkTarget{}, store.ErrNotFound
		}
		return store.BulkTarget{CreatorOf: value}, nil
	}
	return store.BulkTarget{}, &validate.Error{Code: "invalid_request", Message: "by must be invite, domain or creator."}
}

func handleBulkDisable(d Deps) adminHandler {
	return func(w http.ResponseWriter, r *http.Request, _ adminSession) {
		var req bulkRequest
		if !decodeJSON(w, r, &req) {
			return
		}
		target, err := bulkTarget(req.By, req.Value)
		if err != nil {
			adminError(w, d, "disabling links", err)
			return
		}
		if req.DryRun {
			n, err := d.Admin.Links.CountBulk(r.Context(), target)
			if err != nil {
				adminError(w, d, "counting links to disable", err)
				return
			}
			writeJSON(w, http.StatusOK, bulkResponse{DryRun: true, Links: n, CacheCleared: true})
			return
		}
		reason, ok := cleanReason(w, req.Reason)
		if !ok {
			return
		}

		var resp bulkResponse
		resp.CacheCleared, err = d.Admin.Cache.Change(r.Context(), func(ctx context.Context) ([]string, error) {
			id, codes, err := d.Admin.Links.BulkDisable(ctx, target, reason)
			resp.ActionID, resp.Links = id, len(codes)
			return codes, err
		})
		if err != nil {
			adminError(w, d, "disabling links", err)
			return
		}
		writeJSON(w, http.StatusOK, resp)
	}
}

type undoResponse struct {
	Links int `json:"links"`
	// Held links stay disabled until their hold is released.
	Held         int  `json:"held"`
	CacheCleared bool `json:"cache_cleared"`
}

func handleUndoBulk(d Deps) adminHandler {
	return func(w http.ResponseWriter, r *http.Request, _ adminSession) {
		id, ok := pathID(w, r, d)
		if !ok {
			return
		}
		var resp undoResponse
		var err error
		resp.CacheCleared, err = d.Admin.Cache.Change(r.Context(), func(ctx context.Context) ([]string, error) {
			codes, held, err := d.Admin.Links.UndoBulk(ctx, id)
			resp.Links, resp.Held = len(codes), held
			return codes, err
		})
		if err != nil {
			adminError(w, d, "undoing bulk disable", err)
			return
		}
		writeJSON(w, http.StatusOK, resp)
	}
}

type deletedResponse struct {
	Records []store.DeletedLink `json:"records"`
	Page    int                 `json:"page"`
	More    bool                `json:"more"`
}

func handleDeletedLinks(d Deps) adminHandler {
	return func(w http.ResponseWriter, r *http.Request, _ adminSession) {
		page, size, ok := pageOf(w, r.URL.Query(), d.Admin.ListPageSize)
		if !ok {
			return
		}
		records, more, err := d.Admin.Links.DeletedPage(r.Context(), page, size)
		if err != nil {
			adminError(w, d, "reading deleted links", err)
			return
		}
		writeJSON(w, http.StatusOK, deletedResponse{Records: records, Page: page, More: more})
	}
}

func handleEraseDeleted(d Deps) adminHandler {
	return func(w http.ResponseWriter, r *http.Request, _ adminSession) {
		id, ok := pathID(w, r, d)
		if !ok {
			return
		}
		code, err := d.Admin.Links.DeletedCode(r.Context(), id)
		if err == nil {
			err = d.Admin.Cache.Remove(r.Context(), code, func(ctx context.Context) error {
				return d.Admin.Links.EraseDeleted(ctx, id)
			})
		}
		if err != nil {
			adminError(w, d, "erasing deleted link record", err)
			return
		}
		writeNoContent(w)
	}
}

func handleBlockedDomains(d Deps) adminHandler {
	return func(w http.ResponseWriter, r *http.Request, _ adminSession) {
		blocked, unblocked, err := d.Admin.Links.BlockedDomains(r.Context())
		if err != nil {
			adminError(w, d, "listing blocked domains", err)
			return
		}
		writeJSON(w, http.StatusOK, map[string][]store.BlockedDomain{"domains": blocked, "unblocked": unblocked})
	}
}

func handleUnblock(d Deps) adminHandler {
	return func(w http.ResponseWriter, r *http.Request, _ adminSession) {
		domain, err := validate.Domain(r.PathValue("domain"))
		if err == nil {
			err = d.Admin.Links.UnblockDomain(r.Context(), domain)
		}
		if err != nil {
			adminError(w, d, "unblocking domain", err)
			return
		}
		writeNoContent(w)
	}
}

func handleEraseUnblocked(d Deps) adminHandler {
	return func(w http.ResponseWriter, r *http.Request, _ adminSession) {
		id, ok := pathID(w, r, d)
		if !ok {
			return
		}
		if err := d.Admin.Links.EraseUnblocked(r.Context(), id); err != nil {
			adminError(w, d, "erasing unblocked domain record", err)
			return
		}
		writeNoContent(w)
	}
}

func handleListInvites(d Deps) adminHandler {
	return func(w http.ResponseWriter, r *http.Request, _ adminSession) {
		list, err := d.Admin.Invites.List(r.Context())
		if err != nil {
			adminError(w, d, "listing invites", err)
			return
		}
		if list == nil {
			list = []store.Invite{}
		}
		writeJSON(w, http.StatusOK, map[string][]store.Invite{"invites": list})
	}
}

// inviteRequest leaves out uses or days to get the usual ones.
type inviteRequest struct {
	Label string `json:"label"`
	Uses  *int   `json:"uses"`
	Days  *int   `json:"days"`
}

type inviteResponse struct {
	// Code is only ever shown here. Just its hash is stored.
	Code   string       `json:"code"`
	Invite store.Invite `json:"invite"`
}

func handleCreateInvite(d Deps) adminHandler {
	return func(w http.ResponseWriter, r *http.Request, _ adminSession) {
		var req inviteRequest
		if !decodeJSON(w, r, &req) {
			return
		}
		n := store.NewInvite{Label: strings.TrimSpace(req.Label), MaxUses: d.Admin.InviteUses, ExpiresIn: d.Admin.InviteLife}
		if req.Uses != nil {
			n.MaxUses = *req.Uses
		}
		if req.Days != nil {
			// Checked before multiplying, which could overflow.
			if *req.Days < 1 || *req.Days > invites.MaxDays {
				badRequest(w, fmt.Sprintf("days must be from 1 to %d.", invites.MaxDays))
				return
			}
			n.ExpiresIn = time.Duration(*req.Days) * 24 * time.Hour
		}
		if n.MaxUses < 1 || n.MaxUses > invites.MaxUses {
			badRequest(w, fmt.Sprintf("uses must be from 1 to %d.", invites.MaxUses))
			return
		}
		if utf8.RuneCountInString(n.Label) > invites.MaxLabel || strings.ContainsFunc(n.Label, unicode.IsControl) {
			badRequest(w, fmt.Sprintf("The label must be one line of at most %d characters.", invites.MaxLabel))
			return
		}

		code, hash, err := invites.NewCode()
		if err != nil {
			adminError(w, d, "making invite code", err)
			return
		}
		n.CodeHash = hash
		made, err := d.Admin.Invites.Create(r.Context(), n)
		if err != nil {
			adminError(w, d, "creating invite", err)
			return
		}
		writeJSON(w, http.StatusCreated, inviteResponse{Code: code, Invite: made})
	}
}

func handleInviteChange(d Deps, doing string, change func(ctx context.Context, id int64) error) adminHandler {
	return func(w http.ResponseWriter, r *http.Request, _ adminSession) {
		id, ok := pathID(w, r, d)
		if !ok {
			return
		}
		if err := change(r.Context(), id); err != nil {
			adminError(w, d, doing, err)
			return
		}
		writeNoContent(w)
	}
}

type settingsResponse struct {
	CreationPaused bool `json:"creation_paused"`
	InviteMode     bool `json:"invite_mode"`
}

func handleSettings(d Deps) adminHandler {
	return func(w http.ResponseWriter, r *http.Request, _ adminSession) {
		paused, err := d.Admin.Switches.CreationPaused(r.Context())
		var mode *bool
		if err == nil {
			mode, err = d.Admin.Switches.InviteMode(r.Context())
		}
		if err != nil {
			adminError(w, d, "reading settings", err)
			return
		}
		// Never set means on in production and off locally.
		resp := settingsResponse{CreationPaused: paused, InviteMode: d.Production}
		if mode != nil {
			resp.InviteMode = *mode
		}
		writeJSON(w, http.StatusOK, resp)
	}
}

type settingsRequest struct {
	CreationPaused *bool `json:"creation_paused"`
	InviteMode     *bool `json:"invite_mode"`
}

func handleChangeSettings(d Deps) adminHandler {
	return func(w http.ResponseWriter, r *http.Request, _ adminSession) {
		var req settingsRequest
		if !decodeJSON(w, r, &req) {
			return
		}
		if req.CreationPaused == nil && req.InviteMode == nil {
			badRequest(w, "Send creation_paused, invite_mode or both, as true or false.")
			return
		}
		if err := d.Admin.Switches.Change(r.Context(), store.SwitchChange(req)); err != nil {
			adminError(w, d, "changing settings", err)
			return
		}
		writeNoContent(w)
	}
}
