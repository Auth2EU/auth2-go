package auth2

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Management API scopes.
const (
	ScopeMembersRead      = "members:read"
	ScopeMembersWrite     = "members:write"
	ScopeInvitationsRead  = "invitations:read"
	ScopeInvitationsWrite = "invitations:write"
)

// ErrNotMember means the user is not a member of the tenant.
var ErrNotMember = errors.New("auth2: the user is not a member of the tenant")

// Management calls a tenant's Management API (<issuer>/manage/v1) as a
// machine client: the tenant's members and invitations. It asks for a token
// with the scopes each call needs, so the client can be given only those it
// uses.
type Management struct {
	Machine *MachineClient
}

// ManagementError is an error answer of the Management API.
type ManagementError struct {
	Status  int    `json:"-"`
	Code    string `json:"error"`
	Message string `json:"message"`
}

func (e *ManagementError) Error() string {
	return fmt.Sprintf("auth2 management API: %s: %s (HTTP %d)", e.Code, e.Message, e.Status)
}

// Member is a member of the tenant.
type Member struct {
	UserID    string   `json:"user_id"`
	Email     string   `json:"email"`
	FirstName string   `json:"first_name"`
	LastName  string   `json:"last_name"`
	IsAdmin   bool     `json:"is_admin"`
	Roles     []string `json:"roles"`
	// Status is MemberPending or MemberActive.
	Status string `json:"status"`
	// PendingUntil is when a pending membership ends unless it is confirmed.
	PendingUntil *time.Time `json:"pending_until"`
	// CreatedAt is when the person joined the tenant.
	CreatedAt time.Time `json:"created_at"`
}

// Member statuses.
const (
	MemberActive  = "active"
	MemberPending = "pending"
)

// Invitation is a pending invitation to the tenant.
type Invitation struct {
	ID            string    `json:"id"`
	Email         string    `json:"email"`
	ExpiresAt     time.Time `json:"expires_at"`
	InvitationURL string    `json:"invitation_url"`
}

func (m *Management) resource() string {
	return strings.TrimRight(m.Machine.Client.Issuer, "/") + "/manage"
}

// do sends one request. A 401 is retried once with a new token: the cached
// one may have been issued before the client's key or scopes changed.
func (m *Management) do(ctx context.Context, scope, method, path string, body, out any) error {
	var payload []byte
	if body != nil {
		var err error
		if payload, err = json.Marshal(body); err != nil {
			return err
		}
	}
	for attempt := 0; ; attempt++ {
		token, err := m.Machine.Access(ctx, attempt > 0, m.resource(), scope)
		if err != nil {
			return err
		}
		req, err := http.NewRequestWithContext(ctx, method, m.resource()+"/v1"+path, bytes.NewReader(payload))
		if err != nil {
			return err
		}
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Accept", "application/json")
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		if ua := m.Machine.Client.UserAgent; ua != "" {
			req.Header.Set("User-Agent", ua)
		}
		res, err := m.Machine.Client.client().Do(req)
		if err != nil {
			return fmt.Errorf("auth2 management API: %w", err)
		}
		data, _ := io.ReadAll(io.LimitReader(res.Body, 8<<20))
		res.Body.Close()
		switch {
		case res.StatusCode == http.StatusUnauthorized && attempt == 0:
			continue
		case res.StatusCode >= 200 && res.StatusCode < 300:
			if out == nil || len(data) == 0 {
				return nil
			}
			return json.Unmarshal(data, out)
		}
		e := &ManagementError{Status: res.StatusCode}
		if json.Unmarshal(data, e) != nil || e.Code == "" {
			e.Code = "invalid_response"
		}
		return e
	}
}

func isStatus(err error, status int) bool {
	var e *ManagementError
	return errors.As(err, &e) && e.Status == status
}

// Members lists the tenant's members. status narrows the list to
// MemberPending or MemberActive; "" lists all.
func (m *Management) Members(ctx context.Context, status string) ([]Member, error) {
	path := "/members"
	if status != "" {
		path += "?status=" + url.QueryEscape(status)
	}
	var out struct {
		Members []Member `json:"members"`
	}
	err := m.do(ctx, ScopeMembersRead, http.MethodGet, path, nil, &out)
	return out.Members, err
}

// ConfirmMember makes a pending membership a lasting one and returns the
// member. Confirming a lasting membership changes nothing. ErrNotMember: the
// user is not (or no longer) a member of the tenant.
func (m *Management) ConfirmMember(ctx context.Context, userID string) (*Member, error) {
	var out Member
	err := m.do(ctx, ScopeMembersWrite, http.MethodPost, "/members/"+url.PathEscape(userID)+"/confirm", nil, &out)
	if isStatus(err, http.StatusNotFound) {
		return nil, ErrNotMember
	}
	if err != nil {
		return nil, err
	}
	return &out, nil
}

// RemoveMember ends a membership, with the user's grants and consents for
// the tenant's applications. With rejoin the person may join again by
// themselves (a tidy-up); without it only a new invitation lets them back in.
// ErrNotMember: there was no membership to end.
func (m *Management) RemoveMember(ctx context.Context, userID string, rejoin bool) error {
	path := "/members/" + url.PathEscape(userID)
	if rejoin {
		path += "?rejoin=allowed"
	}
	err := m.do(ctx, ScopeMembersWrite, http.MethodDelete, path, nil, nil)
	if isStatus(err, http.StatusNotFound) {
		return ErrNotMember
	}
	return err
}

// Invite invites an address to the tenant. With sendEmail false Auth2 stores
// the invitation and sends nothing, for an application that tells the person
// itself.
func (m *Management) Invite(ctx context.Context, email string, sendEmail bool) (*Invitation, error) {
	var out Invitation
	err := m.do(ctx, ScopeInvitationsWrite, http.MethodPost, "/invitations",
		map[string]any{"email": email, "send_email": sendEmail}, &out)
	if err != nil {
		return nil, err
	}
	return &out, nil
}
