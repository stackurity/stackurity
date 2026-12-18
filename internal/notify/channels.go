// Package notify routes incidents to channels (email, Slack, Microsoft
// Teams, webhooks, Jira issues, PagerDuty alerts, ServiceNow incidents) with deduplication, quiet hours, rate limits, retries and
// escalation (FR-08, FR-09).
package notify

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/stackurity/stackurity/internal/netguard"
	"github.com/stackurity/stackurity/internal/store"
	"io"
	"net"
	"net/http"
	"net/mail"
	"net/smtp"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// Message is what every channel renders. Webhooks receive it as JSON; the
// shape only ever gains fields (see docs/api.md, "Notification messages").
type Message struct {
	// Event: urgent, summary, overdue, connected (grouped messages to
	// people), test; opened, priority_raised, escalated, resolved and
	// updated for Jira issues (one per incident).
	Event      string         `json:"event"`
	IncidentID int64          `json:"incident_id,omitempty"`
	Kind       string         `json:"kind,omitempty"`
	Key        string         `json:"key,omitempty"`
	Title      string         `json:"title"`
	Priority   string         `json:"priority,omitempty"`
	SOS        bool           `json:"sos"`
	Status     string         `json:"status,omitempty"`
	OwnerTeam  string         `json:"owner_team,omitempty"`
	Findings   int            `json:"finding_count,omitempty"`
	Assets     int            `json:"asset_count,omitempty"`
	Summary    []string       `json:"summary"` // short lines; for grouped messages, the item texts of Sections
	Action     string         `json:"recommended_action,omitempty"`
	Link       string         `json:"link,omitempty"` // the dashboard page to open
	Escalation int            `json:"escalation_level,omitempty"`
	Detail     map[string]any `json:"detail,omitempty"`
	At         time.Time      `json:"at"`
	// ProjectID marks a Jira delivery of a route limited to that project:
	// its issue describes only the project's part of the incident, built
	// when it is sent (see jira_projects.go). The payload carries nothing
	// else about the incident.
	ProjectID int64 `json:"project_id,omitempty"`
	// Grouped messages only.
	Route        string         `json:"route,omitempty"`  // the route that sent it
	Period       *Period        `json:"period,omitempty"` // summaries: what they cover
	Counts       map[string]int `json:"counts,omitempty"` // totals, e.g. new, urgent, fixed, overdue
	Sections     []Section      `json:"sections,omitempty"`
	SettingsLink string         `json:"settings_link,omitempty"` // where the route is changed
	// LinkLabel names Link: the label of an email's button, such as
	// "Confirm email" or "Read the release notes" ("Open in Stackurity"
	// when empty).
	LinkLabel string `json:"link_label,omitempty"`
	// Code is a one-time code an email shows on its own, large, after the
	// first Summary line (email sign-in codes). Never sent to webhooks.
	Code string `json:"-"`
	// ReplyTo is the address replies to an email go to (the Reply-To
	// header); empty: replies go to From. Cc are addresses that get a copy
	// (the Cc header, and the envelope). Email only: never sent to
	// webhooks. They are checked when the email is sent: an address that
	// does not parse fails the send (a PermanentError), and Cc counts
	// towards MaxEmailRecipients.
	ReplyTo string   `json:"-"`
	Cc      []string `json:"-"`
	// Image is a picture an email shows under its heading, such as an
	// example of a new feature in a campaign email. Email only: never sent
	// to webhooks. An image without an https:// Src or without Alt is left
	// out.
	Image *EmailImage `json:"-"`

	// Email sent by Stackurity, per recipient: the page that stops these
	// emails, and its one-click address for the List-Unsubscribe header.
	unsubscribe, unsubscribeLabel, oneClick string
	// Bulk email (bulk.go): the recipient's footer, and whether the
	// campaign is a service message (BulkCampaign.Service).
	bulk        *bulkFooter
	bulkService bool
}

// EmailImage is a picture in an email (Message.Image). Alt says what it
// shows, for mail apps that do not load pictures and for screen readers.
// Width is the width it is shown at in pixels (520 when 0; the picture
// itself should be twice that for sharp screens); Link, when set, opens
// when the picture is clicked.
type EmailImage struct {
	Src   string
	Alt   string
	Width int
	Link  string
}

// Section is a titled list of items in a grouped message.
type Section struct {
	Title string `json:"title,omitempty"`
	Items []Item `json:"items"`
}

// Item is one line of a section, such as an asset and its new issues, with
// the dashboard page it is about. Items holds details, such as the top
// fixes for an asset.
type Item struct {
	Text  string `json:"text"`
	Link  string `json:"link,omitempty"`
	Items []Item `json:"items,omitempty"`
	// Actions are links that open the item in the dashboard with an action
	// ready (Assign to me, Snooze, Open a fix). The dashboard asks for one
	// tap to confirm after sign-in; following a link changes nothing.
	Actions []Action `json:"actions,omitempty"`
	// asset is the asset the item is about (0: none or several), used to
	// open links in the route's project.
	asset int64
}

// Action is a link to act on an item: assign, snooze or open.
type Action struct {
	Kind  string `json:"kind"`
	Label string `json:"label"`
	Link  string `json:"link"`
	// Fix is the fix group the action is about.
	Fix string `json:"fix,omitempty"`
}

// Period is the time a summary covers.
type Period struct {
	From time.Time `json:"from"`
	To   time.Time `json:"to"`
}

// Grouped reports whether the message is one of the grouped kinds.
func (m Message) Grouped() bool {
	switch m.Event {
	case EventUrgent, EventSummary, EventOverdue, EventConnected:
		return true
	}
	return false
}

// Events of email about a person's own account or organisation (not
// alerts): their subject is the title alone, never a priority tag.
var accountEvents = map[string]bool{
	"test": true, "invitation": true, "confirm_email": true, "password_reset": true,
	"mfa_email_code": true, "mfa_email_sign_in": true, "mfa_changed": true, "ask_spend": true, "inactive_pause": true,
	// Stackurity Cloud (the pro repository).
	"signup": true, "deletion_warning": true, "trial_summary": true, "community_key": true,
	// A hosted service's billing and plan emails to an organisation's
	// administrators, and its sales alerts to the operator.
	"billing": true, "sales_alert": true,
	// The operator's copy of a threat's notices (threat_notice.go).
	EventThreatNoticeCopy: true,
}

// Subject is the message's subject line: the title, with a tag in front
// for alerts ("[P1] …", "[SOS] [P1] …", "[resolved] …"). A tag is only
// there when it has a value, so an empty priority never shows as "[]".
func (m Message) Subject() string {
	title := cleanSubject(m.Title)
	var tags []string
	tag := func(t string) {
		if t = strings.TrimSpace(t); t != "" {
			tags = append(tags, "["+t+"]")
		}
	}
	switch {
	case m.Event == EventDigest || accountEvents[m.Event] || m.Event == EventSummary || m.Event == EventOverdue || m.Event == EventConnected:
	case m.Event == store.CategoryMarketing || m.Event == store.CategoryVulnerabilityNews:
		if m.bulk != nil && m.bulk.test {
			tag("Test")
		}
	default:
		if m.SOS {
			tag("SOS")
		}
		switch m.Event {
		case EventUrgent:
		case "resolved":
			tag("resolved")
		case "escalated":
			tag(m.Priority + " escalated")
		default:
			tag(m.Priority)
		}
	}
	return strings.Join(append(tags, title), " ")
}

// cleanSubject is a title fit for a subject line: one line, single
// spaces, no separator left dangling at either end.
func cleanSubject(s string) string {
	s = strings.Trim(strings.Join(strings.Fields(s), " "), " -–—:|·,;/")
	if s == "" {
		return "Stackurity notification"
	}
	return s
}

// Text is the plain-text rendering (the text/plain part of email).
func (m Message) Text() string { return emailText(m, brandFor(m)) }

func (m Message) footerLabel() string {
	if m.unsubscribeLabel != "" {
		return m.unsubscribeLabel
	}
	return "Stop these emails"
}

func writeItems(b *strings.Builder, items []Item, indent string) {
	for _, it := range items {
		b.WriteString(indent + "- " + it.Text + "\n")
		if it.Link != "" {
			b.WriteString(indent + "  " + it.Link + "\n")
		}
		for _, a := range it.Actions {
			if a.Kind != "open" { // the item's own link opens it
				b.WriteString(indent + "  " + a.Label + ": " + a.Link + "\n")
			}
		}
		writeItems(b, it.Items, indent+"  ")
	}
}

// itemTexts flattens sections into the Summary lines.
func itemTexts(sections []Section) []string {
	var out []string
	var walk func([]Item, string)
	walk = func(items []Item, indent string) {
		for _, it := range items {
			out = append(out, indent+it.Text)
			walk(it.Items, indent+"  ")
		}
	}
	for _, s := range sections {
		walk(s.Items, "")
	}
	return out
}

// Channel kinds.
const (
	KindEmail   = "email"
	KindSlack   = "slack"
	KindTeams   = "teams"
	KindWebhook = "webhook"
	KindJira    = "jira"
	// KindPagerDuty keeps one PagerDuty alert per incident (Events API v2).
	KindPagerDuty = "pagerduty"
	// KindServiceNow keeps one ServiceNow incident per incident (Table API).
	KindServiceNow = "servicenow"
	// KindStackurityEmail is email sent by Stackurity through the
	// platform's own mail server (Dispatcher.PlatformMail), to members and
	// to addresses that confirmed; hosted installations only.
	KindStackurityEmail = "stackurity_email"
)

// IsTracker reports whether channels of kind keep one record per incident
// (a Jira issue, a PagerDuty alert, a ServiceNow incident) instead of
// receiving grouped messages.
func IsTracker(kind string) bool {
	return kind == KindJira || kind == KindPagerDuty || kind == KindServiceNow
}

// ChannelConfig is the non-secret part of a channel. Secrets (SMTP password,
// Slack/Teams webhook URL, webhook HMAC key, Jira token) come from a secret
// reference.
type ChannelConfig struct {
	// email
	Host     string   `json:"host,omitempty"`
	Port     int      `json:"port,omitempty"`
	Username string   `json:"username,omitempty"` // also the Jira Cloud account email
	From     string   `json:"from,omitempty"`
	To       []string `json:"to,omitempty"`
	TLS      string   `json:"tls,omitempty"` // starttls (default), tls, none
	// webhook; the site's base URL for Jira
	URL string `json:"url,omitempty"`
	// jira
	Deployment        string            `json:"deployment,omitempty"` // cloud (default) or datacenter
	Project           string            `json:"project,omitempty"`    // project key
	IssueType         string            `json:"issue_type,omitempty"` // default Task
	Labels            []string          `json:"labels,omitempty"`
	Priorities        map[string]string `json:"priorities,omitempty"`         // P1..P4 -> Jira priority name
	ResolveTransition string            `json:"resolve_transition,omitempty"` // e.g. Done; empty only comments
	// Connect Jira (auth oauth): the connection whose tokens are used and
	// the site (Atlassian cloud id); URL is then the site's address, for
	// links. Auth is token (or empty) with an API token in secret_ref.
	ConnectionID int64  `json:"connection_id,omitempty"`
	CloudID      string `json:"cloud_id,omitempty"`

	// pagerduty: the service region (us, the default, or eu) and the
	// PagerDuty severity per priority (default P1 critical, P2 error, P3
	// warning, P4 info). The routing key is the secret.
	Region     string            `json:"region,omitempty"`
	Severities map[string]string `json:"severities,omitempty"`

	// servicenow: URL is the instance's base URL. Auth is basic (Username
	// and the password as the secret) or oauth (ClientID and the client
	// secret as the secret, client credentials grant).
	Auth     string `json:"auth,omitempty"`
	ClientID string `json:"client_id,omitempty"`
	Table    string `json:"table,omitempty"` // default incident
	// Field mapping: set on the records Stackurity creates.
	AssignmentGroup string `json:"assignment_group,omitempty"` // name or sys_id
	Category        string `json:"category,omitempty"`
	Subcategory     string `json:"subcategory,omitempty"`
	// Urgency and Impact per priority, P1-P4 to "1"-"3" (defaults: P1 1/1,
	// P2 1/2, P3 2/2, P4 3/2, which ServiceNow's default matrix makes
	// priorities 1 to 4).
	Urgency map[string]string `json:"urgency,omitempty"`
	Impact  map[string]string `json:"impact,omitempty"`
	// Fields are other fields set on create, by column name, such as
	// u_business_service or caller_id.
	Fields map[string]string `json:"fields,omitempty"`
	// ResolveState is the state set when the incident resolves (default 6,
	// Resolved), with CloseCode (default "Solution provided").
	ResolveState string `json:"resolve_state,omitempty"`
	CloseCode    string `json:"close_code,omitempty"`
	// SyncBack reads the record's state back every few minutes; a record
	// in one of ClosedStates (default 6, 7, 8) shows as closed there and is
	// no longer updated.
	SyncBack     bool     `json:"sync_back,omitempty"`
	ClosedStates []string `json:"closed_states,omitempty"`
	// slack: a reference to the Slack app's signing secret. When set,
	// messages carry interactive Assign to me and Snooze buttons, and
	// clicks are verified with it (internal/api/slack.go).
	SigningSecretRef string `json:"signing_secret_ref,omitempty"`

	// stackurity_email: members of the organisation (user ids) who get
	// the messages; To holds the other addresses, which must confirm first.
	UserIDs []int64 `json:"user_ids,omitempty"`
	// slack, added with the Stackurity Slack app ("Add to Slack"): the
	// Slack workspace and channel the app's webhook posts to. Clicks are
	// verified with the app's signing secret.
	SlackApp         bool   `json:"slack_app,omitempty"`
	TeamID           string `json:"team_id,omitempty"`
	TeamName         string `json:"team_name,omitempty"`
	SlackChannel     string `json:"slack_channel,omitempty"`
	SlackChannelID   string `json:"slack_channel_id,omitempty"`
	ConfigurationURL string `json:"configuration_url,omitempty"`
	// pagerduty, added with "Connect PagerDuty" (the Stackurity PagerDuty
	// app): the service and the Events API v2 integration Stackurity added
	// to it, whose routing key is the channel's secret. The OAuth token
	// used to add it is not kept.
	PagerDutyApp           bool   `json:"pagerduty_app,omitempty"`
	PagerDutyServiceID     string `json:"pagerduty_service_id,omitempty"`
	PagerDutyServiceName   string `json:"pagerduty_service_name,omitempty"`
	PagerDutyIntegrationID string `json:"pagerduty_integration_id,omitempty"`
	PagerDutyManageURL     string `json:"pagerduty_manage_url,omitempty"`
	// teams, added with the Stackurity Teams app ("Add to Teams"): the
	// Microsoft 365 tenant, team and channel the bot posts to, and the Bot
	// Connector address Teams gave with them. No secret: the app's
	// credentials are the server's (TeamsApp).
	TeamsApp       bool   `json:"teams_app,omitempty"`
	TenantID       string `json:"tenant_id,omitempty"`
	TeamsTeamID    string `json:"teams_team_id,omitempty"`
	TeamsTeamName  string `json:"teams_team_name,omitempty"`
	TeamsChannelID string `json:"teams_channel_id,omitempty"`
	TeamsChannel   string `json:"teams_channel,omitempty"`
	ServiceURL     string `json:"service_url,omitempty"`

	// interactive is the channel's id when its messages get interactive
	// buttons; set by the dispatcher, never stored.
	interactive int64
	// headerTo replaces the To header (the envelope still names every
	// recipient), so recipients of email sent by Stackurity do not see
	// each other's addresses.
	headerTo string
}

// ValidateChannel checks configuration before it is stored.
func ValidateChannel(kind string, c ChannelConfig, hasSecret, allowHTTP bool) error {
	if c.SigningSecretRef != "" && kind != KindSlack {
		return errors.New("signing_secret_ref is for Slack channels")
	}
	if c.SlackApp && kind != KindSlack {
		return errors.New("slack_app is for Slack channels")
	}
	if (c.PagerDutyApp || c.PagerDutyServiceID != "" || c.PagerDutyServiceName != "" || c.PagerDutyIntegrationID != "" || c.PagerDutyManageURL != "") && kind != KindPagerDuty {
		return errors.New("pagerduty_app and its fields are for PagerDuty channels")
	}
	if c.TeamsApp && kind != KindTeams {
		return errors.New("teams_app is for Teams channels")
	}
	switch kind {
	case KindStackurityEmail:
		if len(c.UserIDs)+len(c.To) == 0 {
			return errors.New("pick at least one member or address")
		}
		for _, t := range c.To {
			if a, err := mail.ParseAddress(t); err != nil || a.Address != t {
				return fmt.Errorf("invalid address %q", t)
			}
		}
		if c.Host != "" || c.Username != "" || c.From != "" {
			return errors.New("email sent by Stackurity takes no mail server settings")
		}
	case KindEmail:
		if c.Host == "" || c.Port <= 0 || c.Port > 65535 {
			return errors.New("email needs host and port")
		}
		if _, err := mail.ParseAddress(c.From); err != nil {
			return errors.New("email needs a valid from address")
		}
		if len(c.To) == 0 || len(c.To) > 50 {
			return errors.New("email needs 1-50 recipients")
		}
		for _, t := range c.To {
			if _, err := mail.ParseAddress(t); err != nil {
				return fmt.Errorf("invalid recipient %q", t)
			}
		}
		switch c.TLS {
		case "", "starttls", "tls", "none":
		default:
			return errors.New("tls must be starttls, tls or none")
		}
	case KindTeams:
		if c.TeamsApp {
			if hasSecret {
				return errors.New("Teams channels of the Stackurity app take no secret_ref")
			}
			// The binding itself is checked where it is made (from a
			// verified activity) and the address again on every send.
			if c.TeamsChannelID == "" || c.ServiceURL == "" {
				return errors.New("not a Teams channel of the Stackurity app")
			}
			return nil
		}
		if !hasSecret {
			return errors.New("set secret_ref to the incoming webhook URL (it is a credential)")
		}
	case KindSlack:
		if !hasSecret {
			return errors.New("set secret_ref to the incoming webhook URL (it is a credential)")
		}
	case KindWebhook:
		if err := checkURL(c.URL, allowHTTP); err != nil {
			return err
		}
	case KindJira:
		return validateJira(c, hasSecret, allowHTTP)
	case KindPagerDuty:
		return validatePagerDuty(c, hasSecret)
	case KindServiceNow:
		return validateServiceNow(c, hasSecret, allowHTTP)
	default:
		return errors.New("kind must be email, stackurity_email, slack, teams, webhook, jira, pagerduty or servicenow")
	}
	return nil
}

func checkURL(raw string, allowHTTP bool) error {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return errors.New("a valid URL is required")
	}
	if u.User != nil {
		return errors.New("do not put credentials in the URL; use secret_ref")
	}
	if u.Scheme != "https" && !(allowHTTP && u.Scheme == "http") {
		return errors.New("webhook URLs must use https (set STACKURITY_ALLOW_HTTP_WEBHOOKS=true to allow http)")
	}
	return nil
}

// Sender delivers messages.
type Sender struct {
	HTTP      *http.Client
	AllowHTTP bool
	Dial      func(ctx context.Context, network, addr string) (net.Conn, error)
	// PagerDutyURL replaces PagerDuty's Events API endpoint (tests).
	PagerDutyURL string
	// tokens caches ServiceNow OAuth access tokens.
	tokens tokenCache
}

func NewSender(allowHTTP bool) *Sender {
	return &Sender{
		AllowHTTP: allowHTTP,
		HTTP: &http.Client{
			Timeout: 15 * time.Second,
			// Connections are checked against the workspace's network policy
			// at dial time, and environment proxies are not used, so a
			// webhook cannot reach internal addresses.
			Transport: &guardedTransport{private: guardedPool(), public: guardedPool()},
			// Never follow redirects: a webhook URL must not be able to
			// bounce requests to another host.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}
}

func guardedPool() *http.Transport {
	return &http.Transport{
		DialContext:         netguard.DialContext,
		TLSHandshakeTimeout: 10 * time.Second,
		MaxIdleConns:        20,
		IdleConnTimeout:     90 * time.Second,
	}
}

// guardedTransport keeps connections opened for workspaces that may reach
// private networks apart from the others. The network policy is checked when
// a connection is dialled, so a shared pool would let one workspace reuse a
// connection to an internal address that another workspace opened.
type guardedTransport struct{ private, public *http.Transport }

func (g *guardedTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	if netguard.AllowsPrivate(r.Context()) {
		return g.private.RoundTrip(r)
	}
	return g.public.RoundTrip(r)
}

// Send delivers one message. deliveryID is passed to webhooks for receiver
// deduplication.
func (s *Sender) Send(ctx context.Context, kind string, c ChannelConfig, secret string, deliveryID int64, m Message) error {
	switch kind {
	case KindEmail:
		return s.sendEmail(ctx, c, secret, m)
	case KindSlack:
		if err := checkURL(secret, false); err != nil {
			return fmt.Errorf("slack webhook: %w", err)
		}
		return s.postJSON(ctx, secret, slackPayloadFor(m, c.interactive), nil)
	case KindTeams:
		if err := checkURL(secret, false); err != nil {
			return fmt.Errorf("teams webhook: %w", err)
		}
		return s.postJSON(ctx, secret, teamsPayload(m), nil)
	case KindWebhook:
		if err := checkURL(c.URL, s.AllowHTTP); err != nil {
			return err
		}
		body, _ := json.Marshal(m)
		ts := strconv.FormatInt(time.Now().Unix(), 10)
		h := map[string]string{
			"X-Stackurity-Event":     m.Event,
			"X-Stackurity-Delivery":  strconv.FormatInt(deliveryID, 10),
			"X-Stackurity-Timestamp": ts,
		}
		if secret != "" {
			// Sign timestamp.body so receivers can reject replays.
			mac := hmac.New(sha256.New, []byte(secret))
			mac.Write([]byte(ts + "." + string(body)))
			h["X-Stackurity-Signature"] = "sha256=" + hex.EncodeToString(mac.Sum(nil))
		}
		return s.post(ctx, c.URL, body, h)
	case KindJira, KindPagerDuty, KindServiceNow:
		// Records are kept per incident, which needs the store; see
		// Dispatcher.syncJira and Dispatcher.syncTracker.
		return fmt.Errorf("%s channels are delivered by the dispatcher", kind)
	}
	return fmt.Errorf("unknown channel kind %q", kind)
}

func (s *Sender) postJSON(ctx context.Context, u string, v any, h map[string]string) error {
	body, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return s.post(ctx, u, body, h)
}

func (s *Sender) post(ctx context.Context, u string, body []byte, h map[string]string) error {
	req, err := http.NewRequestWithContext(ctx, "POST", u, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "stackurity-notify")
	for k, v := range h {
		req.Header.Set(k, v)
	}
	resp, err := s.HTTP.Do(req)
	if err != nil {
		return redactURL(err, u)
	}
	defer resp.Body.Close()
	msg, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(msg)))
	}
	return nil
}

// redactURL keeps webhook URLs (which embed credentials for Slack/Teams, in
// the path or a sig= query parameter) out of stored error messages. The
// result still wraps the underlying cause (without the URL), so callers can
// tell a blocked destination from other failures.
func redactURL(err error, u string) error {
	msg := err.Error()
	forms := []string{u}
	if p, perr := url.Parse(u); perr == nil {
		forms = append(forms, p.String(), p.Redacted())
		for _, part := range []string{p.EscapedPath(), p.Path, p.RawQuery} {
			if strings.Trim(part, "/") != "" {
				forms = append(forms, part)
			}
		}
	}
	for i, f := range forms {
		if f == "" {
			continue
		}
		repl := "/[redacted]"
		if i < 3 {
			repl = "[webhook url]"
		}
		msg = strings.ReplaceAll(msg, f, repl)
	}
	cause := err
	var ue *url.Error
	if errors.As(err, &ue) {
		cause = ue.Err
	}
	return &redactedError{msg: msg, cause: cause}
}

type redactedError struct {
	msg   string
	cause error
}

func (e *redactedError) Error() string { return e.msg }
func (e *redactedError) Unwrap() error { return e.cause }

// envelopeAddress is the bare address SMTP's MAIL FROM takes. A From with a
// display name ("Stackurity <no-reply@stackurity.dev>") stays in the From
// header; sent as the envelope sender, servers refuse it ("501 Syntax error
// in MAIL command").
func envelopeAddress(from string) string {
	if a, err := mail.ParseAddress(from); err == nil {
		return a.Address
	}
	return from
}

// MaxEmailRecipients is the most addresses one email is sent to: its To
// and Cc together.
const MaxEmailRecipients = 50

// emailExtras checks an email's Reply-To and Cc addresses and answers the
// Cc addresses for the envelope (bare, without any already in to). An
// address that does not parse, or one with a line break (header
// injection), fails the send for good, as does going over
// MaxEmailRecipients.
func emailExtras(to []string, m Message) ([]string, error) {
	bad := func(what, a string) error {
		return &PermanentError{Err: fmt.Errorf("email %s %q is not a valid address", what, a)}
	}
	if m.ReplyTo != "" {
		if strings.ContainsAny(m.ReplyTo, "\r\n") {
			return nil, bad("Reply-To", m.ReplyTo)
		}
		if _, err := mail.ParseAddress(m.ReplyTo); err != nil {
			return nil, bad("Reply-To", m.ReplyTo)
		}
	}
	seen := map[string]bool{}
	for _, t := range to {
		seen[strings.ToLower(envelopeAddress(t))] = true
	}
	var cc []string
	for _, a := range m.Cc {
		p, err := mail.ParseAddress(a)
		if err != nil || strings.ContainsAny(a, "\r\n") {
			return nil, bad("Cc", a)
		}
		if k := strings.ToLower(p.Address); !seen[k] {
			seen[k] = true
			cc = append(cc, p.Address)
		}
	}
	if n := len(to) + len(cc); n > MaxEmailRecipients {
		return nil, &PermanentError{Err: fmt.Errorf("an email goes to at most %d addresses (To and Cc), not %d", MaxEmailRecipients, n)}
	}
	return cc, nil
}

// smtpAuth picks the SMTP AUTH mechanism from those the server advertises:
// PLAIN when offered (and when the server lists none, so net/smtp reports
// that), else LOGIN. Exchange Online High Volume Email offers only LOGIN and
// XOAUTH2 and answers AUTH PLAIN with "504 5.7.4 Unrecognized
// authentication type".
func smtpAuth(cl *smtp.Client, host, username, password string) (smtp.Auth, error) {
	ok, offered := cl.Extension("AUTH")
	if !ok {
		return smtp.PlainAuth("", username, password, host), nil
	}
	mechs := map[string]bool{}
	for _, m := range strings.Fields(offered) {
		mechs[strings.ToUpper(m)] = true
	}
	switch {
	case mechs["PLAIN"]:
		return smtp.PlainAuth("", username, password, host), nil
	case mechs["LOGIN"]:
		return &loginAuth{username: username, password: password, host: host}, nil
	}
	return nil, fmt.Errorf("SMTP server offers AUTH %s; Stackurity supports PLAIN and LOGIN", offered)
}

// loginAuth is the SMTP AUTH LOGIN mechanism, which net/smtp does not
// have. Like smtp.PlainAuth it sends the credentials only over TLS or to
// localhost.
type loginAuth struct {
	username, password, host string
	step                     int
}

func (a *loginAuth) Start(server *smtp.ServerInfo) (string, []byte, error) {
	if !server.TLS && !isLocalhost(server.Name) {
		return "", nil, errors.New("unencrypted connection")
	}
	if server.Name != a.host {
		return "", nil, errors.New("wrong host name")
	}
	a.step = 0
	return "LOGIN", nil, nil
}

func (a *loginAuth) Next(fromServer []byte, more bool) ([]byte, error) {
	if !more {
		return nil, nil
	}
	// The challenges are "Username:" and "Password:"; go by the prompt
	// and fall back to their order for servers that word them otherwise.
	prompt := strings.ToLower(string(fromServer))
	a.step++
	switch {
	case strings.Contains(prompt, "user"):
		return []byte(a.username), nil
	case strings.Contains(prompt, "pass"):
		return []byte(a.password), nil
	case a.step == 1:
		return []byte(a.username), nil
	case a.step == 2:
		return []byte(a.password), nil
	}
	return nil, fmt.Errorf("unexpected AUTH LOGIN challenge %q", fromServer)
}

func isLocalhost(name string) bool {
	return name == "localhost" || name == "127.0.0.1" || name == "::1"
}

func (s *Sender) sendEmail(ctx context.Context, c ChannelConfig, password string, m Message) error {
	cc, err := emailExtras(c.To, m)
	if err != nil {
		return err
	}
	addr := net.JoinHostPort(c.Host, strconv.Itoa(c.Port))
	dial := s.Dial
	if dial == nil {
		dial = netguard.DialContext
	}
	conn, err := dial(ctx, "tcp", addr)
	if err != nil {
		return err
	}
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	} else {
		_ = conn.SetDeadline(time.Now().Add(time.Minute))
	}
	tlsCfg := &tls.Config{ServerName: c.Host, MinVersion: tls.VersionTLS12}
	if c.TLS == "tls" {
		conn = tls.Client(conn, tlsCfg)
	}
	cl, err := smtp.NewClient(conn, c.Host)
	if err != nil {
		conn.Close()
		return err
	}
	defer cl.Close()
	if c.TLS == "" || c.TLS == "starttls" {
		if ok, _ := cl.Extension("STARTTLS"); !ok {
			return errors.New("server does not offer STARTTLS; refusing to send credentials in clear text (set tls to none to override)")
		}
		if err := cl.StartTLS(tlsCfg); err != nil {
			return err
		}
	}
	if c.Username != "" {
		auth, err := smtpAuth(cl, c.Host, c.Username, password)
		if err != nil {
			return err
		}
		if err := cl.Auth(auth); err != nil {
			return err
		}
	}
	if err := cl.Mail(envelopeAddress(c.From)); err != nil {
		return err
	}
	for _, to := range append(append([]string(nil), c.To...), cc...) {
		if err := cl.Rcpt(to); err != nil {
			return err
		}
	}
	w, err := cl.Data()
	if err != nil {
		return err
	}
	to := c.To
	if c.headerTo != "" {
		to = []string{c.headerTo}
	}
	if _, err := w.Write(buildEmail(c.From, to, m)); err != nil {
		return err
	}
	if err := w.Close(); err != nil {
		return err
	}
	// The server accepted the message when DATA ended (w.Close); a failed
	// QUIT after that does not make it unsent, and reporting it as an
	// error would send it again on retry.
	_ = cl.Quit()
	return nil
}
