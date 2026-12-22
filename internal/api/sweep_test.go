package api_test

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/stackurity/stackurity/internal/api"
	"github.com/stackurity/stackurity/internal/auth"
	"github.com/stackurity/stackurity/internal/awsconnect/awsfake"
	"github.com/stackurity/stackurity/internal/codefindings"
	"github.com/stackurity/stackurity/internal/fixplan/planner"
	"github.com/stackurity/stackurity/internal/model"
	"github.com/stackurity/stackurity/internal/osv"
	"github.com/stackurity/stackurity/internal/risk"
	"github.com/stackurity/stackurity/internal/secrets"
	"github.com/stackurity/stackurity/internal/store"
	"github.com/stackurity/stackurity/internal/tenant"
)

// The isolation sweep walks every route the router serves. Each route must
// be classified below; a new route without a rule fails the sweep, so no
// endpoint can skip the cross-workspace checks by being forgotten.
//
// Classes:
//
//	public    no credentials needed; GETs are sent and must not leak tenant data
//	account   the caller's own account; GETs are sent
//	global    data shared by every workspace (feeds, advisories, packs, plugins)
//	instance  instance administrators only: every workspace principal gets 403
//	list      a workspace listing or aggregate: B sees nothing of A's, and its
//	          answer is identical whether or not A has any data
//	object    names one of A's objects by id: B gets 4xx (or, with emptyOK, an
//	          empty answer), and A's data is unchanged afterwards
//	create    creates in the caller's workspace; sent with references to A's
//	          objects, must not leak or change A
//	skip      not sent (it would end the caller's session or change their
//	          password); covered by dedicated tests
type routeRule struct {
	class   string
	obj     map[string]string // chi parameter -> fixture key whose A value fills it
	query   string            // appended to the path; {key} is filled from A's fixture
	body    func(a *tenantFx) any
	emptyOK bool   // object routes that answer an empty 200 for ids they cannot see
	edition string // "ee": only registered in the licensed build
}

func id(k string) map[string]string { return map[string]string{"id": k} }

var routeRules = map[string]routeRule{
	// Unauthenticated and account endpoints.
	"GET /healthz":                   {class: "public"},
	"GET /readyz":                    {class: "public"},
	"GET /install/agent.sh":          {class: "public"},
	"GET /install/agent-macos.sh":    {class: "public"},
	"GET /install/agent.ps1":         {class: "public"},
	"GET /install/kubernetes.yaml":   {class: "public"},
	"GET /download/agent/{platform}": {class: "public"},
	"GET /api/v1/meta":               {class: "public"},
	"GET /api/v1/openapi.json":       {class: "public"},
	"GET /api/v1/public/cves/":       {class: "public"},
	"GET /api/v1/public/cves/recent": {class: "public"},
	// The website's public website check: its key only, no workspace.
	"POST /api/v1/public/site-check": {class: "public"},
	// The trust badge's public image and trust data (trust_badge.go).
	"GET /badge/{file}":                    {class: "public"},
	"GET /api/v1/public/trust/":            {class: "public"},
	"GET /api/v1/public/trust/{slug}":      {class: "public"},
	"GET /api/v1/public/trust/{slug}/logo": {class: "public"},
	"POST /api/v1/setup":                   {class: "skip"},
	"POST /api/v1/auth/login":              {class: "skip"},
	"POST /api/v1/auth/logout":             {class: "skip"},
	"POST /api/v1/enroll":                  {class: "public"},
	"POST /api/v1/ci/token":                {class: "public"},
	// Device sign-in (device_login.go): the tool's endpoints take no
	// credentials; codes have no organisation until someone approves them.
	"POST /api/v1/device/code":  {class: "public"},
	"POST /api/v1/device/token": {class: "public"},
	// Error reports from the dashboard, signed in or not: they write to
	// the caller's own workspace only, and nothing comes back
	// (client_errors_test.go).
	"POST /api/v1/client-errors": {class: "public"},
	// The CloudFormation template for connecting AWS: the same file for
	// everyone. The stack's callback names A's external ID without a token
	// and is refused (aws_test.go covers tokens).
	"GET /aws/stackurity-aws-role-v1.json": {class: "public"},
	"POST /api/v1/aws/callback": {class: "public", body: func(a *tenantFx) any {
		return map[string]string{"role_arn": "arn:aws:iam::222222222222:role/sweep", "external_id": a.ids["awsexternal"]}
	}},
	// Following an invitation link: a token B does not have is refused
	// without saying why; accepting is tested in onboarding_test.go.
	"POST /api/v1/invitations/preview": {class: "public", body: func(*tenantFx) any { return map[string]string{"token": "inv_guessed"} }},
	"POST /api/v1/invitations/accept": {class: "public", body: func(*tenantFx) any {
		return map[string]string{"token": "inv_guessed", "password": pw}
	}},
	"GET /api/v1/auth/oidc/login":    {class: "skip", edition: "ee"},
	"GET /api/v1/auth/oidc/callback": {class: "skip", edition: "ee"},
	"GET /saml/metadata":             {class: "skip", edition: "ee"},
	"GET /saml/login":                {class: "skip", edition: "ee"},
	"POST /saml/acs":                 {class: "skip", edition: "ee"},
	"GET /api/v1/auth/me":            {class: "account"},
	"POST /api/v1/auth/password":     {class: "skip"},
	// The caller's own email preferences, keyed by their user, never a
	// workspace's (email_preferences_test.go).
	"GET /api/v1/auth/email-preferences":    {class: "account"},
	"PUT /api/v1/auth/email-preferences":    {class: "skip"},
	"GET /api/v1/workspaces":                {class: "account"},
	"POST /api/v1/workspaces/{id}/activate": {class: "object", obj: id("workspace")},
	// Choosing another workspace's project as the default must fail.
	"PUT /api/v1/auth/default-project": {class: "create", body: func(a *tenantFx) any { return map[string]any{"project_id": a.int("project")} }},

	// Slack's interactivity Request URL: public, verified by the signing
	// secret of the channel the click names (slack_test.go covers it). A
	// body that names A's channel is refused without saying why.
	"POST /api/v1/integrations/slack/actions": {class: "public", body: func(a *tenantFx) any {
		return map[string]string{"payload": `{"type":"block_actions","actions":[{"value":"stk1|` + a.ids["channel"] + `|assign|` + a.ids["fixgroup"] + `"}]}`}
	}},
	// The Stackurity Slack app's events: public, verified by the app's
	// signing secret (slack_app_test.go); 404 without the app.
	"POST /api/v1/integrations/slack/events": {class: "public", body: func(a *tenantFx) any {
		return map[string]any{"type": "event_callback", "team_id": "TAAAA", "event": map[string]string{"type": "app_uninstalled"}}
	}},
	// Confirming an address for email sent by Stackurity: no session; a
	// token B does not have is refused (notify_setup_test.go).
	"POST /api/v1/email-recipients/confirm": {class: "public", body: func(*tenantFx) any { return map[string]string{"token": "emc_guessed"} }},
	"POST /api/v1/email-recipients/block":   {class: "public", body: func(*tenantFx) any { return map[string]string{"token": "emc_guessed"} }},
	// Unsubscribe links are signed with the installation's key; a guessed
	// token is refused (notify_setup_test.go).
	"POST /api/v1/email/unsubscribe":    {class: "public", body: func(*tenantFx) any { return map[string]string{"token": "MTpmb28.bad"} }},
	"POST /email/unsubscribe/one-click": {class: "public", query: "t=MTpmb28.bad"},
	"POST /email/block/one-click":       {class: "public", query: "t=emc_guessed"},
	// Bulk email preference links are signed per person with the
	// installation's key; a guessed token is refused
	// (email_preferences_test.go). 404 unless the server sends bulk email.
	"POST /api/v1/email/preferences":        {class: "public", body: func(*tenantFx) any { return map[string]string{"token": "djE6cDox.bad"} }},
	"POST /api/v1/email/preferences/update": {class: "public", body: func(*tenantFx) any { return map[string]any{"token": "djE6cDox.bad", "marketing": true} }},
	"POST /email/preferences/one-click":     {class: "public", query: "t=djE6cDox.bad"},
	// The Slack app's Direct install URL: a redirect to Slack's consent page
	// or the dashboard page, never data (slack_app_test.go).
	"GET /integrations/slack/install": {class: "public"},
	// Add to Slack: B's install starts in B; a state of A's (or a
	// guessed one) is refused (slack_app_test.go).
	"POST /api/v1/integrations/slack/install": {class: "create", body: func(*tenantFx) any { return map[string]string{"return_to": "/settings/integrations"} }},
	"POST /api/v1/integrations/slack/oauth": {class: "create", body: func(*tenantFx) any {
		return map[string]string{"code": "c", "state": "guessed"}
	}},
	// Connect GitLab (gitlab_test.go): the webhook is public and verified
	// with the connection's secret token (404 without Connect GitLab); B's
	// connect starts in B, and a guessed state or pick is refused; A's
	// connection cannot be authorised, synced or disconnected by B.
	"POST /api/v1/integrations/gitlab/webhook/{id}": {class: "public", obj: id("gitlabconn"), body: func(*tenantFx) any {
		return map[string]any{"object_kind": "push", "project_id": 1}
	}},
	"GET /api/v1/integrations/gitlab":          {class: "list"},
	"POST /api/v1/integrations/gitlab/connect": {class: "create", body: func(*tenantFx) any { return map[string]string{"return_to": "/settings/integrations"} }},
	"POST /api/v1/integrations/gitlab/oauth": {class: "create", body: func(*tenantFx) any {
		return map[string]string{"code": "c", "state": "guessed"}
	}},
	"POST /api/v1/integrations/gitlab/connections": {class: "create", body: func(a *tenantFx) any {
		return map[string]any{"pick": "guessed", "group_id": a.int("gitlabgroup")}
	}},
	"POST /api/v1/integrations/gitlab/connections/{id}/authorize": {class: "object", obj: id("gitlabconn"), body: func(*tenantFx) any {
		return map[string]string{"purpose": "cleanup"}
	}},
	"POST /api/v1/integrations/gitlab/connections/{id}/sync": {class: "object", obj: id("gitlabconn")},
	"DELETE /api/v1/integrations/gitlab/connections/{id}":    {class: "object", obj: id("gitlabconn")},
	"PATCH /api/v1/integrations/gitlab/connections/{id}": {class: "object", obj: id("gitlabconn"), body: func(*tenantFx) any {
		return map[string]any{"project_id": 0}
	}},
	"GET /api/v1/notification-options": {class: "list"},
	"GET /api/v1/email-recipients":     {class: "list"},
	"GET /api/v1/threat-notices":       {class: "list"},
	"GET /api/v1/site-checks":          {class: "list"},
	// Runs a check over the network; the check is stored in the caller's
	// workspace (TestSiteChecks), and opening it is swept below.
	"POST /api/v1/site-checks": {class: "skip"},
	// Connect PagerDuty: a state or session of A's (or a guessed one) is
	// refused in B; B's connect starts in B (pagerduty_app_test.go).
	"POST /api/v1/integrations/pagerduty/connect": {class: "create", body: func(*tenantFx) any { return map[string]string{"return_to": "/settings/integrations"} }},
	"POST /api/v1/integrations/pagerduty/oauth": {class: "create", body: func(*tenantFx) any {
		return map[string]string{"code": "c", "state": "guessed"}
	}},
	"POST /api/v1/integrations/pagerduty/services": {class: "create", body: func(*tenantFx) any { return map[string]string{"session": "guessed"} }},
	"POST /api/v1/integrations/pagerduty/finish": {class: "create", body: func(*tenantFx) any {
		return map[string]string{"session": "guessed", "service_id": "PS001"}
	}},
	"POST /api/v1/integrations/pagerduty/cancel": {class: "create", body: func(*tenantFx) any { return map[string]string{"session": "guessed"} }},
	// Add to Teams: B's code is B's; A's code's status is not B's to read
	// (teams_app_test.go covers binding).
	"POST /api/v1/integrations/teams/install":     {class: "create", body: func(*tenantFx) any { return map[string]any{} }},
	"GET /api/v1/integrations/teams/install/{id}": {class: "object", obj: id("teamsinstall")},
	// The Teams app's messaging endpoint: public, every request needs a
	// Bot Framework JWT for the app (teams_app_test.go); 404 without the app.
	"POST /api/v1/integrations/teams/messages": {class: "public", body: func(*tenantFx) any {
		return map[string]any{"type": "message", "channelId": "msteams", "serviceUrl": "https://smba.trafficmanager.net/amer/", "text": "ABCDE-FGHJK"}
	}},
	// Connect Jira: B's connect starts in B, a state of A's (or a guessed
	// one) is refused, and A's connection is not B's to reconnect, list,
	// read from or delete (jira_app_test.go covers them with the app on).
	"POST /api/v1/integrations/jira/install": {class: "create", body: func(a *tenantFx) any {
		return map[string]any{"return_to": "/settings/integrations", "connection_id": a.int("jiraconn")}
	}},
	"POST /api/v1/integrations/jira/oauth": {class: "create", body: func(*tenantFx) any {
		return map[string]string{"code": "c", "state": "guessed"}
	}},
	"GET /api/v1/integrations/jira/connections":                     {class: "list"},
	"DELETE /api/v1/integrations/jira/connections/{id}":             {class: "object", obj: id("jiraconn")},
	"GET /api/v1/integrations/jira/connections/{id}/projects":       {class: "object", obj: id("jiraconn"), query: "?site={jirasite}"},
	"GET /api/v1/integrations/jira/connections/{id}/projects/{key}": {class: "object", obj: map[string]string{"id": "jiraconn", "key": "jirakey"}, query: "?site={jirasite}"},
	// The Stackurity GitHub App (github_app_test.go): the webhook is public
	// and verified by the app's webhook secret (404 without the app); B's
	// install starts in B and a guessed state is refused; A's installation
	// cannot be listed, synced or disconnected by B.
	"POST /api/v1/integrations/github/webhook": {class: "public", body: func(a *tenantFx) any {
		return map[string]any{"action": "deleted", "installation": map[string]any{"id": a.int("githubinstall")}}
	}},
	"GET /api/v1/integrations/github":          {class: "list"},
	"POST /api/v1/integrations/github/install": {class: "create", body: func(*tenantFx) any { return map[string]string{"return_to": "/settings/integrations"} }},
	"POST /api/v1/integrations/github/setup": {class: "create", body: func(a *tenantFx) any {
		return map[string]any{"code": "c", "state": "guessed", "installation_id": a.int("githubinstall")}
	}},
	"POST /api/v1/integrations/github/installations/{installation_id}/sync": {class: "object", obj: map[string]string{"installation_id": "githubinstall"}},
	"DELETE /api/v1/integrations/github/installations/{installation_id}":    {class: "object", obj: map[string]string{"installation_id": "githubinstall"}},
	"POST /api/v1/email-recipients/resend": {class: "create", body: func(*tenantFx) any {
		return map[string]string{"email": "outside@example.com"}
	}},
	// The caller's own linked Slack accounts. A's link token must not
	// preview or link for B, and A's link must not be removed.
	"GET /api/v1/slack/links": {class: "list"},
	// The caller's own saved views (saved_views.go); A's cannot be deleted.
	"GET /api/v1/saved-views":         {class: "list"},
	"POST /api/v1/saved-views":        {class: "create", body: func(*tenantFx) any { return map[string]string{"page": "fixes", "name": "Mine", "query": "assignee=me"} }},
	"DELETE /api/v1/saved-views/{id}": {class: "object", obj: id("savedview")},
	// Ask Stackurity: the caller's own conversations; another person's,
	// in any organisation, is 404 to read, delete or ask in.
	"GET /api/v1/ask/status":                       {class: "account"},
	"POST /api/v1/ask/notice":                      {class: "create", body: func(*tenantFx) any { return map[string]string{"version": api.AskNoticeVersion} }},
	"GET /api/v1/ask/conversations":                {class: "list"},
	"POST /api/v1/ask/conversations":               {class: "create", body: func(*tenantFx) any { return map[string]any{} }},
	"DELETE /api/v1/ask/conversations":             {class: "create"},
	"GET /api/v1/ask/conversations/{id}":           {class: "object", obj: id("askconv")},
	"DELETE /api/v1/ask/conversations/{id}":        {class: "object", obj: id("askconv")},
	"POST /api/v1/ask/conversations/{id}/messages": {class: "object", obj: id("askconv"), body: func(*tenantFx) any { return map[string]string{"text": "hello"} }},
	"GET /api/v1/ask/settings":                     {class: "list"},
	"PUT /api/v1/ask/settings":                     {class: "create", body: func(*tenantFx) any { return map[string]bool{"enabled": false} }},
	"DELETE /api/v1/ask/settings/conversations":    {class: "create"},
	"GET /api/v1/admin/ask":                        {class: "instance"},
	// Feedback on Ask Stackurity: on the caller's own conversation only;
	// the review is the installation's operators' (and their review
	// tokens'), never an organisation's.
	"POST /api/v1/ask/conversations/{id}/feedback": {class: "object", obj: id("askconv"), body: func(*tenantFx) any { return map[string]string{"scope": "chat", "rating": "down"} }},
	"POST /api/v1/ask/feedback":                    {class: "create", body: func(*tenantFx) any { return map[string]string{"scope": "ui", "category": "other"} }},
	"GET /api/v1/admin/ask/feedback/":              {class: "instance"},
	"GET /api/v1/admin/ask/feedback/{id}":          {class: "instance"},
	"GET /api/v1/admin/ask/feedback/incomplete":    {class: "instance"},
	"PATCH /api/v1/admin/ask/feedback/{id}":        {class: "instance"},
	"GET /api/v1/admin/ask/review-tokens/":         {class: "instance"},
	"POST /api/v1/admin/ask/review-tokens/":        {class: "instance"},
	"DELETE /api/v1/admin/ask/review-tokens/{id}":  {class: "instance"},
	"GET /api/v1/ask/usage/calls":                  {class: "list"},
	"GET /api/v1/admin/ask/calls":                  {class: "instance"},
	"DELETE /api/v1/slack/links/{id}":              {class: "object", obj: id("slacklink")},
	"POST /api/v1/slack/links/preview":             {class: "create", body: func(a *tenantFx) any { return map[string]string{"token": a.ids["slacktoken"]} }},
	"POST /api/v1/slack/links/confirm":             {class: "create", body: func(a *tenantFx) any { return map[string]string{"token": a.ids["slacktoken"]} }},

	// AI assistants (assistants.go). Discovery is public and names no
	// tenant; registration, tokens and revocation are form or JSON
	// exchanges covered by assistants_test.go. /mcp is reached here with
	// every credential of B, asking for A's finding: tools act as the
	// caller, so B's tokens find nothing and sessions are refused.
	"GET /.well-known/oauth-protected-resource":     {class: "public"},
	"GET /.well-known/oauth-protected-resource/mcp": {class: "public"},
	"GET /.well-known/oauth-authorization-server":   {class: "public"},
	"GET /.well-known/openai-apps-challenge":        {class: "public"},
	"POST /oauth/register":                          {class: "skip"},
	"POST /oauth/token":                             {class: "skip"},
	"POST /oauth/revoke":                            {class: "skip"},
	"GET /mcp":                                      {class: "public"},
	"DELETE /mcp":                                   {class: "public"},
	"POST /mcp": {class: "public", body: func(a *tenantFx) any {
		return map[string]any{"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": map[string]any{"name": "get_finding",
			"arguments": map[string]any{"finding_id": a.int("finding")}}}
	}},
	// The consent page: allowing an assistant on A's project must fail.
	"POST /api/v1/oauth/authorize/preview": {class: "create", body: func(a *tenantFx) any { return a.authorizeParams(false) }},
	"POST /api/v1/oauth/authorize":         {class: "create", body: func(a *tenantFx) any { return a.authorizeParams(true) }},
	"POST /api/v1/device/preview":          {class: "create", body: func(*tenantFx) any { return map[string]string{"user_code": "BCDF-GHJK"} }},
	"POST /api/v1/device/decision": {class: "create", body: func(*tenantFx) any {
		return map[string]any{"user_code": "BCDF-GHJK", "decision": "approve", "workspace_id": 1}
	}},
	// The caller's own connected assistants; A's cannot be disconnected.
	"GET /api/v1/assistants":         {class: "list"},
	"DELETE /api/v1/assistants/{id}": {class: "object", obj: id("assistant")},
	"PATCH /api/v1/assistants/{id}":  {class: "object", obj: id("assistant"), body: func(*tenantFx) any { return map[string]any{"allow_changes": true} }},

	// Sends what the user typed to the feedback URL outside the
	// installation, nothing of the workspace; see feedback_test.go.
	"POST /api/v1/feedback": {class: "skip"},
	// The caller's own sent items (filtered by user); feedback_queue_test.go.
	"GET /api/v1/feedback/mine": {class: "account"},
	"GET /api/v1/plan/options":  {class: "account"},
	// Usage counts: added to the caller's own workspace only, nothing
	// comes back (usage_counts_test.go).
	"POST /api/v1/usage-counts": {class: "account", body: func(*tenantFx) any {
		return map[string]string{"event": "teaser_view", "key": "remediation"}
	}},
	// A reply to one of the caller's own items (looked up by user), sent to
	// the queue with that item's token; feedback_agent_test.go.
	"POST /api/v1/feedback/mine/{ref}/reply": {class: "skip"},
	// The Stackurity team's feedback queue: the relay's key or a signed
	// link, and instance administrators or the triage token only
	// (feedback_queue_test.go).
	"POST /api/v1/feedback-queue/intake":                      {class: "public"},
	"POST /api/v1/feedback-queue/status":                      {class: "public"},
	"GET /feedback-attachments/{id}":                          {class: "public"},
	"GET /api/v1/admin/feedback/":                             {class: "instance"},
	"GET /api/v1/admin/feedback/{id}":                         {class: "instance"},
	"GET /api/v1/admin/feedback/email-templates":              {class: "instance"},
	"GET /api/v1/admin/feedback/scan/pending":                 {class: "instance"},
	"POST /api/v1/admin/feedback/scan/{aid}":                  {class: "instance"},
	"PATCH /api/v1/admin/feedback/{id}":                       {class: "instance"},
	"DELETE /api/v1/admin/feedback/{id}":                      {class: "instance"},
	"POST /api/v1/admin/feedback/{id}/attachments/{aid}/link": {class: "instance"},
	"POST /api/v1/admin/feedback/{id}/comments":               {class: "instance"},
	"POST /api/v1/admin/feedback/{id}/approve":                {class: "instance"},
	"POST /api/v1/admin/feedback/{id}/decline":                {class: "instance"},
	"GET /api/v1/admin/feedback-tokens/":                      {class: "instance"},
	"POST /api/v1/admin/feedback-tokens/":                     {class: "instance"},
	"DELETE /api/v1/admin/feedback-tokens/{id}":               {class: "instance"},

	// Shared by every workspace.
	"GET /api/v1/packs":                 {class: "global"},
	"GET /api/v1/packs/{id}/archive":    {class: "global"},
	"GET /api/v1/feeds":                 {class: "global"},
	"POST /api/v1/feeds/{name}/refresh": {class: "global"},
	"GET /api/v1/advisories/{key}":      {class: "global"},
	"GET /api/v1/threats":               {class: "global"},
	"GET /api/v1/plugins":               {class: "global"},
	// Setup commands for the caller's own workspace; nothing of A's.
	"GET /api/v1/cloud-setup/gcp":   {class: "list", query: "?project_id=acme-prod&project_number=123"},
	"GET /api/v1/cloud-setup/azure": {class: "list", query: "?tenant_id=aaaaaaaa-0000-0000-0000-000000000001&subscription_id=bbbbbbbb-0000-0000-0000-000000000002"},

	// Instance administration.
	"GET /api/v1/admin/license/":                  {class: "instance"},
	"PUT /api/v1/admin/license/":                  {class: "instance"},
	"DELETE /api/v1/admin/license/":               {class: "instance"},
	"POST /api/v1/admin/license/link":             {class: "instance"},
	"POST /api/v1/admin/license/link/claim":       {class: "instance"},
	"GET /api/v1/admin/packs/":                    {class: "instance"},
	"POST /api/v1/admin/packs/install":            {class: "instance"},
	"POST /api/v1/admin/packs/upload":             {class: "instance"},
	"PATCH /api/v1/admin/packs/{id}":              {class: "instance"},
	"POST /api/v1/admin/packs/{id}/rollback":      {class: "instance"},
	"DELETE /api/v1/admin/packs/{id}":             {class: "instance"},
	"GET /api/v1/admin/health":                    {class: "instance"},
	"GET /api/v1/admin/coverage-gaps":             {class: "instance"},
	"GET /api/v1/admin/trust-badges":              {class: "instance"},
	"GET /api/v1/admin/trust-badges/{id}/history": {class: "instance"},
	"GET /api/v1/admin/client-errors":             {class: "instance"},
	"GET /api/v1/updates":                         {class: "instance"},
	"GET /api/v1/admin/workspaces/":               {class: "instance"},
	"POST /api/v1/admin/workspaces/":              {class: "instance"},
	"PATCH /api/v1/admin/workspaces/{id}":         {class: "instance", obj: id("workspace")},
	"PATCH /api/v1/feeds/{name}":                  {class: "instance"},

	// Collectors and agents.
	"POST /api/v1/ingest":                 {class: "create", body: func(a *tenantFx) any { return a.claimBatch() }},
	"POST /api/v1/kubernetes/report":      {class: "create", body: func(a *tenantFx) any { return a.claimCluster() }},
	"GET /api/v1/collections/{id}/result": {class: "object", obj: id("collection")},
	"POST /api/v1/sbom/import": {class: "create", query: "?asset_name=host-{tag}", body: func(*tenantFx) any {
		return json.RawMessage(`{"bomFormat":"CycloneDX","specVersion":"1.5","components":[]}`)
	}},
	"POST /api/v1/code-findings/import": {class: "create", query: "?format=deepsec&asset_id={asset}", body: func(a *tenantFx) any {
		return json.RawMessage(a.codeDoc())
	}},
	"GET /api/v1/agent/actions":              {class: "list"},
	"GET /api/v1/agent/check":                {class: "list", query: "?asset_id={asset}&asset_id={asset2}"},
	"POST /api/v1/agent/actions/{id}/report": {class: "object", obj: id("action"), edition: "ee", body: func(*tenantFx) any { return map[string]any{"phase": "failed", "error": "x"} }},
	"GET /api/v1/remediation/renovate.json":  {class: "list"},

	// Workspace listings and aggregates.
	"GET /api/v1/overview":                {class: "list"},
	"GET /api/v1/facets":                  {class: "list"},
	"GET /api/v1/search":                  {class: "list", query: "?q={tag}"},
	"GET /api/v1/assets":                  {class: "list"},
	"GET /api/v1/components":              {class: "list", query: "?q={tag}"},
	"GET /api/v1/findings":                {class: "list", query: "?status=all&asset_id={asset}"},
	"GET /api/v1/leaks":                   {class: "list", query: "?status=all&asset_id={asset}"},
	"GET /api/v1/leaks/summary":           {class: "list", query: "?asset_id={asset}"},
	"GET /api/v1/config-findings":         {class: "list", query: "?status=all&asset_id={asset}"},
	"GET /api/v1/code-findings":           {class: "list", query: "?status=all&asset_id={asset}"},
	"GET /api/v1/code-findings/summary":   {class: "list", query: "?asset_id={asset}"},
	"GET /api/v1/config-findings/summary": {class: "list", query: "?asset_id={asset}"},
	"GET /api/v1/findings/summary":        {class: "list"},
	"GET /api/v1/findings/by-asset":       {class: "list", query: "?status=all&asset_id={asset}"},
	"GET /api/v1/dashboard/trend":         {class: "list"},
	"GET /api/v1/findings/verify":         {class: "list", query: "?since=2000-01-01&asset_id={asset}"},
	"GET /api/v1/fix-groups":              {class: "list", query: "?asset_id={asset}"},
	"GET /api/v1/fix-groups/summary":      {class: "list", query: "?asset_id={asset}"},
	"GET /api/v1/fix-groups/work":         {class: "list", query: "?ids={fixgroup}"},
	"GET /api/v1/evaluation-gaps":         {class: "list"},
	"GET /api/v1/second-checks":           {class: "list"},
	"GET /api/v1/reports/outcomes":        {class: "list"},
	"GET /api/v1/reports/evidence":        {class: "list"},
	"GET /api/v1/reports/evidence-pack":   {class: "list"},
	"GET /api/v1/reports/closures":        {class: "list"},
	"GET /api/v1/reports/agent-versions":  {class: "list"},
	"GET /api/v1/reports/risky-settings":  {class: "list"},
	"GET /api/v1/incidents":               {class: "list", query: "?status=all&team_id={team}&asset_id={asset}"},
	"GET /api/v1/risk-policy":             {class: "list"},
	"GET /api/v1/settings/fix-grouping":   {class: "list"},
	"GET /api/v1/settings/notifications":  {class: "list"},
	"GET /api/v1/inventory":               {class: "list", query: "?asset_id={asset}"},
	"GET /api/v1/inventory/updates":       {class: "list", query: "?asset_id={asset}"},
	"GET /api/v1/coverage/unchecked":      {class: "list", query: "?asset_id={asset}"},
	"GET /api/v1/coverage/overview":       {class: "list"},
	"GET /api/v1/coverage/assets":         {class: "list"},
	"GET /api/v1/coverage":                {class: "list", query: "?asset_id={asset}"},
	"GET /api/v1/teams":                   {class: "list"},
	"GET /api/v1/owner-rules":             {class: "list", query: "?asset_id={asset}"},
	"GET /api/v1/audit":                   {class: "list", query: "?object_type=asset&object_id={asset}"},
	"GET /api/v1/tokens":                  {class: "list"},
	"GET /api/v1/remediation/plans":       {class: "list"},
	"GET /api/v1/integrations":            {class: "list"},
	"GET /api/v1/users/directory":         {class: "list"},
	"GET /api/v1/deliveries":              {class: "list", query: "?channel_id={channel}&incident_id={incident}"},
	"GET /api/v1/channels":                {class: "list"},
	"GET /api/v1/routes":                  {class: "list"},
	"GET /api/v1/remediation/policies":    {class: "list"},
	"GET /api/v1/conflicts":               {class: "list"},
	"GET /api/v1/users":                   {class: "list"},
	"GET /api/v1/jobs":                    {class: "list"},
	"GET /api/v1/secrets":                 {class: "list"},
	"GET /api/v1/credentials/health":      {class: "list"},
	"GET /api/v1/enrollments":             {class: "list"},
	"GET /api/v1/ci-trusts":               {class: "list"},
	"GET /api/v1/aws/connections":         {class: "list"},
	"GET /api/v1/checks":                  {class: "list", query: "?asset_id={asset}"},
	"GET /api/v1/checks/options":          {class: "list", query: "?asset_id={asset}"},
	"GET /api/v1/ignore-rules":            {class: "list", query: "?status=all"},
	"GET /api/v1/ignore-requests":         {class: "list", query: "?status=all"},
	"GET /api/v1/vex/documents":           {class: "list"},
	"GET /api/v1/vex/sources":             {class: "list"},
	"GET /api/v1/vex/export":              {class: "list", query: "?format=cyclonedx"},
	"GET /api/v1/projects":                {class: "list"},
	"GET /api/v1/project-suggestions":     {class: "list"},
	"GET /api/v1/access-grants":           {class: "list", query: "?project_id={project}"},
	"GET /api/v1/onboarding":              {class: "list"},
	"GET /api/v1/onboarding/results":      {class: "list", query: "?since=2000-01-01T00:00:00Z"},
	"GET /api/v1/invitations":             {class: "list", query: "?project_id={project}"},
	"GET /api/v1/usage":                   {class: "list"},

	// A's objects by id.
	"GET /api/v1/assets/{id}":                                   {class: "object", obj: id("asset")},
	"GET /api/v1/assets/{id}/inventory":                         {class: "object", obj: id("asset"), emptyOK: true},
	"GET /api/v1/assets/{id}/coverage":                          {class: "object", obj: id("asset"), emptyOK: true},
	"GET /api/v1/assets/{id}/coverage-summary":                  {class: "object", obj: id("asset")},
	"GET /api/v1/assets/{id}/collections":                       {class: "object", obj: id("asset"), emptyOK: true},
	"GET /api/v1/assets/{id}/relations":                         {class: "object", obj: id("asset"), emptyOK: true},
	"GET /api/v1/assets/{id}/drift":                             {class: "object", obj: id("asset")},
	"GET /api/v1/assets/{id}/stack":                             {class: "object", obj: id("asset")},
	"GET /api/v1/assets/{id}/link-suggestions":                  {class: "object", obj: id("asset")},
	"GET /api/v1/assets/{id}/sbom":                              {class: "object", obj: id("asset")},
	"GET /api/v1/assets/{id}/remediation":                       {class: "object", obj: id("asset"), emptyOK: true},
	"GET /api/v1/components/{id}":                               {class: "object", obj: id("component")},
	"GET /api/v1/components/{id}/intel":                         {class: "object", obj: id("component")},
	"GET /api/v1/components/{id}/upgrade":                       {class: "object", obj: id("component")},
	"GET /api/v1/fix-groups/{id}":                               {class: "object", obj: id("fixgroup")},
	"GET /api/v1/findings/{id}":                                 {class: "object", obj: id("finding")},
	"GET /api/v1/assets/{id}/leaks":                             {class: "object", obj: id("asset")},
	"POST /api/v1/leaks/{id}/dismiss":                           {class: "object", obj: id("leak"), body: func(*tenantFx) any { return map[string]any{"note": "sweep"} }},
	"POST /api/v1/leaks/{id}/undismiss":                         {class: "object", obj: id("leak")},
	"POST /api/v1/leaks/{id}/assign":                            {class: "object", obj: id("leak"), body: func(*tenantFx) any { return map[string]any{"user_id": 0} }},
	"POST /api/v1/leaks/{id}/rotated":                           {class: "object", obj: id("leak"), body: func(*tenantFx) any { return map[string]any{"note": "sweep", "check": true} }},
	"POST /api/v1/leaks/{id}/check-again":                       {class: "object", obj: id("leak")},
	"GET /api/v1/assets/{id}/config-findings":                   {class: "object", obj: id("asset")},
	"POST /api/v1/config-findings/{id}/dismiss":                 {class: "object", obj: id("configfinding"), body: func(*tenantFx) any { return map[string]any{"note": "sweep"} }},
	"POST /api/v1/config-findings/{id}/undismiss":               {class: "object", obj: id("configfinding")},
	"POST /api/v1/threat-notices/{id}/dismiss":                  {class: "object", obj: id("threatnotice")},
	"GET /api/v1/site-checks/{id}":                              {class: "object", obj: id("sitecheck")},
	"GET /api/v1/assets/{id}/code-findings":                     {class: "object", obj: id("asset")},
	"POST /api/v1/code-findings/{id}/dismiss":                   {class: "object", obj: id("codefinding"), body: func(*tenantFx) any { return map[string]any{"note": "sweep"} }},
	"POST /api/v1/code-findings/{id}/undismiss":                 {class: "object", obj: id("codefinding")},
	"GET /api/v1/findings/{id}/events":                          {class: "object", obj: id("finding"), emptyOK: true},
	"GET /api/v1/leaks/{id}/second-checks":                      {class: "object", obj: id("leak"), emptyOK: true},
	"GET /api/v1/config-findings/{id}/second-checks":            {class: "object", obj: id("configfinding"), emptyOK: true},
	"GET /api/v1/findings/{id}/upgrade":                         {class: "object", obj: id("finding")},
	"GET /api/v1/findings/{id}/closure":                         {class: "object", obj: id("finding")},
	"GET /api/v1/findings/{id}/explain":                         {class: "object", obj: id("finding")},
	"GET /api/v1/incidents/{id}":                                {class: "object", obj: id("incident")},
	"GET /api/v1/jobs/{id}":                                     {class: "object", obj: id("job")},
	"GET /api/v1/remediation/plans/{id}":                        {class: "object", obj: id("plan"), edition: "ee"},
	"PATCH /api/v1/assets/{id}":                                 {class: "object", obj: id("asset"), body: func(*tenantFx) any { return map[string]any{"environment": "hacked"} }},
	"POST /api/v1/assets/{id}/relations":                        {class: "object", obj: id("asset"), body: func(a *tenantFx) any { return map[string]any{"to_asset": a.int("asset2"), "kind": "depends_on"} }},
	"DELETE /api/v1/assets/{id}/relations":                      {class: "object", obj: id("asset"), emptyOK: true, body: func(a *tenantFx) any { return map[string]any{"to_asset": a.int("asset2"), "kind": "depends_on"} }},
	"POST /api/v1/assets/{id}/link-suggestions/{other}/accept":  {class: "object", obj: map[string]string{"id": "asset", "other": "asset2"}},
	"POST /api/v1/assets/{id}/link-suggestions/{other}/dismiss": {class: "object", obj: map[string]string{"id": "asset", "other": "asset2"}},
	"DELETE /api/v1/assets/{id}":                                {class: "object", obj: id("asset")},
	"POST /api/v1/assets/{id}/remediation-token":                {class: "object", obj: id("asset")},
	"POST /api/v1/integrations/{id}/run":                        {class: "object", obj: id("integration")},
	"GET /api/v1/integrations/{id}/images":                      {class: "object", obj: id("integration")},
	"PATCH /api/v1/integrations/{id}":                           {class: "object", obj: id("integration"), body: func(*tenantFx) any { return map[string]any{"enabled": false} }},
	"DELETE /api/v1/integrations/{id}":                          {class: "object", obj: id("integration")},
	"POST /api/v1/findings/{id}/actions":                        {class: "object", obj: id("finding"), body: func(*tenantFx) any { return map[string]any{"action": "acknowledge"} }},
	"POST /api/v1/incidents/{id}/actions":                       {class: "object", obj: id("incident"), body: func(*tenantFx) any { return map[string]any{"action": "acknowledge"} }},
	"POST /api/v1/conflicts/{id}/resolve":                       {class: "object", obj: id("conflict"), body: func(a *tenantFx) any { return map[string]any{"target_asset_id": a.int("asset2")} }},
	"GET /api/v1/checks/{id}":                                   {class: "object", obj: id("check")},
	"POST /api/v1/assets/{id}/check":                            {class: "object", obj: id("asset")},
	"POST /api/v1/fix-groups/{id}/check":                        {class: "object", obj: id("fixgroup")},
	"POST /api/v1/fix-groups/{id}/applied":                      {class: "object", obj: id("fixgroup")},
	"DELETE /api/v1/ignore-rules/{id}":                          {class: "object", obj: id("ignorerule")},
	"GET /api/v1/ignore-requests/{id}":                          {class: "object", obj: id("ignorerequest")},
	"POST /api/v1/ignore-requests/{id}/decision":                {class: "object", obj: id("ignorerequest"), body: func(*tenantFx) any { return map[string]any{"decision": "approve"} }},
	"GET /api/v1/vex/documents/{id}":                            {class: "object", obj: id("vexdoc")},
	"GET /api/v1/vex/documents/{id}/statements":                 {class: "object", obj: id("vexdoc")},
	"POST /api/v1/vex/documents/{id}/decision":                  {class: "object", obj: id("vexdoc"), body: func(*tenantFx) any { return map[string]any{"decision": "approve"} }},
	"PATCH /api/v1/vex/sources/{id}":                            {class: "object", obj: id("vexsource"), body: func(*tenantFx) any { return map[string]any{"name": "hacked"} }},
	"DELETE /api/v1/vex/sources/{id}":                           {class: "object", obj: id("vexsource")},
	"PATCH /api/v1/users/{id}":                                  {class: "object", obj: id("user"), body: func(*tenantFx) any { return map[string]any{"role": "viewer"} }},
	"DELETE /api/v1/users/{id}":                                 {class: "object", obj: id("user")},
	"PATCH /api/v1/teams/{id}":                                  {class: "object", obj: id("team"), body: func(*tenantFx) any { return map[string]any{"name": "hacked"} }},
	"DELETE /api/v1/teams/{id}":                                 {class: "object", obj: id("team")},
	"PUT /api/v1/owner-rules/{id}": {class: "object", obj: id("ownerrule"), body: func(a *tenantFx) any {
		return map[string]any{"layer": "web_server", "team_id": a.int("team")}
	}},
	"DELETE /api/v1/owner-rules/{id}":            {class: "object", obj: id("ownerrule")},
	"PATCH /api/v1/channels/{id}":                {class: "object", obj: id("channel"), body: func(*tenantFx) any { return map[string]any{"enabled": false} }},
	"DELETE /api/v1/channels/{id}":               {class: "object", obj: id("channel")},
	"POST /api/v1/channels/{id}/test":            {class: "object", obj: id("channel")},
	"PUT /api/v1/routes/{id}":                    {class: "object", obj: id("route"), body: func(a *tenantFx) any { return map[string]any{"name": "hacked", "channel_id": a.int("channel")} }},
	"DELETE /api/v1/routes/{id}":                 {class: "object", obj: id("route")},
	"POST /api/v1/deliveries/{id}/retry":         {class: "object", obj: id("delivery")},
	"DELETE /api/v1/tokens/{id}":                 {class: "object", obj: id("token")},
	"DELETE /api/v1/enrollments/{id}":            {class: "object", obj: id("enrollment")},
	"DELETE /api/v1/ci-trusts/{id}":              {class: "object", obj: id("citrust")},
	"GET /api/v1/aws/connections/{id}":           {class: "object", obj: id("awsconnection")},
	"DELETE /api/v1/aws/connections/{id}":        {class: "object", obj: id("awsconnection")},
	"POST /api/v1/aws/connections/{id}/launch":   {class: "object", obj: id("awsconnection"), body: func(*tenantFx) any { return map[string]any{} }},
	"GET /api/v1/aws/connections/{id}/instances": {class: "object", obj: id("awsconnection")},
	"GET /api/v1/aws/connections/{id}/installs":  {class: "object", obj: id("awsconnection")},
	"POST /api/v1/aws/connections/{id}/verify": {class: "object", obj: id("awsconnection"), body: func(*tenantFx) any {
		return map[string]string{"role_arn": "arn:aws:iam::222222222222:role/sweep"}
	}},
	"POST /api/v1/aws/connections/{id}/installs": {class: "object", obj: id("awsconnection"), body: func(*tenantFx) any {
		return map[string]any{"instances": []map[string]string{{"instance_id": "i-0123456789abcdef0"}}}
	}},
	"GET /api/v1/integrations/digitalocean":          {class: "list"},
	"GET /api/v1/integrations/digitalocean/droplets": {class: "list"},

	// A's objects by id.
	"GET /api/v1/enrollments/{id}/uses":            {class: "object", obj: id("enrollment")},
	"POST /api/v1/remediation/plans/{id}/decision": {class: "object", obj: id("plan"), body: func(*tenantFx) any { return map[string]any{"decision": "approve"} }},
	"PUT /api/v1/remediation/policies/{id}":        {class: "object", obj: id("policy"), edition: "ee", body: func(*tenantFx) any { return map[string]any{"name": "hacked"} }},
	"DELETE /api/v1/remediation/policies/{id}":     {class: "object", obj: id("policy"), edition: "ee"},
	"GET /api/v1/projects/{id}":                    {class: "object", obj: id("project")},
	// Notifications of A's project or asset: B gets 404 for the project or
	// asset before anything else is read.
	"GET /api/v1/projects/{id}/notifications": {class: "object", obj: id("project")},
	"GET /api/v1/projects/{id}/ask-notes":     {class: "object", obj: id("project")},
	// Trust badges (trust_badge.go).
	"GET /api/v1/trust-badges": {class: "list"},
	"POST /api/v1/trust-badges": {class: "create", body: func(a *tenantFx) any {
		return map[string]any{"slug": "sweep-badge", "scope_kind": "projects", "project_ids": []int64{a.int("project")}}
	}},
	"PUT /api/v1/trust-badges/{id}": {class: "object", obj: id("trustbadge"), body: func(a *tenantFx) any {
		return map[string]any{"slug": "sweep-badge", "scope_kind": "projects", "project_ids": []int64{a.int("project")}}
	}},
	"DELETE /api/v1/trust-badges/{id}":                             {class: "object", obj: id("trustbadge")},
	"POST /api/v1/trust-badges/{id}/terms":                         {class: "object", obj: id("trustbadge"), body: func(a *tenantFx) any { return map[string]any{"version": api.TrustBadgeTermsVersion, "accepted": true} }},
	"POST /api/v1/trust-badges/{id}/enabled":                       {class: "object", obj: id("trustbadge"), body: func(a *tenantFx) any { return map[string]any{"enabled": true} }},
	"PUT /api/v1/trust-badges/{id}/logo":                           {class: "object", obj: id("trustbadge")},
	"DELETE /api/v1/trust-badges/{id}/logo":                        {class: "object", obj: id("trustbadge")},
	"GET /api/v1/trust-badges/{id}/preview":                        {class: "object", obj: id("trustbadge")},
	"GET /api/v1/trust-badges/{id}/history":                        {class: "object", obj: id("trustbadge")},
	"POST /api/v1/projects/{id}/notifications/routes":              {class: "object", obj: id("project"), body: func(a *tenantFx) any { return map[string]any{"name": "sweep", "channel_id": a.int("channel")} }},
	"PUT /api/v1/projects/{id}/notifications/routes/{rid}":         {class: "object", obj: map[string]string{"id": "project", "rid": "route"}, body: func(a *tenantFx) any { return map[string]any{"name": "hacked", "channel_id": a.int("channel")} }},
	"DELETE /api/v1/projects/{id}/notifications/routes/{rid}":      {class: "object", obj: map[string]string{"id": "project", "rid": "route"}},
	"PUT /api/v1/projects/{id}/notifications/inherited/{rid}":      {class: "object", obj: map[string]string{"id": "project", "rid": "route"}, body: func(*tenantFx) any { return map[string]any{"state": "off"} }},
	"POST /api/v1/projects/{id}/notifications/channels":            {class: "object", obj: id("project"), body: func(*tenantFx) any { return map[string]any{"kind": "webhook", "name": "sweep"} }},
	"PATCH /api/v1/projects/{id}/notifications/channels/{cid}":     {class: "object", obj: map[string]string{"id": "project", "cid": "channel"}, body: func(*tenantFx) any { return map[string]any{"enabled": false} }},
	"DELETE /api/v1/projects/{id}/notifications/channels/{cid}":    {class: "object", obj: map[string]string{"id": "project", "cid": "channel"}},
	"POST /api/v1/projects/{id}/notifications/channels/{cid}/test": {class: "object", obj: map[string]string{"id": "project", "cid": "channel"}},
	"GET /api/v1/assets/{id}/notifications":                        {class: "object", obj: id("asset")},
	"POST /api/v1/assets/{id}/notifications/routes":                {class: "object", obj: id("asset"), body: func(a *tenantFx) any { return map[string]any{"name": "sweep", "channel_id": a.int("channel")} }},
	"PUT /api/v1/assets/{id}/notifications/routes/{rid}":           {class: "object", obj: map[string]string{"id": "asset", "rid": "route"}, body: func(a *tenantFx) any { return map[string]any{"name": "hacked", "channel_id": a.int("channel")} }},
	"DELETE /api/v1/assets/{id}/notifications/routes/{rid}":        {class: "object", obj: map[string]string{"id": "asset", "rid": "route"}},
	"PUT /api/v1/assets/{id}/notifications/inherited/{rid}":        {class: "object", obj: map[string]string{"id": "asset", "rid": "route"}, body: func(*tenantFx) any { return map[string]any{"state": "off"} }},
	"POST /api/v1/assets/{id}/notifications/channels":              {class: "object", obj: id("asset"), body: func(*tenantFx) any { return map[string]any{"kind": "webhook", "name": "sweep"} }},
	"PATCH /api/v1/assets/{id}/notifications/channels/{cid}":       {class: "object", obj: map[string]string{"id": "asset", "cid": "channel"}, body: func(*tenantFx) any { return map[string]any{"enabled": false} }},
	"DELETE /api/v1/assets/{id}/notifications/channels/{cid}":      {class: "object", obj: map[string]string{"id": "asset", "cid": "channel"}},
	"POST /api/v1/assets/{id}/notifications/channels/{cid}/test":   {class: "object", obj: map[string]string{"id": "asset", "cid": "channel"}},
	"POST /api/v1/projects/{id}/notifications/slack/install":       {class: "object", obj: id("project"), body: func(*tenantFx) any { return map[string]any{} }},
	"POST /api/v1/projects/{id}/notifications/teams/install":       {class: "object", obj: id("project"), body: func(*tenantFx) any { return map[string]any{} }},
	"PATCH /api/v1/projects/{id}":                                  {class: "object", obj: id("project"), body: func(*tenantFx) any { return map[string]any{"name": "hacked"} }},
	"PUT /api/v1/projects/{id}/ask-notes":                          {class: "object", obj: id("project"), body: func(*tenantFx) any { return map[string]any{"notes": "hacked"} }},
	"POST /api/v1/projects/{id}/assets":                            {class: "object", obj: id("project"), body: func(a *tenantFx) any { return map[string]any{"asset_ids": []int64{a.int("asset2")}} }},
	"DELETE /api/v1/projects/{id}/assets":                          {class: "object", obj: id("project"), body: func(a *tenantFx) any { return map[string]any{"asset_ids": []int64{a.int("asset")}} }},
	"PATCH /api/v1/access-grants/{id}":                             {class: "object", obj: id("grant"), body: func(*tenantFx) any { return map[string]any{"role": "admin"} }},
	"DELETE /api/v1/access-grants/{id}":                            {class: "object", obj: id("grant")},
	"DELETE /api/v1/invitations/{id}":                              {class: "object", obj: id("invitation")},
	// Secrets are named per workspace: B writing a name A uses creates B's own.
	"PUT /api/v1/secrets/{name}":    {class: "object", obj: map[string]string{"name": "secret"}, emptyOK: true, body: func(*tenantFx) any { return map[string]string{"value": "overwritten-by-b"} }},
	"DELETE /api/v1/secrets/{name}": {class: "object", obj: map[string]string{"name": "secret"}, emptyOK: true},

	// Creation in the caller's workspace, with references to A's objects.
	"POST /api/v1/tokens":   {class: "create", body: func(*tenantFx) any { return map[string]any{"name": "sweep", "role": "viewer"} }},
	"POST /api/v1/evaluate": {class: "create"},
	"POST /api/v1/findings/actions": {class: "create", body: func(a *tenantFx) any {
		return map[string]any{"action": "acknowledge", "ids": []int64{a.int("finding")}}
	}},
	"PUT /api/v1/risk-policy": {class: "create", body: func(*tenantFx) any { return map[string]any{} }},
	"PUT /api/v1/settings/fix-grouping": {class: "create", body: func(*tenantFx) any {
		return map[string]any{"fix_grouping": "asset"}
	}},
	"PUT /api/v1/settings/notifications": {class: "create", body: func(*tenantFx) any {
		return map[string]any{"project_chat_apps": true}
	}},
	// A VEX document about A's package (and A's asset by id) imported by
	// B matches nothing of A's.
	"POST /api/v1/vex/import": {class: "create", query: "?asset_id={asset}", body: func(a *tenantFx) any { return a.vexDoc() }},
	"POST /api/v1/vex/sources": {class: "create", body: func(a *tenantFx) any {
		return map[string]any{"name": "sweep-source", "token_id": a.int("collector-token")}
	}},
	"POST /api/v1/ignore-requests": {class: "create", body: func(a *tenantFx) any {
		return map[string]any{"finding_ids": []int64{a.int("finding")}, "reason": "false_positive", "note": "sweep", "scope": "everywhere", "expiry": "never"}
	}},
	// An ecosystem only A has: B is refused, and A's requests stay as they are.
	"POST /api/v1/coverage/support-requests": {class: "create", body: func(*tenantFx) any { return map[string]string{"ecosystem": "cocoapods"} }},
	"POST /api/v1/risk-policy/preview": {class: "create", body: func(*tenantFx) any {
		return map[string]any{"known_exploited": 9, "thresholds": map[string]float64{"p1": 5, "p2": 3, "p3": 1}}
	}},
	"POST /api/v1/users": {class: "create", body: func(*tenantFx) any {
		return map[string]any{"email": "sweep-new@x.io", "role": "viewer", "password": pw}
	}},
	// A rule naming A's asset, team or person is refused; one with B's own is B's.
	"POST /api/v1/owner-rules": {class: "create", body: func(a *tenantFx) any {
		return map[string]any{"asset_id": a.int("asset"), "team_id": a.int("team")}
	}},
	"POST /api/v1/owner-rules/apply": {class: "create", body: func(*tenantFx) any { return map[string]any{"dry_run": false} }},
	"POST /api/v1/teams":             {class: "create", body: func(a *tenantFx) any { return map[string]any{"name": "sweep-team", "members": []int64{a.int("user")}} }},
	// Naming A's registry integration to borrow its stored secret: not found.
	"POST /api/v1/integrations/registry/discover": {class: "create", body: func(a *tenantFx) any {
		return map[string]any{"config": map[string]any{"provider": "oci", "url": "https://registry.invalid"}, "integration_id": a.int("integration")}
	}},
	"POST /api/v1/integrations": {class: "create", body: func(a *tenantFx) any {
		return map[string]any{"kind": "git_repository", "config": map[string]string{"url": "https://github.com/sweep/repo"}, "secret_ref": "secret:" + a.ids["secret"]}
	}},
	"POST /api/v1/channels": {class: "create", body: func(a *tenantFx) any {
		return map[string]any{"kind": "webhook", "name": "sweep", "config": map[string]string{"url": "https://hooks.example/sweep"}, "secret_ref": "secret:" + a.ids["secret"]}
	}},
	"POST /api/v1/routes": {class: "create", body: func(a *tenantFx) any {
		return map[string]any{"name": "sweep", "channel_id": a.int("channel"), "enabled": true}
	}},
	"POST /api/v1/enrollments": {class: "create", body: func(*tenantFx) any { return map[string]any{"label": "sweep"} }},
	"POST /api/v1/ci-trusts": {class: "create", body: func(*tenantFx) any {
		return map[string]any{"provider": "github", "repository": "sweep/repo"}
	}},
	"POST /api/v1/aws/connections": {class: "create", body: func(*tenantFx) any {
		return map[string]any{"regions": []string{"eu-west-1"}, "agent_install": true}
	}},
	// An empty token is refused before anything is sent to DigitalOcean, so
	// the sweep makes no outbound request; the token's own handling is in
	// fleet_test.go.
	"PUT /api/v1/integrations/digitalocean/token":    {class: "create", body: func(*tenantFx) any { return map[string]string{"token": ""} }},
	"DELETE /api/v1/integrations/digitalocean/token": {class: "create"},
	"POST /api/v1/projects": {class: "create", body: func(a *tenantFx) any {
		return map[string]any{"name": "sweep-project", "asset_ids": []int64{a.int("asset"), a.int("asset2")}}
	}},
	"POST /api/v1/project-suggestions/dismiss": {class: "create", body: func(*tenantFx) any { return map[string]any{"key": "new-0000000000000000"} }},
	// Grants naming A's project, asset, user or team must fail.
	"POST /api/v1/access-grants": {class: "create", body: func(a *tenantFx) any {
		return map[string]any{"project_id": a.int("project"), "team_id": a.int("team"), "role": "admin"}
	}},
	"POST /api/v1/remediation/policies": {class: "create", body: func(*tenantFx) any { return map[string]any{"name": "sweep"} }},
	// Onboarding naming A's project, and an invitation to it, must fail.
	"PUT /api/v1/onboarding": {class: "create", body: func(a *tenantFx) any { return map[string]any{"project_id": a.int("project")} }},
	"POST /api/v1/invitations": {class: "create", body: func(a *tenantFx) any {
		return map[string]any{"email": "sweep-invitee@x.io", "project_id": a.int("project"), "role": "admin"}
	}},
	"POST /api/v1/remediation/policies/preview": {class: "create", edition: "ee", query: "?id={policy}", body: func(*tenantFx) any {
		return map[string]any{"name": "sweep", "enabled": true, "target": "host_package", "ecosystems": []string{"deb"}, "change_types": []string{"distro"}}
	}},

	// Changes Ask proposed: only in the caller's own conversation.
	"POST /api/v1/ask/conversations/{id}/proposals/{pid}/apply":   {class: "object", obj: map[string]string{"id": "askconv", "pid": "askprop"}},
	"POST /api/v1/ask/conversations/{id}/proposals/{pid}/dismiss": {class: "object", obj: map[string]string{"id": "askconv", "pid": "askprop"}},
	"POST /api/v1/ask/conversations/{id}/proposals/{pid}/undo":    {class: "object", obj: map[string]string{"id": "askconv", "pid": "askprop"}},
	"POST /api/v1/ask/conversations/{id}/proposals/{pid}/start":   {class: "object", obj: map[string]string{"id": "askconv", "pid": "askprop"}},
}

// tenantFx is one workspace's data and credentials. Every name contains
// tag, so a leak shows up as the tag in another workspace's response.
type tenantFx struct {
	tag    string
	ws     int64
	ids    map[string]string
	sess   map[string]*session // admin, security, engineer, viewer
	tokens map[string]string   // admin-token, collector, agent
	secret string
}

func (f *tenantFx) int(k string) int64 {
	var v int64
	_, _ = fmt.Sscan(f.ids[k], &v)
	return v
}

// claimBatch is a collector batch claiming A's host identity.
func (f *tenantFx) claimBatch() json.RawMessage {
	b := model.NewBatch(model.Collector{ID: "agent", Method: "agent"}, model.AssetRef{Kind: model.AssetHost, Name: "host-" + f.tag,
		Identifiers: []model.Identifier{{Scheme: "machine-id", Value: "shared-machine-id"}, {Scheme: "machine-id", Value: f.tag + "-m2"}}})
	b.Observations = []model.Observation{{Purl: "pkg:npm/claimed@6.6.6", Confidence: model.ConfidenceConfirmed}}
	raw, _ := json.Marshal(b)
	return raw
}

// claimCluster is a Kubernetes report claiming a cluster identity every
// tenant uses, with an image of A's.
func (f *tenantFx) claimCluster() any {
	c := model.Collector{ID: "plugin:kubernetes", Method: "agent"}
	cl := model.NewBatch(c, model.AssetRef{Kind: model.AssetCluster, Name: "cluster-" + f.tag,
		Identifiers: []model.Identifier{{Scheme: "k8s-cluster", Value: "shared-cluster-uid"}}})
	im := model.NewBatch(c, model.AssetRef{Kind: model.AssetImage, Name: "docker.io/library/nginx:1",
		Identifiers: []model.Identifier{{Scheme: "image-ref", Value: "docker.io/library/nginx:1"}}})
	return map[string]any{"batches": []*model.ObservationBatch{cl, im}, "image_scans": 0}
}

// eeFixtures adds the licensed edition's objects (remediation policies,
// plans, actions); the ee build sets it.
var eeFixtures func(t *testing.T, e *env, f *tenantFx)

// Further editions built on the core add their own objects, the paths
// that read them back for A's snapshot, and their listings for
// TestWorkspaceIsolation, from an init function.
var (
	editionFixtures       []func(t *testing.T, e *env, f *tenantFx)
	editionSnapshotPaths  []string
	editionIsolationLists []string
)

func (e *env) tenant(t *testing.T, ws int64, tag string, admin *session) *tenantFx {
	t.Helper()
	ctx := tenant.WithWorkspace(context.Background(), ws)
	f := &tenantFx{tag: tag, ws: ws, ids: map[string]string{"tag": tag, "workspace": fmt.Sprint(ws)},
		sess: map[string]*session{"admin": admin}, tokens: map[string]string{}}
	set := func(k string, v any) { f.ids[k] = fmt.Sprint(v) }
	var me struct{ User store.User }
	admin.do("GET", "/api/v1/auth/me", nil, &me)
	set("user", me.User.ID)
	// The admin's browser session, by the ID Your account names it with.
	var sessions struct{ Items []store.ActiveSession }
	admin.do("GET", "/api/v1/auth/sessions", nil, &sessions)
	for _, s := range sessions.Items {
		if s.Current {
			set("session", s.ID)
		}
	}
	if f.ids["session"] == "" {
		t.Fatalf("%s: no current session in %+v", tag, sessions)
	}
	for _, role := range []auth.Role{auth.RoleSecurity, auth.RoleEngineer, auth.RoleViewer} {
		email := string(role) + "-" + tag + "@x.io"
		if _, err := e.st.CreateUser(ctx, email, "", role, pw); err != nil {
			t.Fatal(err)
		}
		f.sess[string(role)] = e.login(email)
	}

	tok, collector, err := e.st.CreateToken(ctx, "collector-"+tag, auth.RoleCollector, nil, me.User.ID, 0)
	if err != nil {
		t.Fatal(err)
	}
	f.tokens["collector"] = collector
	set("collector-token", tok.ID)
	ingest := func(name string, ids []model.Identifier, obs ...model.Observation) store.IngestResult {
		b := model.NewBatch(model.Collector{ID: "agent", Method: "agent"}, model.AssetRef{Kind: model.AssetHost, Name: name,
			Identifiers: ids, Environment: "prod-" + tag})
		b.Observations = obs
		b.Complete = true
		if name == "host-"+tag {
			// A leaked key on A's main host.
			b.Leaks = &model.LeakScan{Complete: true, Found: []model.Leak{{Rule: "aws-access-key-id", Title: "AWS access key ID",
				Severity: "high", Path: "/srv/" + tag + "/.env", Line: 3, Name: "AWS_ACCESS_KEY_ID", Fingerprint: strings.Repeat("ab", 16),
				Preview: "AKIA…" + tag[:min(4, len(tag))]}}}
			// And a risky setting.
			b.ConfigFindings = &model.ConfigScan{Complete: true, Found: []model.ConfigFinding{{Rule: "ssh-root-key-ci-unrestricted",
				Category: model.ConfigSSH, Title: "CI or deploy key has an unrestricted root shell", Severity: "medium",
				Path: "/root/.ssh/authorized_keys", Line: 2, Subject: "SHA256:" + tag + " deploy@" + tag, Why: "why", Fix: "fix",
				Fingerprint: strings.Repeat("cd", 16)}}}
		}
		raw, _ := json.Marshal(b)
		req, _ := http.NewRequest("POST", e.srv.URL+"/api/v1/ingest", strings.NewReader(string(raw)))
		req.Header.Set("Authorization", "Bearer "+collector)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var res store.IngestResult
		if resp.StatusCode != 201 || json.NewDecoder(resp.Body).Decode(&res) != nil {
			t.Fatalf("%s ingest %s: %d", tag, name, resp.StatusCode)
		}
		return res
	}
	main := ingest("host-"+tag, []model.Identifier{{Scheme: "machine-id", Value: "shared-machine-id"}},
		model.Observation{Purl: "pkg:npm/" + tag + "-private-lib@1.0.0", Confidence: model.ConfidenceConfirmed},
		model.Observation{Purl: "pkg:deb/debian/bash@5.2", Confidence: model.ConfidenceConfirmed})
	set("asset", main.AssetID)
	set("collection", main.CollectionID)
	leaks, _, err := e.st.ListLeaks(ctx, store.LeakFilter{AssetID: main.AssetID})
	if err != nil || len(leaks) != 1 {
		t.Fatalf("%s leaks: %v %v", tag, leaks, err)
	}
	set("leak", leaks[0].ID)
	configs, _, err := e.st.ListConfigFindings(ctx, store.ConfigFindingFilter{AssetID: main.AssetID})
	if err != nil || len(configs) != 1 {
		t.Fatalf("%s config findings: %v %v", tag, configs, err)
	}
	set("configfinding", configs[0].ID)
	if err := e.st.RecordThreatsSeen(tenant.System(ctx), []store.ThreatSeen{{ID: "artex", Name: "ARTEX", Revision: 1, Source: "embedded"}}); err != nil {
		t.Fatal(err)
	}
	notice, err := e.st.SaveThreatNotice(ctx, store.ThreatNotice{ThreatID: "artex", Verdict: "covered", Connected: map[string]int{"host_agent": 1}}, store.NoticeTell)
	if err != nil {
		t.Fatalf("%s threat notice: %v", tag, err)
	}
	set("threatnotice", notice.ID)
	// And a stored website check.
	sc, err := e.st.AddSiteCheck(ctx, store.SiteCheck{URL: "https://" + tag + ".example.com/", Host: tag + ".example.com",
		Report: json.RawMessage(`{"host":"` + tag + `.example.com"}`)}, 0, 0)
	if err != nil {
		t.Fatalf("%s site check: %v", tag, err)
	}
	set("sitecheck", sc.ID)
	// And a code finding imported from a scanner's report.
	rep, err := codefindings.Parse(codefindings.FormatDeepsec, []byte(f.codeDoc()))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.st.ImportCodeFindings(ctx, main.AssetID, rep, "model-"+tag, true); err != nil {
		t.Fatal(err)
	}
	codes, _, err := e.st.ListCodeFindings(ctx, store.CodeFindingFilter{AssetID: main.AssetID})
	if err != nil || len(codes) != 1 {
		t.Fatalf("%s code findings: %v %v", tag, codes, err)
	}
	set("codefinding", codes[0].ID)
	second := ingest("db-"+tag, []model.Identifier{{Scheme: "machine-id", Value: tag + "-m2"}},
		model.Observation{Purl: "pkg:npm/" + tag + "-db-lib@2.0.0", Confidence: model.ConfidenceConfirmed})
	set("asset2", second.AssetID)
	ingest("cache-"+tag, []model.Identifier{{Scheme: "hostname", Value: tag + "-h3"}})
	ingest("merge-"+tag, []model.Identifier{{Scheme: "machine-id", Value: tag + "-m2"}, {Scheme: "hostname", Value: tag + "-h3"}})
	var conflicts struct{ Items []store.Conflict }
	admin.do("GET", "/api/v1/conflicts", nil, &conflicts)
	if len(conflicts.Items) != 1 {
		t.Fatalf("%s conflicts: %+v", tag, conflicts)
	}
	set("conflict", conflicts.Items[0].ID)
	if code := admin.do("POST", "/api/v1/assets/"+f.ids["asset"]+"/relations", map[string]any{"to_asset": second.AssetID, "kind": "depends_on"}, nil); code != 204 {
		t.Fatalf("%s relation: %d", tag, code)
	}
	var comps struct{ Items []map[string]any }
	admin.do("GET", "/api/v1/components?q="+tag+"-private", nil, &comps)
	if len(comps.Items) != 1 {
		t.Fatalf("%s components: %+v", tag, comps.Items)
	}
	set("component", int64(comps.Items[0]["id"].(float64)))

	// A finding, its incident and fix group, as the evaluator would leave them.
	rows, _, err := e.st.ListInventory(ctx, store.InventoryFilter{AssetID: main.AssetID})
	if err != nil {
		t.Fatal(err)
	}
	var invIDs []int64
	var in []store.FindingInput
	for _, r := range rows {
		invIDs = append(invIDs, r.ID)
		if strings.HasPrefix(r.Name, tag) {
			in = append(in, store.FindingInput{Kind: "vulnerability", Key: "CVE-2099-0001", InventoryID: r.ID, AssetID: main.AssetID,
				ComponentID: r.ComponentID, Verification: "confirmed", Severity: "critical", FixedVersion: "1.0.1",
				Sources: []string{"GHSA-sweep-0001"}, Evidence: map[string]any{"feed": "osv:npm"}})
		}
	}
	if _, _, err := e.st.SyncFindings(ctx, []string{"vulnerability"}, invIDs, in); err != nil {
		t.Fatal(err)
	}
	if _, err := e.st.Prioritize(ctx, risk.DefaultPolicy(), time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := e.st.CorrelateIncidents(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := planner.Rebuild(ctx, e.st, time.Now()); err != nil {
		t.Fatal(err)
	}
	fs, _, err := e.st.ListFindings(ctx, store.FindingFilter{Key: "CVE-2099-0001"})
	if err != nil || len(fs) != 1 {
		t.Fatalf("%s findings: %v %v", tag, fs, err)
	}
	set("finding", fs[0].ID)
	// A second check that disagreed with it, and its log entry (purl and
	// inputs name the tenant).
	recordDisagreement(t, e.st, ctx, fs[0].ID)
	incs, _, err := e.st.ListIncidents(ctx, store.IncidentFilter{})
	if err != nil || len(incs) == 0 {
		t.Fatalf("%s incidents: %v", tag, err)
	}
	set("incident", incs[0].ID)
	groups, _, err := e.st.ListFixGroups(ctx, store.FixGroupFilter{})
	if err != nil || len(groups) == 0 {
		t.Fatalf("%s fix groups: %v", tag, err)
	}
	var g struct {
		ID string `json:"id"`
	}
	_ = json.Unmarshal(groups[0], &g)
	set("fixgroup", g.ID)
	if code := admin.do("POST", "/api/v1/findings/"+f.ids["finding"]+"/actions", map[string]any{"action": "comment", "note": "note-" + tag}, nil); code != 200 {
		t.Fatalf("%s comment: %d", tag, code)
	}
	// The loop (0.7): a check, an ignore request from an engineer, and an
	// ignore rule for every asset.
	var chk store.Check
	if code := admin.do("POST", "/api/v1/assets/"+f.ids["asset"]+"/check", nil, &chk); code != 201 {
		t.Fatalf("%s check: %d", tag, code)
	}
	set("check", chk.ID)
	var ireq store.IgnoreRequest
	if code := f.sess["engineer"].do("POST", "/api/v1/ignore-requests", map[string]any{"finding_ids": []int64{f.int("finding")},
		"reason": "mitigated", "note": "request-" + tag, "scope": "asset", "expiry": "date", "until": time.Now().AddDate(0, 0, 30)}, &ireq); code != 201 {
		t.Fatalf("%s ignore request: %d", tag, code)
	}
	set("ignorerequest", ireq.ID)
	// A second finding on the same component, ignored everywhere.
	if code := admin.do("POST", "/api/v1/findings/"+f.ids["finding"]+"/actions", map[string]any{"action": "ignore", "reason": "false_positive",
		"note": "rule-" + tag, "scope": "everywhere", "expiry": "never"}, nil); code != 200 {
		t.Fatalf("%s ignore: %d", tag, code)
	}
	var rules struct{ Items []store.IgnoreRule }
	admin.do("GET", "/api/v1/ignore-rules", nil, &rules)
	if len(rules.Items) != 1 {
		t.Fatalf("%s ignore rules: %+v", tag, rules)
	}
	set("ignorerule", rules.Items[0].ID)
	// VEX: a source, and a document naming the private package, waiting
	// for approval.
	var vsrc store.VEXSource
	if code := admin.do("POST", "/api/v1/vex/sources", map[string]any{"name": "vendor-" + tag}, &vsrc); code != 201 {
		t.Fatalf("%s vex source: %d", tag, code)
	}
	set("vexsource", vsrc.ID)
	var vimp store.VEXImportResult
	if code := admin.do("POST", "/api/v1/vex/import?filename="+tag+".vex.json&source_id="+f.ids["vexsource"], f.vexDoc(), &vimp); code != 201 ||
		vimp.Matched != 1 || vimp.Pending != 1 {
		t.Fatalf("%s vex import: %d %+v", tag, code, vimp)
	}
	set("vexdoc", vimp.Document.ID)

	var team store.Team
	if code := admin.do("POST", "/api/v1/teams", map[string]any{"name": "team-" + tag, "members": []int64{me.User.ID}}, &team); code != 201 {
		t.Fatalf("%s team: %d", tag, code)
	}
	set("team", team.ID)
	var proj store.Project
	if code := admin.do("POST", "/api/v1/projects", map[string]any{"name": "proj-" + tag, "asset_ids": []int64{main.AssetID}}, &proj); code != 201 {
		t.Fatalf("%s project: %d", tag, code)
	}
	set("project", proj.ID)
	// A trust badge over the project, off (its terms not accepted).
	badge, err := e.st.CreateTrustBadge(ctx, store.TrustBadge{Slug: tag + "-trust", ScopeKind: "projects", ProjectIDs: []int64{proj.ID},
		ShowMarketing: true, Listed: true}, me.User.ID)
	if err != nil {
		t.Fatal(err)
	}
	set("trustbadge", badge.ID)
	var grant struct{ Grant store.Grant }
	if code := admin.do("POST", "/api/v1/access-grants", map[string]any{"project_id": proj.ID, "team_id": team.ID, "role": "engineer"}, &grant); code != 201 {
		t.Fatalf("%s grant: %d", tag, code)
	}
	set("grant", grant.Grant.ID)
	var orule store.OwnerRule
	if code := admin.do("POST", "/api/v1/owner-rules", map[string]any{"asset_id": main.AssetID, "layer": "os", "team_id": team.ID}, &orule); code != 201 {
		t.Fatalf("%s owner rule: %d", tag, code)
	}
	set("ownerrule", orule.ID)
	var inv struct {
		Invitation store.Invitation
		Link       string
	}
	if code := admin.do("POST", "/api/v1/invitations", map[string]any{"email": "invitee-" + tag + "@x.io", "project_id": proj.ID, "role": "engineer"}, &inv); code != 201 || inv.Link == "" {
		t.Fatalf("%s invitation: %d", tag, code)
	}
	set("invitation", inv.Invitation.ID)
	f.secret = tag + "-secret-value-7Hq2"
	f.ids["secret"] = strings.ToUpper(tag) + "_TOKEN"
	if code := admin.do("PUT", "/api/v1/secrets/"+f.ids["secret"], map[string]string{"value": f.secret}, nil); code != 204 {
		t.Fatalf("%s secret: %d", tag, code)
	}
	var ch store.Channel
	if code := admin.do("POST", "/api/v1/channels", map[string]any{"kind": "webhook", "name": "chan-" + tag,
		"config": map[string]string{"url": "https://hooks.example/" + tag}, "secret_ref": "secret:" + f.ids["secret"]}, &ch); code != 201 {
		t.Fatalf("%s channel: %d", tag, code)
	}
	set("channel", ch.ID)
	var rt struct{ ID int64 }
	if code := admin.do("POST", "/api/v1/routes", map[string]any{"name": "route-" + tag, "channel_id": ch.ID, "enabled": true}, &rt); code != 201 {
		t.Fatalf("%s route: %d", tag, code)
	}
	set("route", rt.ID)
	var gp struct{ ID int64 }
	if code := admin.do("POST", "/api/v1/gate-policies", map[string]any{"name": "gate-" + tag, "kind": "known_exploited"}, &gp); code != 201 {
		t.Fatalf("%s gate policy: %d", tag, code)
	}
	set("gatepolicy", gp.ID)
	var gx struct{ ID int64 }
	if code := admin.do("POST", "/api/v1/gate-policies/exceptions", map[string]any{"policy_id": gp.ID, "asset_id": f.int("asset"),
		"target_kind": "asset", "reason": "accepted_risk", "note": "exception-" + tag}, &gx); code != 201 {
		t.Fatalf("%s gate exception: %d", tag, code)
	}
	set("gateexception", gx.ID)
	route, incident := rt.ID, f.int("incident")
	if _, err := e.st.EnqueueDelivery(ctx, ch.ID, &route, &incident, "opened", "sweep-"+tag, map[string]string{"title": "delivery-" + tag}); err != nil {
		t.Fatal(err)
	}
	ds, _, err := e.st.ListDeliveries(ctx, store.DeliveryFilter{})
	if err != nil || len(ds) != 1 {
		t.Fatalf("%s deliveries: %v %v", tag, ds, err)
	}
	set("delivery", ds[0].ID)
	// A Jira route limited to the project keeps its own issue (0.10).
	var jch store.Channel
	if code := admin.do("POST", "/api/v1/channels", map[string]any{"kind": "jira", "name": "jira-" + tag,
		"config":     map[string]any{"url": "https://" + tag + ".atlassian.net", "username": "bot@" + tag + ".example", "project": "SEC"},
		"secret_ref": "secret:" + f.ids["secret"]}, &jch); code != 201 {
		t.Fatalf("%s jira channel: %d", tag, code)
	}
	var jrt struct{ ID int64 }
	if code := admin.do("POST", "/api/v1/routes", map[string]any{"name": "jira-route-" + tag, "channel_id": jch.ID, "enabled": true,
		"project_ids": []int64{proj.ID}}, &jrt); code != 201 {
		t.Fatalf("%s jira route: %d", tag, code)
	}
	if _, err := e.st.Pool.Exec(ctx, `INSERT INTO route_issues (route_id, project_id, channel_id, incident_id, issue_key, issue_url)
		VALUES ($1, $2, $3, $4, $5, $6)`, jrt.ID, proj.ID, jch.ID, incident, "ISSUE-"+tag, "https://"+tag+".atlassian.net/browse/ISSUE-"+tag); err != nil {
		t.Fatal(err)
	}
	var integ store.Integration
	if code := admin.do("POST", "/api/v1/integrations", map[string]any{"kind": "git_repository",
		"config": map[string]string{"url": "https://github.com/" + tag + "/repo"}, "secret_ref": "secret:" + f.ids["secret"]}, &integ); code != 201 {
		t.Fatalf("%s integration: %d", tag, code)
	}
	set("integration", integ.ID)
	var run struct {
		JobID int64 `json:"job_id"`
	}
	if code := admin.do("POST", "/api/v1/integrations/"+f.ids["integration"]+"/run", nil, &run); code != 202 {
		t.Fatalf("%s run: %d", tag, code)
	}
	set("job", run.JobID)
	var enr struct {
		Enrollment store.Enrollment
		Code       string `json:"code"`
	}
	if code := admin.do("POST", "/api/v1/enrollments", map[string]any{"label": "enr-" + tag}, &enr); code != 201 {
		t.Fatalf("%s enrollment: %d", tag, code)
	}
	set("enrollment", enr.Enrollment.ID)
	var trust store.CITrust
	if code := admin.do("POST", "/api/v1/ci-trusts", map[string]any{"provider": "github", "repository": "acme/" + tag}, &trust); code != 201 {
		t.Fatalf("%s CI trust: %d", tag, code)
	}
	set("citrust", trust.ID)
	// An AWS connection, active, with an agent install named after the tag.
	awsc, err := e.st.CreateAWSConnection(ctx, []string{"eu-west-1"}, true, me.User.ID)
	if err != nil {
		t.Fatal(err)
	}
	set("awsconnection", awsc.ID)
	f.ids["awsexternal"] = awsc.ExternalID
	if err := e.st.SetAWSRole(ctx, awsc.ID, "arn:aws:iam::222222222222:role/"+tag); err != nil {
		t.Fatal(err)
	}
	if _, err := e.st.ActivateAWSConnection(ctx, awsc.ID, "arn:aws:iam::222222222222:role/"+tag, 12*time.Hour); err != nil {
		t.Fatal(err)
	}
	if _, err := e.st.CreateAWSInstall(ctx, store.AWSAgentInstall{ConnectionID: awsc.ID, Region: "eu-west-1", InstanceID: "i-0123456789abcdef0",
		ComputerName: "ec2-" + tag, Status: "success", Detail: "installed on ec2-" + tag}); err != nil {
		t.Fatal(err)
	}
	var at struct {
		Token  store.Token
		Secret string
	}
	if code := admin.do("POST", "/api/v1/tokens", map[string]any{"name": "admin-token-" + tag, "role": "admin"}, &at); code != 201 {
		t.Fatalf("%s token: %d", tag, code)
	}
	set("token", at.Token.ID)
	f.tokens["admin-token"] = at.Secret
	// An Ask Stackurity conversation of the admin's, with a question naming
	// the tag, and the notice accepted: nobody else may read or delete it.
	conv, err := e.st.CreateAskConversation(ctx, me.User.ID, nil, "claude-sonnet-5-5", "conv-"+tag)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.st.AppendAskMessage(ctx, me.User.ID, conv.ID, store.AskMessage{Role: "user",
		Content: json.RawMessage(`{"role":"user","content":[{"type":"text","text":"question-` + tag + `"}]}`), VisibleText: "question-" + tag}, 0); err != nil {
		t.Fatal(err)
	}
	if err := e.st.AcceptAskNotice(ctx, me.User.ID, api.AskNoticeVersion); err != nil {
		t.Fatal(err)
	}
	set("askconv", conv.ID)
	// A change Ask proposed in it: nobody else may apply, dismiss or undo it.
	prop, err := e.st.CreateAskProposal(ctx, me.User.ID, conv.ID, store.NewAskProposal{QuestionSeq: 1, Tool: "check_again",
		Args: map[string]any{"asset_id": main.AssetID}, Summary: "Ask for a fresh report to check " + tag, Code: "sweep" + tag})
	if err != nil {
		t.Fatal(err)
	}
	set("askprop", prop.ID)
	_, agent, err := e.st.CreateAssetToken(ctx, main.AssetID, "agent-"+tag, me.User.ID)
	if err != nil {
		t.Fatal(err)
	}
	f.tokens["agent"] = agent
	// A monitored-asset limit the workspace is at, and a host it refused:
	// the Usage page names it, so a leak would show the tag.
	u, err := e.st.AssetUsage(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.st.SetAssetLimit(ctx, ws, &u.Monitored); err != nil {
		t.Fatal(err)
	}
	if code, body := bearerBody(e, collector, "POST", "/api/v1/ingest", hostBatch(model.AssetHost, "refused-"+tag, "machine-id")); code != 402 {
		t.Fatalf("%s refused host: %d %s", tag, code, body)
	}
	// A Slack account linked to A's admin, and a pending link for another
	// Slack user of A's.
	slackToken, _, err := e.st.CreateSlackLinkRequest(ctx, ch.ID, "TS"+strings.ToUpper(tag), "slack-team-"+tag, "U"+strings.ToUpper(tag)+"1", "slack-user-"+tag)
	if err != nil {
		t.Fatal(err)
	}
	var link store.SlackLink
	if code := admin.do("POST", "/api/v1/slack/links/confirm", map[string]string{"token": slackToken}, &link); code != 200 {
		t.Fatalf("%s slack link: %d", tag, code)
	}
	set("slacklink", link.ID)
	// A pending Add to Teams code of A's admin.
	teamsCode, err := e.st.CreateTeamsInstallCode(ctx, me.User.ID, nil)
	if err != nil {
		t.Fatal(err)
	}
	set("teamsinstall", teamsCode.ID)
	// A Connect Jira connection (its tokens sealed like A's secrets).
	jiraSite := "cloud-" + tag
	jc, err := e.st.SaveJiraConnection(ctx, e.api.SecretBox, 0, []store.JiraSite{{ID: jiraSite, Name: tag, URL: "https://" + tag + ".atlassian.net"}},
		"read:jira-work", store.JiraTokens{Access: "access-" + tag, Refresh: "refresh-" + tag, ExpiresAt: time.Now().Add(time.Hour)}, 0)
	if err != nil {
		t.Fatal(err)
	}
	set("jiraconn", jc)
	set("jirasite", jiraSite)
	set("jirakey", "SEC")
	if f.ids["slacktoken"], _, err = e.st.CreateSlackLinkRequest(ctx, ch.ID, "TS"+strings.ToUpper(tag), "slack-team-"+tag, "U"+strings.ToUpper(tag)+"2", "slack-user2-"+tag); err != nil {
		t.Fatal(err)
	}
	// An assistant connected to the organisation, with admin rights.
	oc := registerAssistant(t, e)
	f.ids["oauthclient"] = oc.clientID
	f.tokens["assistant"] = oc.connect(t, admin, auth.RoleAdmin, 0)
	var conns struct{ Items []struct{ ID int64 } }
	if code := admin.do("GET", "/api/v1/assistants", nil, &conns); code != 200 || len(conns.Items) != 1 {
		t.Fatalf("%s assistants: %d %+v", tag, code, conns)
	}
	set("assistant", conns.Items[0].ID)
	var view struct{ ID int64 }
	if code := admin.do("POST", "/api/v1/saved-views", map[string]string{"page": "fixes", "name": "P1 " + tag, "query": "priority=P1"}, &view); code != 200 {
		t.Fatalf("%s saved view: %d", tag, code)
	}
	set("savedview", view.ID)
	glc, err := e.st.BindGitLabGroup(ctx, 800000+ws, "gl-"+tag, "GitLab "+tag, me.User.ID, nil)
	if err != nil {
		t.Fatalf("%s gitlab connection: %v", tag, err)
	}
	set("gitlabconn", glc.ID)
	set("gitlabgroup", glc.GroupID)
	gi, err := e.st.BindGitHubInstallation(ctx, store.GitHubInstallation{InstallationID: 900000 + ws, AccountLogin: "gh-" + tag, AccountType: "Organization"}, me.User.ID)
	if err != nil {
		t.Fatalf("%s github installation: %v", tag, err)
	}
	set("githubinstall", gi.InstallationID)
	if eeFixtures != nil {
		eeFixtures(t, e, f)
	}
	for _, fx := range editionFixtures {
		fx(t, e, f)
	}
	return f
}

// authorizeParams is a consent page request for an assistant (any client
// works: clients are global) on the tenant's project.
func (f *tenantFx) authorizeParams(allow bool) map[string]any {
	_, c := pkcePair("sweep")
	p := map[string]any{"response_type": "code", "client_id": f.ids["oauthclient"], "redirect_uri": redirectURI,
		"code_challenge": c, "code_challenge_method": "S256", "project_id": f.int("project"), "role": "viewer", "workspace_id": f.ws,
		"allow_changes": true}
	if !allow {
		delete(p, "project_id")
		delete(p, "role")
	} else {
		p["decision"] = "allow"
	}
	return p
}

// principals are every kind of credential workspace B can hold.
func (f *tenantFx) principals(e *env) map[string]func(method, path string, body []byte) (int, string) {
	out := map[string]func(method, path string, body []byte) (int, string){}
	for role, s := range f.sess {
		s := s
		out["session:"+role] = func(method, path string, body []byte) (int, string) {
			resp := s.req(method, path, strings.NewReader(string(body)), map[string]string{"X-Stackurity-CSRF": "1", "Content-Type": "application/json"})
			defer resp.Body.Close()
			b, _ := io.ReadAll(resp.Body)
			return resp.StatusCode, string(b)
		}
	}
	for name, secret := range f.tokens {
		secret := secret
		out["token:"+name] = func(method, path string, body []byte) (int, string) {
			req, _ := http.NewRequest(method, e.srv.URL+path, strings.NewReader(string(body)))
			req.Header.Set("Authorization", "Bearer "+secret)
			req.Header.Set("Content-Type", "application/json")
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				e.t.Fatal(err)
			}
			defer resp.Body.Close()
			b, _ := io.ReadAll(resp.Body)
			return resp.StatusCode, string(b)
		}
	}
	return out
}

var placeholder = regexp.MustCompile(`\{([a-z0-9-]+)\}`)

func fill(s string, ids map[string]string) string {
	return placeholder.ReplaceAllStringFunc(s, func(m string) string {
		if v, ok := ids[m[1:len(m)-1]]; ok {
			return v
		}
		return m
	})
}

// routePath fills a route pattern's parameters with A's objects (or a
// harmless value for parameters that name no tenant object).
func (r routeRule) routePath(pattern string, a *tenantFx) string {
	p := strings.TrimSuffix(pattern, "/*")
	for param, key := range r.obj {
		v := a.ids[key]
		if v == "" {
			// A fixture this sweep does not make (an edition's object).
			v = "999999999"
		}
		p = strings.ReplaceAll(p, "{"+param+"}", v)
	}
	p = strings.NewReplacer("{platform}", "linux-amd64", "{name}", "osv:npm", "{key}", "CVE-2099-0001", "{id}", "999999999").Replace(p)
	return p + fill(r.query, a.ids)
}

// walkRoutes lists "METHOD pattern" for every route the server serves.
func walkRoutes(t *testing.T, e *env) []string {
	t.Helper()
	routes, ok := e.srv.Config.Handler.(chi.Routes)
	if !ok {
		t.Fatal("the server's handler is not a chi router")
	}
	seen := map[string]bool{}
	err := chi.Walk(routes, func(method, route string, _ http.Handler, _ ...func(http.Handler) http.Handler) error {
		if route == "/*" {
			return nil // the dashboard's static files
		}
		seen[method+" "+route] = true
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for k := range seen {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// TestEveryRouteIsClassified fails when a route is added without an
// isolation rule, or a rule names a route that no longer exists.
func TestEveryRouteIsClassified(t *testing.T) {
	e := newEnv(t)
	served := map[string]bool{}
	var missing []string
	for _, r := range walkRoutes(t, e) {
		served[r] = true
		if _, ok := routeRules[r]; !ok {
			missing = append(missing, r)
		}
	}
	if len(missing) > 0 {
		t.Errorf("routes without an isolation rule in sweep_test.go (classify each, and give object routes the fixture they name):\n  %s",
			strings.Join(missing, "\n  "))
	}
	for r, rule := range routeRules {
		if !served[r] && (rule.edition == "" || rule.edition == api.BuildEdition) {
			t.Errorf("rule for %s, which this build does not serve", r)
		}
	}
	if len(served) < 100 {
		t.Errorf("only %d routes walked; is the walk broken?", len(served))
	}

	// Every route also declares how it treats project access, and the
	// declaration matches the router's (api.ProjectScopeOf): a route the
	// router does not list is for organisation-wide roles only, so a new
	// route is closed to members with project access only until it is
	// classified in both places.
	var unscoped, wrong []string
	for r := range served {
		want, ok := projectScopes[r]
		if !ok {
			unscoped = append(unscoped, r)
			continue
		}
		got := api.ProjectScopeOf(r)
		if want == "public" {
			if c := routeRules[r].class; c != "public" && c != "skip" {
				wrong = append(wrong, r+": public in projectScopes but "+c+" in routeRules")
			}
			got = "public"
		}
		if got != want {
			wrong = append(wrong, fmt.Sprintf("%s: %s in projectScopes, %s in the router", r, want, got))
		}
	}
	sort.Strings(unscoped)
	sort.Strings(wrong)
	if len(unscoped) > 0 {
		t.Errorf("routes without a project scope in projects_test.go:\n  %s", strings.Join(unscoped, "\n  "))
	}
	if len(wrong) > 0 {
		t.Errorf("project scopes that disagree:\n  %s", strings.Join(wrong, "\n  "))
	}
	for r, scope := range projectScopes {
		edition := routeRules[r].edition
		if !served[r] && (edition == "" || edition == api.BuildEdition) {
			t.Errorf("project scope for %s, which this build does not serve", r)
		}
		if scope != "public" && scope != "org" && scope != "account" && scope != "global" && scope != "scoped" && scope != "scoped-write" {
			t.Errorf("%s: unknown project scope %q", r, scope)
		}
	}
}

// normalise drops values that change by themselves (times, ages, counters
// of time) so two snapshots of the same data compare equal.
var volatile = regexp.MustCompile(`"[a-z_]*(_at|_since|_until|_age|_days|_hours|_minutes|generated|now|age|took|last_seen|stale|due|overdue)":("[^"]*"|-?[0-9.e+-]+|true|false|null)`)

var timestamp = regexp.MustCompile(`"\d{4}-\d{2}-\d{2}T[0-9:.]+(Z|[+-]\d{2}:\d{2})"`)

// relativeAge is a time in words ("seen just now", "seen 1 min ago",
// "2 h ago"; why.go and the dashboard), which moves on by itself while a
// slow sweep runs.
var relativeAge = regexp.MustCompile(`\b(just now|\d+ (sec|min|h|hour|d|day)s? ago)\b`)

func normalise(body string) string {
	body = relativeAge.ReplaceAllString(body, "_ago")
	return timestamp.ReplaceAllString(volatile.ReplaceAllString(body, `"$1":_`), `"_"`)
}

// echoes are the values naming A that B itself sent (a search term, a
// secret reference by name); B's answer may repeat them.
var tagged = regexp.MustCompile(`(?i)[a-z0-9_:.-]*alpha[a-z0-9_:.-]*`)

func withoutEchoes(resp string, sent ...string) string {
	for _, s := range sent {
		for _, m := range tagged.FindAllString(s, -1) {
			resp = strings.ReplaceAll(resp, m, "")
		}
	}
	return resp
}

// TestIsolationSweep: for every route, every credential of workspace B
// (each role's session, an admin API token, a collector token and a
// host-bound agent token) tries A's objects. B must never see, count,
// change or delete them, and A's data must be unchanged afterwards.
func TestIsolationSweep(t *testing.T) {
	defer api.SetCallerLimitsOff()()
	e := newEnv(t)
	box, err := secrets.NewBox([]byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	e.api.SecretBox = box
	// AWS connections are set up, so their routes do their work; the fake
	// AWS has no roles, so nothing B sends can verify a role.
	e.api.AWS = awsClient(awsfake.New(t))
	ctx := context.Background()
	if err := e.st.EnsureFeed(tenant.System(ctx), "osv:npm", "vulnerability", time.Hour, 6*time.Hour); err != nil {
		t.Fatal(err)
	}
	if _, err := e.st.UpsertAdvisories(tenant.System(ctx), "osv:npm", []*osv.Vulnerability{
		{ID: "GHSA-sweep-0001", Aliases: []string{"CVE-2099-0001"}, Summary: "Test advisory", Modified: time.Now()},
	}); err != nil {
		t.Fatal(err)
	}

	e.user("admin-alpha@x.io", auth.RoleAdmin)
	betaWS, _, err := e.st.CreateWorkspace(ctx, "Beta Corp", "", "admin-beta@x.io", "", pw)
	if err != nil {
		t.Fatal(err)
	}
	// B first, then a snapshot of B's listings, then A: B's answers must be
	// the same whether or not A has data (nothing of A's is counted).
	b := e.tenant(t, betaWS.ID, "beta", e.login("admin-beta@x.io"))
	routes := walkRoutes(t, e)
	listings := func(f *tenantFx) map[string]string {
		out := map[string]string{}
		for _, r := range routes {
			rule := routeRules[r]
			if rule.class != "list" || !strings.HasPrefix(r, "GET ") {
				continue
			}
			path := rule.routePath(strings.TrimPrefix(r, "GET "), f)
			resp := f.sess["admin"].req("GET", path, nil, nil)
			body, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			out[path] = fmt.Sprintf("%d %s", resp.StatusCode, normalise(string(body)))
		}
		return out
	}
	before := listings(b)
	a := e.tenant(t, tenant.DefaultWorkspace, "alpha", e.login("admin-alpha@x.io"))
	after := listings(b)
	for path, want := range before {
		if got := after[path]; got != want {
			t.Errorf("B's %s changed when A added data:\nbefore %s\nafter  %s", path, want, got)
		}
	}

	snapshot := e.snapshot(t, a)
	principals := b.principals(e)
	sent := 0
	for _, r := range routes {
		rule, ok := routeRules[r]
		if !ok {
			continue // TestEveryRouteIsClassified reports it
		}
		method, pattern, _ := strings.Cut(r, " ")
		if rule.class == "skip" || (rule.class == "public" || rule.class == "account" || rule.class == "global") && method != "GET" && rule.body == nil {
			continue
		}
		path := rule.routePath(pattern, a)
		var body []byte
		if rule.body != nil {
			body, _ = json.Marshal(rule.body(a))
		}
		names := make([]string, 0, len(principals))
		for n := range principals {
			names = append(names, n)
		}
		sort.Strings(names)
		for _, who := range names {
			code, resp := principals[who](method, path, body)
			sent++
			where := fmt.Sprintf("%s %s as B's %s", method, path, who)
			if code >= 500 {
				t.Errorf("%s: %d %s", where, code, resp)
			}
			low := strings.ToLower(withoutEchoes(resp, path, string(body)))
			if strings.Contains(low, "alpha") || strings.Contains(resp, a.secret) {
				t.Errorf("%s leaks A's data: %d %s", where, code, resp)
			}
			switch rule.class {
			case "instance":
				if code != 403 && code != 401 {
					t.Errorf("%s: %d, want 403 for anyone but an instance admin", where, code)
				}
			case "object":
				if code < 300 && !rule.emptyOK {
					t.Errorf("%s: %d %s, want 4xx for another workspace's object", where, code, resp)
				}
				if code < 300 && rule.emptyOK && strings.Contains(resp, `"id"`) && method == "GET" {
					t.Errorf("%s: answered with objects: %s", where, resp)
				}
			}
		}
	}
	if sent < 500 {
		t.Errorf("only %d requests sent", sent)
	}
	if after := e.snapshot(t, a); after != snapshot {
		t.Errorf("A's data changed during B's sweep:\nbefore %s\nafter  %s", snapshot, after)
	}
	// A's pending Slack link was neither used nor previewed into B's
	// workspace: A's admin can still preview it.
	if code := a.sess["admin"].do("POST", "/api/v1/slack/links/preview", map[string]string{"token": a.ids["slacktoken"]}, nil); code != 200 {
		t.Errorf("A's Slack link token after the sweep: %d", code)
	}
	if v, err := e.st.SecretValue(tenant.WithWorkspace(ctx, a.ws), box, a.ids["secret"]); err != nil || v != a.secret {
		t.Errorf("A's secret after the sweep: %q %v", v, err)
	}
	// A's credentials all still work.
	for name, secret := range a.tokens {
		path := "/api/v1/auth/me"
		if name != "admin-token" {
			path = "/api/v1/agent/actions"
		}
		if name == "assistant" {
			if code, _, _ := mcpPost(e, secret, map[string]any{"id": 1, "method": "ping"}); code != 200 {
				t.Errorf("A's assistant after the sweep: %d", code)
			}
			continue
		}
		if code := bearer(e, secret, "GET", path, nil, nil); code >= 400 && code != 403 {
			t.Errorf("A's %s after the sweep: %d", name, code)
		}
	}
}

// codeDoc is a deepsec export with one medium finding in the tenant's
// code.
func (f *tenantFx) codeDoc() string {
	return `[{"title":"[MEDIUM] Open redirect in ` + f.tag + ` sign-in","description":"## Finding\n\nnext is not checked.\n\n## Recommendation\n\nAllow relative paths only.",
		"severity":"MEDIUM","metadata":{"projectId":"` + f.tag + `","filePath":"src/` + f.tag + `/callback.ts","lineNumbers":[3],
		"severity":"MEDIUM","vulnSlug":"open-redirect","confidence":"high","runId":"20261120000000-` + f.tag + `"}}]`
}

// vexDoc is an OpenVEX document saying the tenant's private package is not
// affected by the fixture's vulnerability.
func (f *tenantFx) vexDoc() json.RawMessage {
	return json.RawMessage(`{"@context":"https://openvex.dev/ns/v0.2.0","@id":"urn:sweep:` + f.tag + `","author":"vendor-` + f.tag + `",
		"statements":[{"vulnerability":{"name":"CVE-2099-0001"},"products":[{"@id":"pkg:npm/` + f.tag + `-private-lib@1.0.0"}],
		"status":"not_affected","justification":"vulnerable_code_not_present"}]}`)
}

// recordDisagreement stores a disagreeing second check for each finding, as
// the second check would after re-deriving it differently.
func recordDisagreement(t *testing.T, st *store.Store, ctx context.Context, ids ...int64) {
	t.Helper()
	cands, err := st.SecondCheckCandidates(ctx, 1000, true)
	if err != nil {
		t.Fatal(err)
	}
	want := map[int64]bool{}
	for _, id := range ids {
		want[id] = true
	}
	var res []store.SecondCheckResult
	for _, c := range cands {
		if want[c.FindingID] {
			res = append(res, store.SecondCheckResult{FindingID: c.FindingID, AssetID: c.AssetID, Basis: c.Basis,
				Result: store.SecondCheckDisagreed, Reason: "affected: the matcher says affected, the second check finds not affected",
				Differences: []store.SecondCheckDifference{{Field: "affected", Matcher: "affected", Independent: "not affected"}},
				Kind:        c.Kind, Key: c.Key, Purl: c.Purl, Version: c.Version, Inputs: map[string]any{"observed": map[string]any{"purl": c.Purl}}})
		}
	}
	if len(res) != len(ids) {
		t.Fatalf("second check fixtures: %d of %d findings found", len(res), len(ids))
	}
	if _, err := st.RecordSecondChecks(ctx, res); err != nil {
		t.Fatal(err)
	}
}

// snapshot reads, as A's admin, everything B's requests could have changed.
func (e *env) snapshot(t *testing.T, a *tenantFx) string {
	t.Helper()
	var b strings.Builder
	for _, p := range append([]string{
		"/api/v1/assets/{asset}", "/api/v1/assets/{asset2}", "/api/v1/assets/{asset}/relations", "/api/v1/assets/{asset}/inventory",
		"/api/v1/findings/{finding}", "/api/v1/findings/{finding}/events", "/api/v1/assets/{asset}/leaks?status=all", "/api/v1/assets/{asset}/config-findings?status=all", "/api/v1/assets/{asset}/code-findings?status=all", "/api/v1/incidents/{incident}", "/api/v1/fix-groups/{fixgroup}",
		"/api/v1/teams", "/api/v1/channels", "/api/v1/routes", "/api/v1/deliveries", "/api/v1/integrations", "/api/v1/enrollments", "/api/v1/ci-trusts",
		"/api/v1/teams", "/api/v1/channels", "/api/v1/routes", "/api/v1/deliveries", "/api/v1/integrations", "/api/v1/enrollments",
		"/api/v1/aws/connections", "/api/v1/aws/connections/{awsconnection}", "/api/v1/aws/connections/{awsconnection}/installs",
		"/api/v1/users", "/api/v1/secrets", "/api/v1/tokens", "/api/v1/conflicts", "/api/v1/risk-policy", "/api/v1/collections/{collection}/result",
		"/api/v1/remediation/policies", "/api/v1/remediation/plans", "/api/v1/workspaces",
		"/api/v1/checks?asset_id={asset}", "/api/v1/checks/{check}", "/api/v1/ignore-rules?status=all", "/api/v1/ignore-requests?status=all",
		"/api/v1/second-checks", "/api/v1/vex/documents", "/api/v1/vex/sources", "/api/v1/vex/documents/{vexdoc}/statements",
		"/api/v1/projects/{project}", "/api/v1/access-grants", "/api/v1/assets?project_id={project}",
		"/api/v1/invitations", "/api/v1/onboarding", "/api/v1/usage", "/api/v1/slack/links", "/api/v1/saved-views", "/api/v1/integrations/jira/connections",
		"/api/v1/ask/conversations", "/api/v1/ask/conversations/{askconv}", "/api/v1/ask/usage/calls",
	}, editionSnapshotPaths...) {
		resp := a.sess["admin"].req("GET", fill(p, a.ids), nil, nil)
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		fmt.Fprintf(&b, "%s %d %s\n", p, resp.StatusCode, normalise(string(body)))
	}
	b.WriteString(slackRows(t, e.st, a.ws))
	return b.String()
}

// slackRows lists a workspace's Slack links and link requests as stored,
// for snapshots: the API shows each person only their own.
func slackRows(t *testing.T, st *store.Store, ws int64) string {
	t.Helper()
	var out string
	err := st.Pool.QueryRow(tenant.System(context.Background()), `SELECT
		COALESCE((SELECT string_agg(concat_ws(':', id, team_id, slack_user_id, user_id), ',' ORDER BY id) FROM slack_links WHERE workspace_id = $1), '') || ' | ' ||
		COALESCE((SELECT string_agg(concat_ws(':', id, slack_user_id, used_at IS NOT NULL, used_by), ',' ORDER BY id) FROM slack_link_requests WHERE workspace_id = $1), '')`,
		ws).Scan(&out)
	if err != nil {
		t.Fatal(err)
	}
	return "slack " + out + "\n"
}
