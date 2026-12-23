package confcheck

import (
	"fmt"
	"strings"
	"testing"
)

// The gemini-cli pattern of December 2026: a workflow_run job reads the
// triggering run's repository and SHA from its artifact and checks them out.
const chainedE2E = `name: "Testing: E2E (Chained)"
on:
  workflow_run:
    workflows: ["Trigger E2E"]
    types: [completed]
jobs:
  parse_run_context:
    runs-on: ubuntu-latest
    outputs:
      sha: ${{ steps.ctx.outputs.sha }}
      repository: ${{ steps.ctx.outputs.repository }}
    steps:
      - uses: actions/download-artifact@v4
        with:
          name: run-context
          run-id: ${{ github.event.workflow_run.id }}
          github-token: ${{ secrets.GITHUB_TOKEN }}
      - id: ctx
        run: cat context.txt >> "$GITHUB_OUTPUT"
  e2e:
    needs: parse_run_context
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          ref: '${{ needs.parse_run_context.outputs.sha }}'
          repository: '${{ needs.parse_run_context.outputs.repository }}'
          persist-credentials: false
      - run: npm ci && npm run test:evals
        env:
          GEMINI_API_KEY: ${{ secrets.GEMINI_API_KEY }}
`

func TestWorkflowRunCheckout(t *testing.T) {
	found, err := WorkflowFindings(".github/workflows/chained_e2e.yml", []byte(chainedE2E))
	if err != nil {
		t.Fatal(err)
	}
	wr := byRule(found)[RuleWorkflowRunCheckout]
	if len(wr) != 1 || wr[0].Severity != "high" || wr[0].Line != 26 || wr[0].Subject != "job e2e" ||
		!strings.Contains(wr[0].Why, "artifacts") || !strings.Contains(wr[0].Why, "workflow_run") {
		t.Fatalf("%+v", wr)
	}

	// The Genesis pattern: head repository and SHA straight from the event.
	direct := `on:
  workflow_run:
    workflows: [Gate]
    types: [completed]
jobs:
  plugin:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          repository: ${{ github.event.workflow_run.head_repository.full_name }}
          ref: ${{ github.event.workflow_run.head_sha }}
      - run: pip install .
  manual:
    runs-on: ubuntu-latest
    steps:
      - run: git fetch origin ${{ github.event.workflow_run.head_sha }} && git checkout FETCH_HEAD && make
`
	found, _ = WorkflowFindings("w.yml", []byte(direct))
	wr = byRule(found)[RuleWorkflowRunCheckout]
	if len(wr) != 2 || wr[0].Line != 12 || wr[0].Subject != "job plugin" || wr[1].Subject != "job manual" {
		t.Fatalf("direct: %+v", wr)
	}

	// A job that keeps fork pull requests out is not reported; the other is.
	guarded := strings.Replace(direct, "  plugin:\n", "  plugin:\n    if: github.event.workflow_run.head_repository.full_name == github.repository\n", 1)
	guarded = strings.Replace(guarded, "  manual:\n", "  manual:\n    if: github.event.workflow_run.event != 'pull_request'\n", 1)
	found, _ = WorkflowFindings("w.yml", []byte(strings.Replace(guarded, "    if: github.event.workflow_run.event != 'pull_request'\n", "", 1)))
	if wr = byRule(found)[RuleWorkflowRunCheckout]; len(wr) != 1 || wr[0].Subject != "job manual" {
		t.Fatalf("one guard: %+v", wr)
	}

	quiet := map[string]string{
		"guarded": guarded,
		// The safe pattern: no checkout of the triggering run's code.
		"results only": `on:
  workflow_run:
    workflows: [CI]
    types: [completed]
jobs:
  comment:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: echo done
`,
		// An output used as a ref without reading the triggering run's
		// artifacts is not the pull request's choice.
		"output, no artifact": strings.Replace(chainedE2E, "run-id: ${{ github.event.workflow_run.id }}", "path: dist", 1),
		// Only the branch name, checked out in this repository.
		"head branch only": `on:
  workflow_run:
    workflows: [CI]
jobs:
  deploy:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          ref: ${{ github.event.workflow_run.head_branch }}
`,
		// The same checkout under pull_request runs without secrets.
		"pull_request": strings.Replace(direct, "  workflow_run:\n    workflows: [Gate]\n    types: [completed]\n", "  pull_request:\n", 1),
	}
	for name, wf := range quiet {
		found, err := WorkflowFindings("w.yml", []byte(wf))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if got := byRule(found)[RuleWorkflowRunCheckout]; len(got) != 0 {
			t.Errorf("%s: %+v", name, got)
		}
	}
}

// A workflow_run workflow that follows only workflows that never run on
// pull requests checks out code pushed to this repository; one that
// follows a pull request workflow, or one that is not found, is reported.
func TestWorkflowRunUpstream(t *testing.T) {
	follower := strings.Replace(chainedE2E, `["Trigger E2E"]`, `["Trigger E2E", "Nightly"]`, 1)
	for _, tc := range []struct {
		name     string
		trigger  string // the "Trigger E2E" workflow's triggers
		nightly  bool   // whether the "Nightly" workflow exists
		reported bool
	}{
		{"push only", "[push]", true, false},
		{"pull request", "[push, pull_request]", true, true},
		{"pull_request_target", "[pull_request_target]", true, true},
		{"upstream not found", "[push]", false, true},
	} {
		files := map[string]string{
			".github/workflows/chained_e2e.yml": follower,
			".github/workflows/trigger.yml": "name: Trigger E2E\non: " + tc.trigger +
				"\njobs:\n  t:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo ok\n",
		}
		if tc.nightly {
			files[".github/workflows/nightly.yml"] = "name: Nightly\non:\n  schedule:\n    - cron: '0 3 * * *'\n" +
				"jobs:\n  n:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo ok\n"
		}
		dir := t.TempDir()
		writeTree(t, dir, files)
		found, problems := Workflows(dir)
		got := byRule(found)[RuleWorkflowRunCheckout]
		if (len(got) == 1) != tc.reported || len(got) > 1 || len(problems) != 0 {
			t.Errorf("%s: %+v %v", tc.name, got, problems)
		}
		if tc.reported && got[0].Path != ".github/workflows/chained_e2e.yml" {
			t.Errorf("%s: path %q", tc.name, got[0].Path)
		}
	}
}

// The head a pull request started is passed down a chain of workflow_run
// workflows, and pull request reviews run for forks too: a follower of
// either is reported (follow-up to #801).
func TestWorkflowRunUpstreamChainAndReviews(t *testing.T) {
	const middle = "name: Trigger E2E\non:\n  workflow_run:\n    workflows: [%s]\n    types: [completed]\n" +
		"jobs:\n  t:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo ok\n"
	ci := func(trigger string) string {
		return "name: CI\non: " + trigger + "\njobs:\n  c:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo ok\n"
	}
	for _, tc := range []struct {
		name     string
		files    map[string]string
		reported bool
	}{
		{"chain from pull_request", map[string]string{
			".github/workflows/trigger.yml": fmt.Sprintf(middle, `"CI"`),
			".github/workflows/ci.yml":      ci("[pull_request]"),
		}, true},
		{"chain from push only", map[string]string{
			".github/workflows/trigger.yml": fmt.Sprintf(middle, `"CI"`),
			".github/workflows/ci.yml":      ci("[push]"),
		}, false},
		{"chain from a workflow not found", map[string]string{
			".github/workflows/trigger.yml": fmt.Sprintf(middle, `"Elsewhere"`),
		}, true},
		{"chain that loops", map[string]string{
			".github/workflows/trigger.yml": fmt.Sprintf(middle, `"Loop"`),
			".github/workflows/loop.yml": "name: Loop\non:\n  workflow_run:\n    workflows: [\"Trigger E2E\"]\n" +
				"jobs:\n  l:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo ok\n",
		}, false},
		{"pull_request_review", map[string]string{
			".github/workflows/trigger.yml": strings.Replace(ci("[pull_request_review]"), "name: CI", "name: Trigger E2E", 1),
		}, true},
		{"pull_request_review_comment", map[string]string{
			".github/workflows/trigger.yml": strings.Replace(ci("[pull_request_review_comment]"), "name: CI", "name: Trigger E2E", 1),
		}, true},
	} {
		tc.files[".github/workflows/chained_e2e.yml"] = chainedE2E
		dir := t.TempDir()
		writeTree(t, dir, tc.files)
		found, problems := Workflows(dir)
		got := byRule(found)[RuleWorkflowRunCheckout]
		if (len(got) == 1) != tc.reported || len(got) > 1 || len(problems) != 0 {
			t.Errorf("%s: %+v %v", tc.name, got, problems)
		}
	}
}
