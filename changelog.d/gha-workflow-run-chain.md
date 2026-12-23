### Fixed

- **`gha-workflow-run-checkout` follows chains of `workflow_run` workflows and pull request reviews.** A `workflow_run` job that checks out the triggering run's code was not reported when the workflow it follows is itself a `workflow_run` workflow started by a pull request, or runs on `pull_request_review` or `pull_request_review_comment`. In both cases the run's head is a fork's pull request, so anyone who opens one could run code with the repository's secrets. Both are now reported.
