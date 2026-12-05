### Fixed

- **Connecting a GitLab group again brings back its deleted project integrations.** After the integrations of a connected group's projects were deleted under **Integrations → Sources** (for example to connect with another GitLab user), connecting the same group again showed it as connected but left those projects out of **Active integrations** and stopped scanning them. Connecting again now picks up every project in the group, with its existing asset and history; the daily sync still leaves out a project whose integration was deleted until then. (#691)
