// Where the integration pages link to and what an edit of a plugin
// integration sends (#811): a source in the Integrations hub opens that
// integration's settings on Sources, a plugin card opens Add plugin with the
// plugin chosen, and Edit sends PATCH /integrations/{id} with what changed.

/** The parts of an Integration these helpers read. */
export interface EditableSource {
  id: number;
  kind: string;
  name: string;
  config: { plugin?: string; config?: Record<string, unknown>; image_scans?: number } & Record<string, unknown>;
  secret_ref: string;
  schedule_minutes: number;
}

/** The name, schedule and secret reference fields as typed. */
export interface CommonFieldsValue {
  name: string;
  schedule: string;
  secret_ref: string;
}

export type SourcesCreating = "git_repository" | "container" | "plugin" | null;

export function sourceLink(id: number): string {
  return `/integrations/sources?id=${id}`;
}

export function pluginStartLink(plugin: string): string {
  return `/integrations/sources?${new URLSearchParams({ add: "plugin", plugin })}`;
}

/** What the Sources page opens from ?add=…&plugin=… or ?id=…. Only administrators add. */
export function sourcesStart(params: URLSearchParams, admin: boolean): { creating: SourcesCreating; plugin: string; show: number | null } {
  const id = Number(params.get("id"));
  const show = params.get("id") && Number.isInteger(id) && id > 0 ? id : null;
  if (!admin) return { creating: null, plugin: "", show };
  const add = params.get("add");
  const creating: SourcesCreating = add === "container" ? "container" : add === "git" ? "git_repository" : add === "plugin" ? "plugin" : null;
  return { creating, plugin: creating === "plugin" ? params.get("plugin") ?? "" : "", show };
}

/** A plugin integration's settings can be changed in place; others are shown. */
export function editablePlugin(i: EditableSource): boolean {
  return i.kind === "plugin" && typeof i.config?.plugin === "string" && i.config.plugin !== "";
}

const sameJSON = (a: unknown, b: unknown) => JSON.stringify(a ?? {}) === JSON.stringify(b ?? {});

/**
 * The PATCH body for an edited plugin integration: only the fields that
 * changed. The plugin itself is never changed (delete and add for another).
 */
export function pluginEditBody(cur: EditableSource, v: CommonFieldsValue, config: Record<string, unknown>, imageScans?: number): Record<string, unknown> {
  const body: Record<string, unknown> = {};
  const name = v.name.trim();
  if (name && name !== cur.name) body.name = name;
  const mins = Number(v.schedule);
  if (mins !== cur.schedule_minutes) body.schedule_minutes = mins;
  const ref = v.secret_ref.trim();
  if (ref !== (cur.secret_ref ?? "")) body.secret_ref = ref;
  const scansChanged = imageScans !== undefined && imageScans !== cur.config.image_scans;
  if (!sameJSON(config, cur.config.config) || scansChanged) {
    const wrapper: Record<string, unknown> = { ...cur.config, config };
    if (imageScans !== undefined) wrapper.image_scans = imageScans;
    body.config = wrapper;
  }
  return body;
}
