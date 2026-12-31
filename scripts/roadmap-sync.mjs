#!/usr/bin/env node
// Safe, opt-in GitHub issue and Project v2 board sync for the public roadmap.
//
// Commands:
//   check [--online]  Validate roadmap.json, the generated Markdown, and
//                     optionally report read-only drift against GitHub.
//   plan              Show the GitHub changes that apply would make.
//   apply             Execute the plan (requires --provision for new issues,
//                     --accept-release-status for release-state transitions).
//
// Nothing is written unless the command is `apply`. The script only uses the
// GitHub CLI (`gh`) and Node.js built-ins.

import { spawnSync } from "node:child_process";
import { existsSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { parseArgs } from "node:util";

export const STATUSES = Object.freeze([
  "Under consideration",
  "Researching",
  "Planned",
  "In development",
  "Testing",
  "Release candidate",
  "Released",
  "Deferred",
]);

export const RELEASE_STATUSES = Object.freeze(["Release candidate", "Released"]);

const RELEASE_STATUS_SET = new Set(RELEASE_STATUSES);
const DEFAULT_SOURCE = "roadmap.json";
const ID_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$/;
const REPO_PATTERN = /^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/;
const MARKER_PREFIX = "<!-- roadmap-sync:item:";
const MARKER_PATTERN = /<!-- roadmap-sync:item:([A-Za-z0-9][A-Za-z0-9._-]{0,99}) -->/;
export const PROJECT_STATUS_FIELD = "Status";
const PROJECT_ITEM_LIMIT = 1000;
const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");

export class UsageError extends Error {
  constructor(message) {
    super(message);
    this.name = "UsageError";
  }
}

export class GhError extends Error {
  constructor(message, details = {}) {
    super(message);
    this.name = "GhError";
    Object.assign(this, details);
  }
}

function isPlainObject(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

export function parseProjectUrl(value) {
  if (typeof value !== "string") return null;
  const match = /^https:\/\/github\.com\/(orgs|users)\/([A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?)\/projects\/([1-9][0-9]*)\/?$/.exec(
    value.trim(),
  );
  if (!match) return null;
  return {
    kind: match[1] === "orgs" ? "org" : "user",
    owner: match[2],
    number: Number(match[3]),
  };
}

export function itemMarker(id) {
  return `${MARKER_PREFIX}${id} -->`;
}

export function findMarkerItemId(body) {
  if (typeof body !== "string") return null;
  const match = MARKER_PATTERN.exec(body);
  return match ? match[1] : null;
}

export function buildIssueBody(item) {
  const parts = [];
  if (item.description.trim()) parts.push(item.description.trim());
  if (typeof item.details === "string" && item.details.trim()) {
    parts.push(`### Details\n\n${item.details.trim()}`);
  }
  parts.push(
    "---\n\n_Status and release state are tracked on the public roadmap. Closing this issue does not mark the work as released._",
  );
  parts.push(itemMarker(item.id));
  return `${parts.join("\n\n")}\n`;
}

export function validateRoadmap(data) {
  const errors = [];
  if (!isPlainObject(data)) return ["roadmap.json: root must be an object"];

  if (data.projectUrl !== undefined) {
    if (typeof data.projectUrl !== "string" || !parseProjectUrl(data.projectUrl)) {
      errors.push(
        "projectUrl: must be a GitHub project URL like https://github.com/orgs/<owner>/projects/<number> or https://github.com/users/<owner>/projects/<number>",
      );
    }
  }

  if (!Array.isArray(data.milestones)) {
    errors.push("milestones: must be an array");
    return errors;
  }

  const milestoneIds = new Set();
  const itemIds = new Set();

  data.milestones.forEach((milestone, milestoneIndex) => {
    const milestonePath = `milestones[${milestoneIndex}]`;
    if (!isPlainObject(milestone)) {
      errors.push(`${milestonePath}: must be an object`);
      return;
    }
    if (typeof milestone.id !== "string" || !ID_PATTERN.test(milestone.id)) {
      errors.push(
        `${milestonePath}.id: must be a non-empty string of letters, digits, dots, underscores, or hyphens (max 100 characters)`,
      );
    } else if (milestoneIds.has(milestone.id)) {
      errors.push(`${milestonePath}.id: duplicate milestone id "${milestone.id}"`);
    } else {
      milestoneIds.add(milestone.id);
    }
    if (typeof milestone.title !== "string" || !milestone.title.trim()) {
      errors.push(`${milestonePath}.title: must be a non-empty string`);
    }
    if (typeof milestone.description !== "string") {
      errors.push(`${milestonePath}.description: must be a string`);
    }
    if (!Array.isArray(milestone.items)) {
      errors.push(`${milestonePath}.items: must be an array`);
      return;
    }

    milestone.items.forEach((item, itemIndex) => {
      const itemPath = `${milestonePath}.items[${itemIndex}]`;
      if (!isPlainObject(item)) {
        errors.push(`${itemPath}: must be an object`);
        return;
      }
      if (typeof item.id !== "string" || !ID_PATTERN.test(item.id)) {
        errors.push(
          `${itemPath}.id: must be a non-empty string of letters, digits, dots, underscores, or hyphens (max 100 characters)`,
        );
      } else if (itemIds.has(item.id)) {
        errors.push(`${itemPath}.id: duplicate item id "${item.id}"`);
      } else {
        itemIds.add(item.id);
      }
      if (typeof item.title !== "string" || !item.title.trim()) {
        errors.push(`${itemPath}.title: must be a non-empty string`);
      }
      if (typeof item.description !== "string") {
        errors.push(`${itemPath}.description: must be a string`);
      }
      if (typeof item.category !== "string" || !item.category.trim()) {
        errors.push(`${itemPath}.category: must be a non-empty string`);
      }
      if (!STATUSES.includes(item.status)) {
        errors.push(`${itemPath}.status: must be one of ${STATUSES.map((status) => `"${status}"`).join(", ")}`);
      }
      if (
        item.issue !== undefined &&
        (!Number.isInteger(item.issue) || item.issue <= 0)
      ) {
        errors.push(`${itemPath}.issue: must be a positive integer when present`);
      }
      if (
        item.version !== undefined &&
        (typeof item.version !== "string" || !item.version.trim())
      ) {
        errors.push(`${itemPath}.version: must be a non-empty string when present`);
      }
      if (item.details !== undefined && typeof item.details !== "string") {
        errors.push(`${itemPath}.details: must be a string when present`);
      }
    });
  });

  return errors;
}

export function isProjectScopeError(text) {
  if (typeof text !== "string") return false;
  return (
    /INSUFFICIENT_SCOPES/.test(text) ||
    (/missing required scopes?/i.test(text) && /project/i.test(text)) ||
    /needs? the ["']?project["']? scope/i.test(text) ||
    /missing ["']?project["']? scope/i.test(text) ||
    /additional authorization.*project/i.test(text)
  );
}

export function createGh({ env = process.env } = {}) {
  const fixtureScript = env.ROADMAP_SYNC_GH_SCRIPT;
  const command = fixtureScript ? process.execPath : "gh";
  const prefix = fixtureScript ? [fixtureScript] : [];

  const run = (args, { allowFailure = false } = {}) => {
    const result = spawnSync(command, [...prefix, ...args], {
      encoding: "utf8",
      env,
      maxBuffer: 64 * 1024 * 1024,
    });
    if (result.error) {
      throw new GhError(`Unable to run gh (${command}): ${result.error.message}`);
    }
    const stdout = result.stdout ?? "";
    const stderr = result.stderr ?? "";
    if (result.status !== 0 && !allowFailure) {
      const detail = (stderr || stdout).trim() || `exit status ${result.status}`;
      throw new GhError(
        `gh ${args.slice(0, 4).join(" ")} failed: ${detail}`,
        { status: result.status, stdout, stderr },
      );
    }
    return { status: result.status, stdout, stderr };
  };

  const json = (args) => {
    const { stdout } = run(args);
    try {
      return JSON.parse(stdout);
    } catch {
      throw new GhError(
        `gh ${args.slice(0, 2).join(" ")} returned invalid JSON: ${stdout.slice(0, 200)}`,
      );
    }
  };

  return { run, json };
}

function errorText(error) {
  return [error?.message, error?.stderr, error?.stdout].filter(Boolean).join("\n");
}

export function projectScopeMessage(projectUrl) {
  return `GitHub CLI token is missing the "project" scope required to sync ${projectUrl}. Run "gh auth refresh -s project" locally, or configure the CI secret token with Projects read/write access. Use --skip-project to sync issues only.`;
}

export function loadProject(gh, projectRef, projectUrl) {
  let view;
  try {
    view = gh.json([
      "project",
      "view",
      String(projectRef.number),
      "--owner",
      projectRef.owner,
      "--format",
      "json",
    ]);
  } catch (error) {
    if (isProjectScopeError(errorText(error))) {
      throw new GhError(projectScopeMessage(projectUrl), { code: "PROJECT_SCOPE" });
    }
    throw error;
  }
  if (!view || typeof view.id !== "string") {
    throw new GhError("gh project view did not return a project id");
  }

  const fieldsResponse = gh.json([
    "project",
    "field-list",
    String(projectRef.number),
    "--owner",
    projectRef.owner,
    "--limit",
    "100",
    "--format",
    "json",
  ]);
  const fields = Array.isArray(fieldsResponse)
    ? fieldsResponse
    : fieldsResponse?.fields ?? [];
  const statusField = fields.find((field) => field?.name === PROJECT_STATUS_FIELD);
  if (!statusField || typeof statusField.id !== "string") {
    throw new GhError(
      `Project has no single-select "${PROJECT_STATUS_FIELD}" field; create it before syncing.`,
    );
  }
  const statusOptions = new Map();
  for (const option of statusField.options ?? []) {
    if (option?.name && option?.id) statusOptions.set(option.name, option.id);
  }

  const itemsResponse = gh.json([
    "project",
    "item-list",
    String(projectRef.number),
    "--owner",
    projectRef.owner,
    "--limit",
    String(PROJECT_ITEM_LIMIT),
    "--format",
    "json",
  ]);
  const items = Array.isArray(itemsResponse)
    ? itemsResponse
    : itemsResponse?.items ?? [];

  return {
    id: view.id,
    title: view.title ?? null,
    owner: projectRef.owner,
    ownerKind: projectRef.kind,
    number: projectRef.number,
    statusFieldId: statusField.id,
    statusOptions,
    items,
    itemsTruncated: items.length >= PROJECT_ITEM_LIMIT,
  };
}

export function projectItemForIssue(project, repo, issueNumber) {
  const repoLower = repo.toLowerCase();
  return (
    project.items.find((projectItem) => {
      const content = projectItem?.content;
      if (!content || Number(content.number) !== issueNumber) return false;
      const url = typeof content.url === "string" ? content.url.toLowerCase() : "";
      if (url && !url.includes(`/${repoLower}/issues/${issueNumber}`)) return false;
      if (content.repository) {
        return String(content.repository).toLowerCase() === repoLower;
      }
      return Boolean(url);
    }) ?? null
  );
}

export function projectItemStatus(projectItem) {
  if (!projectItem) return null;
  if (typeof projectItem.status === "string") return projectItem.status;
  const fieldValues = projectItem.fieldValues;
  const values = Array.isArray(fieldValues)
    ? fieldValues
    : Array.isArray(fieldValues?.nodes)
      ? fieldValues.nodes
      : [];
  for (const fieldValue of values) {
    const fieldName =
      fieldValue?.field?.name ?? fieldValue?.fieldName ?? null;
    if (fieldName !== PROJECT_STATUS_FIELD) continue;
    const value =
      fieldValue?.name ??
      fieldValue?.value ??
      fieldValue?.text ??
      fieldValue?.singleSelectValue ??
      null;
    if (typeof value === "string") return value;
  }
  return null;
}

function normalizeState(state) {
  if (typeof state !== "string") return null;
  return state.toUpperCase();
}

function listRepoIssues(gh, repo) {
  const response = gh.json([
    "api",
    "--paginate",
    "--slurp",
    `repos/${repo}/issues?state=all&per_page=100`,
  ]);
  const list = Array.isArray(response) ? response.flat(1) : [];
  return list
    .filter((issue) => issue && !issue.pull_request)
    .map((issue) => ({
      number: issue.number,
      title: issue.title ?? "",
      body: issue.body ?? "",
      state: normalizeState(issue.state),
      url: issue.html_url ?? issue.url ?? null,
    }));
}

function viewIssue(gh, repo, issueNumber) {
  const issue = gh.json([
    "issue",
    "view",
    String(issueNumber),
    "--repo",
    repo,
    "--json",
    "number,state,title,url,body",
  ]);
  return {
    number: issue.number,
    title: issue.title ?? "",
    body: issue.body ?? "",
    state: normalizeState(issue.state),
    url: issue.url ?? null,
  };
}

function resolveRepo({ repoOption, env, gh }) {
  const candidate = repoOption ?? env.GITHUB_REPOSITORY;
  if (candidate !== undefined && candidate !== null && String(candidate).trim()) {
    const value = String(candidate).trim();
    if (!REPO_PATTERN.test(value)) {
      throw new UsageError(`--repo must be in owner/name form, got "${value}"`);
    }
    return value;
  }
  const { stdout } = gh.run([
    "repo",
    "view",
    "--json",
    "nameWithOwner",
    "-q",
    ".nameWithOwner",
  ]);
  const value = stdout.trim();
  if (!REPO_PATTERN.test(value)) {
    throw new UsageError(
      "Could not determine the GitHub repository; pass --repo owner/name or set GITHUB_REPOSITORY.",
    );
  }
  return value;
}

export function buildPlan({
  data,
  gh,
  repo,
  projectUrl,
  provision = false,
  skipProject = false,
}) {
  const plan = {
    repo,
    project: {
      configured: Boolean(projectUrl),
      enabled: false,
      skipped: false,
      reason: null,
      id: null,
      title: null,
      number: null,
      owner: null,
      itemsTruncated: false,
    },
    items: [],
    warnings: [],
    errors: [],
  };

  let project = null;
  if (projectUrl) {
    if (skipProject) {
      plan.project.skipped = true;
      plan.project.reason = "disabled with --skip-project";
    } else {
      const ref = parseProjectUrl(projectUrl);
      if (!ref) throw new UsageError("projectUrl is not a valid GitHub project URL");
      project = loadProject(gh, ref, projectUrl);
      plan.project.enabled = true;
      plan.project.id = project.id;
      plan.project.title = project.title;
      plan.project.number = project.number;
      plan.project.owner = project.owner;
      plan.project.itemsTruncated = project.itemsTruncated;

      if (project.itemsTruncated) {
        plan.warnings.push(
          `Project item list reached the ${PROJECT_ITEM_LIMIT}-item limit; items beyond it may not be recognised.`,
        );
      }
      const usedStatuses = new Set(
        data.milestones.flatMap((milestone) => milestone.items.map((item) => item.status)),
      );
      const missingOptions = [...usedStatuses].filter(
        (status) => !project.statusOptions.has(status),
      );
      if (missingOptions.length) {
        throw new GhError(
          `Project "${PROJECT_STATUS_FIELD}" field is missing options: ${missingOptions.map((status) => `"${status}"`).join(", ")}. Add them to the project before syncing.`,
        );
      }
    }
  }

  const flatItems = data.milestones.flatMap((milestone) =>
    milestone.items.map((item) => ({ milestone, item })),
  );

  let markedIssues = new Map();
  const duplicateMarkers = new Map();
  if (flatItems.some(({ item }) => item.issue === undefined)) {
    const issues = listRepoIssues(gh, repo);
    for (const issue of issues) {
      const markerId = findMarkerItemId(issue.body);
      if (!markerId) continue;
      if (markedIssues.has(markerId)) {
        const existing = duplicateMarkers.get(markerId) ?? [markedIssues.get(markerId).number];
        existing.push(issue.number);
        duplicateMarkers.set(markerId, existing);
      } else {
        markedIssues.set(markerId, issue);
      }
    }
    const knownIds = new Set(flatItems.map(({ item }) => item.id));
    for (const [markerId, issue] of markedIssues) {
      if (!knownIds.has(markerId)) {
        plan.warnings.push(
          `Issue #${issue.number} carries a roadmap marker for unknown item "${markerId}"; it is left untouched.`,
        );
      }
    }
  }

  for (const { milestone, item } of flatItems) {
    const entry = {
      id: item.id,
      title: item.title,
      milestoneId: milestone.id,
      targetStatus: item.status,
      issueNumber: null,
      issueUrl: null,
      issueState: null,
      projectItemId: null,
      currentStatus: null,
      linkedByMarker: false,
      willCreate: false,
      recordIssueNumber: null,
      actions: [],
      warnings: [],
      errors: [],
    };

    let issue = null;
    if (item.issue !== undefined) {
      try {
        issue = viewIssue(gh, repo, item.issue);
      } catch (error) {
        entry.errors.push(
          `linked issue #${item.issue} could not be read: ${errorText(error).trim()}`,
        );
      }
    } else if (duplicateMarkers.has(item.id)) {
      entry.errors.push(
        `multiple issues (${duplicateMarkers.get(item.id).map((number) => `#${number}`).join(", ")}) carry the roadmap marker for this item`,
      );
    } else if (markedIssues.has(item.id)) {
      issue = markedIssues.get(item.id);
      entry.linkedByMarker = true;
      entry.recordIssueNumber = issue.number;
    } else if (provision) {
      entry.willCreate = true;
      entry.actions.push({
        type: "create-issue",
        itemId: item.id,
        title: item.title,
        body: buildIssueBody(item),
      });
    } else {
      entry.warnings.push(
        "no linked GitHub issue; pass --provision to create one",
      );
    }

    if (issue) {
      entry.issueNumber = issue.number;
      entry.issueUrl = issue.url;
      entry.issueState = issue.state;
      if (entry.linkedByMarker) {
        entry.warnings.push(
          `linked to issue #${issue.number} by roadmap marker; run apply with --update-source to record the number in roadmap.json`,
        );
      }
      if (issue.state === "CLOSED" && item.status !== "Released") {
        entry.warnings.push(
          `issue #${issue.number} is closed but roadmap status is "${item.status}"; a closed issue is not treated as shipped`,
        );
      }
      if (item.status === "Released" && issue.state !== "CLOSED") {
        entry.warnings.push(
          `roadmap status is "Released" but issue #${issue.number} is still ${String(issue.state ?? "unknown").toLowerCase()}; sync never closes issues`,
        );
      }
    }

    if (project) {
      let projectItem = issue
        ? projectItemForIssue(project, repo, issue.number)
        : null;
      if (issue) {
        if (!projectItem) {
          entry.actions.push({
            type: "add-project-item",
            itemId: item.id,
            issueNumber: issue.number,
            issueUrl: issue.url,
          });
          entry.actions.push({
            type: "set-status",
            itemId: item.id,
            from: null,
            to: item.status,
            release: RELEASE_STATUS_SET.has(item.status),
          });
        } else {
          entry.projectItemId = projectItem.id;
          const currentStatus = projectItemStatus(projectItem);
          entry.currentStatus = currentStatus;
          if (currentStatus !== item.status) {
            entry.actions.push({
              type: "set-status",
              itemId: item.id,
              from: currentStatus,
              to: item.status,
              release: RELEASE_STATUS_SET.has(item.status),
            });
          }
        }
      } else if (entry.willCreate) {
        entry.actions.push({
          type: "add-project-item",
          itemId: item.id,
          createIssue: true,
        });
        entry.actions.push({
          type: "set-status",
          itemId: item.id,
          from: null,
          to: item.status,
          release: RELEASE_STATUS_SET.has(item.status),
        });
      }
    }

    plan.items.push(entry);
  }

  for (const entry of plan.items) {
    plan.errors.push(...entry.errors.map((message) => `item "${entry.id}": ${message}`));
  }
  Object.defineProperty(plan, "_project", {
    value: project,
    enumerable: false,
  });
  return plan;
}

export function releaseBlockedItems(plan) {
  return plan.items.filter((entry) =>
    entry.actions.some((action) => action.type === "set-status" && action.release),
  );
}

export function planHasActions(plan) {
  return plan.items.some((entry) => entry.actions.length > 0);
}

function createIssue(gh, repo, title, body) {
  const issue = gh.json([
    "api",
    "--method",
    "POST",
    `repos/${repo}/issues`,
    "--raw-field",
    `title=${title}`,
    "--raw-field",
    `body=${body}`,
  ]);
  if (!issue || !Number.isInteger(issue.number) || !issue.html_url) {
    throw new GhError("GitHub did not return the created issue number and URL");
  }
  return { number: issue.number, url: issue.html_url };
}

function fetchProjectItems(gh, project) {
  const response = gh.json([
    "project",
    "item-list",
    String(project.number),
    "--owner",
    project.owner,
    "--limit",
    String(PROJECT_ITEM_LIMIT),
    "--format",
    "json",
  ]);
  return Array.isArray(response) ? response : response?.items ?? [];
}

function addProjectItem(gh, repo, project, issueUrl) {
  const response = gh.json([
    "project",
    "item-add",
    String(project.number),
    "--owner",
    project.owner,
    "--url",
    issueUrl,
    "--format",
    "json",
  ]);
  let itemId = response?.id ?? response?.item?.id ?? null;
  if (!itemId) {
    const items = fetchProjectItems(gh, project);
    const issueNumber = Number(String(issueUrl).split("/").pop());
    const match = projectItemForIssue(
      { items },
      repo,
      issueNumber,
    );
    itemId = match?.id ?? null;
  }
  if (!itemId) {
    throw new GhError(`gh project item-add did not return an item id for ${issueUrl}`);
  }
  return itemId;
}

function editProjectItemStatus(gh, project, itemId, status) {
  const optionId = project.statusOptions.get(status);
  if (!optionId) {
    throw new GhError(`Project Status field has no option named "${status}"`);
  }
  gh.run([
    "project",
    "item-edit",
    "--id",
    itemId,
    "--project-id",
    project.id,
    "--field-id",
    project.statusFieldId,
    "--single-select-option-id",
    optionId,
  ]);
}

export function applyPlan({ plan, data, sourcePath, gh, project, updateSource = false }) {
  const result = {
    actions: [],
    createdIssues: [],
    sourceUpdated: false,
    error: null,
  };
  const toRecord = new Map();

  const recordSource = () => {
    if (!updateSource || toRecord.size === 0) return;
    for (const milestone of data.milestones) {
      for (const item of milestone.items) {
        if (toRecord.has(item.id)) item.issue = toRecord.get(item.id);
      }
    }
    const temporaryPath = `${sourcePath}.tmp-${process.pid}`;
    writeFileSync(temporaryPath, `${JSON.stringify(data, null, 2)}\n`, "utf8");
    renameSync(temporaryPath, sourcePath);
    result.sourceUpdated = true;
  };

  try {
    for (const entry of plan.items) {
      if (entry.linkedByMarker && entry.recordIssueNumber !== null) {
        toRecord.set(entry.id, entry.recordIssueNumber);
      }
      for (const action of entry.actions) {
        if (action.type === "create-issue") {
          const issue = createIssue(gh, plan.repo, action.title, action.body);
          entry.issueNumber = issue.number;
          entry.issueUrl = issue.url;
          entry.issueState = "OPEN";
          toRecord.set(entry.id, issue.number);
          result.createdIssues.push({ id: entry.id, ...issue });
          result.actions.push(
            `created issue #${issue.number} for item "${entry.id}": ${action.title}`,
          );
        } else if (action.type === "add-project-item") {
          if (!entry.issueUrl) {
            throw new GhError(
              `Cannot add item "${entry.id}" to the project: its issue URL is unknown`,
            );
          }
          const itemId = addProjectItem(gh, plan.repo, project, entry.issueUrl);
          entry.projectItemId = itemId;
          result.actions.push(
            `added issue #${entry.issueNumber ?? "new"} (item "${entry.id}") to the project board`,
          );
        } else if (action.type === "set-status") {
          if (!entry.projectItemId) {
            throw new GhError(
              `Cannot set status for item "${entry.id}": no project item id`,
            );
          }
          editProjectItemStatus(gh, project, entry.projectItemId, action.to);
          entry.currentStatus = action.to;
          result.actions.push(
            `set item "${entry.id}" status: ${action.from ?? "none"} -> ${action.to}`,
          );
        } else {
          throw new GhError(`Unsupported action type "${action.type}"`);
        }
      }
    }
  } catch (error) {
    result.error = error;
  }

  try {
    recordSource();
  } catch (error) {
    if (!result.error) result.error = error;
  }

  return result;
}

export function runMarkdownCheck({ root, env = process.env }) {
  const script = join(root, "scripts", "roadmap.mjs");
  if (!existsSync(script)) {
    return {
      ok: false,
      message: `scripts/roadmap.mjs was not found under ${root}`,
    };
  }
  const result = spawnSync(process.execPath, [script, "--check"], {
    cwd: root,
    encoding: "utf8",
    env,
    maxBuffer: 16 * 1024 * 1024,
  });
  if (result.error) {
    return { ok: false, message: `Unable to run scripts/roadmap.mjs: ${result.error.message}` };
  }
  const output = `${result.stdout ?? ""}${result.stderr ?? ""}`.trim();
  if (result.status !== 0) {
    return {
      ok: false,
      message: output || `node scripts/roadmap.mjs --check exited with status ${result.status}`,
    };
  }
  return { ok: true, message: output || "Markdown check passed." };
}

function formatEntryAction(entry, action) {
  if (action.type === "create-issue") {
    return `create-issue: item "${entry.id}" -> "${action.title}"`;
  }
  if (action.type === "add-project-item") {
    const suffix = action.createIssue ? "new issue" : `#${action.issueNumber}`;
    return `add-project-item: item "${entry.id}" (${suffix})`;
  }
  if (action.type === "set-status") {
    const suffix = action.release ? " [release status; requires --accept-release-status]" : "";
    return `set-status: item "${entry.id}" (#${entry.issueNumber ?? "new"}): ${action.from ?? "none"} -> ${action.to}${suffix}`;
  }
  return `${action.type}: item "${entry.id}"`;
}

export function formatPlan(plan) {
  const lines = [`Roadmap sync plan for ${plan.repo}`];
  if (!plan.project.configured) {
    lines.push("project: not configured (no projectUrl); board sync disabled");
  } else if (plan.project.skipped) {
    lines.push(`project: skipped (${plan.project.reason})`);
  } else {
    lines.push(
      `project: ${plan.project.title ?? plan.project.number} (${plan.project.owner}/${plan.project.number})`,
    );
  }

  let actionCount = 0;
  for (const entry of plan.items) {
    for (const action of entry.actions) {
      actionCount += 1;
      lines.push(`  ${formatEntryAction(entry, action)}`);
    }
    for (const warning of entry.warnings) {
      lines.push(`  warning: item "${entry.id}": ${warning}`);
    }
    for (const error of entry.errors) {
      lines.push(`  error: item "${entry.id}": ${error}`);
    }
  }
  for (const warning of plan.warnings) {
    lines.push(`warning: ${warning}`);
  }
  if (plan.errors.length) {
    for (const error of plan.errors) lines.push(`error: ${error}`);
  }
  const blocked = releaseBlockedItems(plan);
  if (blocked.length) {
    lines.push(
      `release-status approval required for: ${blocked.map((entry) => `"${entry.id}"`).join(", ")}`,
    );
    lines.push(
      "Re-run with --accept-release-status only after a human has reviewed the release status in roadmap.json.",
    );
  }
  lines.push(actionCount === 0 ? "No GitHub changes planned." : `${actionCount} GitHub change(s) planned.`);
  return lines.join("\n");
}

function printWarningsAndErrors(plan, stderr) {
  for (const entry of plan.items) {
    for (const warning of entry.warnings) {
      stderr(`warning: item "${entry.id}": ${warning}`);
    }
    for (const error of entry.errors) {
      stderr(`error: item "${entry.id}": ${error}`);
    }
  }
  for (const warning of plan.warnings) stderr(`warning: ${warning}`);
  for (const error of plan.errors) stderr(`error: ${error}`);
}

function driftSummary(plan, projectSkipped) {
  const drift = [];
  for (const entry of plan.items) {
    if (entry.errors.length) {
      for (const error of entry.errors) drift.push(`item "${entry.id}": ${error}`);
    }
    if (projectSkipped) continue;
    for (const action of entry.actions) {
      if (action.type === "add-project-item") {
        drift.push(`item "${entry.id}" (#${entry.issueNumber ?? "new"}): not on the project board`);
      } else if (action.type === "set-status") {
        drift.push(
          `item "${entry.id}" (#${entry.issueNumber ?? "new"}): board Status is ${action.from === null ? "unset" : `"${action.from}"`}, roadmap says "${action.to}"`,
        );
      }
    }
  }
  return drift;
}

function loadSource(sourcePath) {
  if (!existsSync(sourcePath)) {
    throw new UsageError(`Roadmap source not found: ${sourcePath}`);
  }
  let text;
  try {
    text = readFileSync(sourcePath, "utf8");
  } catch (error) {
    throw new UsageError(`Unable to read ${sourcePath}: ${error.message}`);
  }
  try {
    return { data: JSON.parse(text), text };
  } catch (error) {
    throw new UsageError(`Invalid JSON in ${sourcePath}: ${error.message}`);
  }
}

function usage() {
  return [
    "Usage: node scripts/roadmap-sync.mjs <check|plan|apply> [options]",
    "",
    "Commands:",
    "  check            Validate roadmap.json and generated Markdown (read-only).",
    "  check --online   Also report issue/project board drift (read-only, uses gh).",
    "  plan             Show the GitHub changes apply would make (read-only, uses gh).",
    "  apply            Apply the plan. Requires explicit flags for provisioning/release status.",
    "",
    "Options:",
    "  --source <path>            Roadmap source (default: roadmap.json)",
    "  --root <dir>               Repository root used for scripts/roadmap.mjs --check",
    "  --repo <owner/name>        Repository (default: GITHUB_REPOSITORY or gh repo view)",
    "  --project-url <url>        Override projectUrl from roadmap.json",
    "  --provision                Create issues for items with no linked issue (apply/plan)",
    "  --update-source            Record linked issue numbers in roadmap.json (apply only)",
    "  --accept-release-status    Allow setting Release candidate / Released on the board",
    "  --skip-project             Skip project board sync (issues only)",
    "  --require-project          Fail check --online when project access is unavailable",
    "  --json                     Print machine-readable JSON",
    "  --help                     Show this help",
  ].join("\n");
}

export function main(
  argv = process.argv.slice(2),
  { env = process.env, cwd = process.cwd(), stdout = console.log, stderr = console.error } = {},
) {
  let parsed;
  try {
    parsed = parseArgs({
      args: argv,
      allowPositionals: true,
      strict: true,
      options: {
        source: { type: "string" },
        root: { type: "string" },
        repo: { type: "string" },
        "project-url": { type: "string" },
        provision: { type: "boolean", default: false },
        "update-source": { type: "boolean", default: false },
        "accept-release-status": { type: "boolean", default: false },
        "skip-project": { type: "boolean", default: false },
        "require-project": { type: "boolean", default: false },
        online: { type: "boolean", default: false },
        json: { type: "boolean", default: false },
        help: { type: "boolean", default: false },
      },
    });
  } catch (error) {
    stderr(`error: ${error.message}`);
    stderr(usage());
    return 2;
  }

  const values = parsed.values;
  if (values.help) {
    stdout(usage());
    return 0;
  }
  const command = parsed.positionals[0] ?? "plan";
  if (parsed.positionals.length > 1) {
    stderr(`error: unexpected argument "${parsed.positionals[1]}"`);
    stderr(usage());
    return 2;
  }
  if (!["check", "plan", "apply"].includes(command)) {
    stderr(`error: unknown command "${command}"`);
    stderr(usage());
    return 2;
  }
  if (values["update-source"] && command !== "apply") {
    stderr("error: --update-source is only valid with apply");
    return 2;
  }
  if (values.online && command !== "check") {
    stderr("error: --online is only valid with check");
    return 2;
  }
  if (values["require-project"] && command !== "check") {
    stderr("error: --require-project is only valid with check --online");
    return 2;
  }

  const root = values.root ? resolve(cwd, values.root) : REPO_ROOT;
  const sourcePath = values.source
    ? resolve(cwd, values.source)
    : join(root, DEFAULT_SOURCE);

  let source;
  try {
    source = loadSource(sourcePath);
  } catch (error) {
    if (error instanceof UsageError) {
      stderr(`error: ${error.message}`);
      return 2;
    }
    throw error;
  }

  const validationErrors = validateRoadmap(source.data);
  if (validationErrors.length) {
    if (values.json) {
      stdout(JSON.stringify({ ok: false, validationErrors }, null, 2));
    } else {
      for (const error of validationErrors) stderr(`error: ${error}`);
    }
    return 1;
  }

  const projectUrl =
    values["project-url"] !== undefined
      ? values["project-url"]
      : source.data.projectUrl;
  if (
    values["project-url"] !== undefined &&
    !parseProjectUrl(values["project-url"])
  ) {
    stderr(`error: --project-url is not a valid GitHub project URL`);
    return 2;
  }

  if (command === "check" && !values.online) {
    const markdown = runMarkdownCheck({ root, env });
    if (values.json) {
      stdout(
        JSON.stringify(
          {
            ok: markdown.ok,
            source: sourcePath,
            validationErrors: [],
            markdown,
          },
          null,
          2,
        ),
      );
    } else if (markdown.ok) {
      stdout(`Roadmap source is valid and Markdown is up to date: ${sourcePath}`);
    } else {
      stderr(`error: roadmap Markdown check failed: ${markdown.message}`);
    }
    return markdown.ok ? 0 : 1;
  }

  if (values["require-project"] && values["skip-project"]) {
    stderr("error: --skip-project and --require-project cannot be combined");
    return 2;
  }
  if (values["require-project"] && !projectUrl) {
    stderr("error: --require-project was set but no projectUrl is configured");
    return 1;
  }

  // Every remaining command validates the generated Markdown before talking to
  // GitHub so a stale roadmap page is never synced.
  const markdown = runMarkdownCheck({ root, env });
  if (!markdown.ok) {
    stderr(`error: roadmap Markdown check failed: ${markdown.message}`);
    return 1;
  }

  const gh = createGh({ env });
  let repo;
  try {
    repo = resolveRepo({ repoOption: values.repo, env, gh });
  } catch (error) {
    stderr(`error: ${errorText(error).trim()}`);
    return error instanceof UsageError ? 2 : 1;
  }

  const build = (skipProject, provision = values.provision) =>
    buildPlan({
      data: source.data,
      gh,
      repo,
      projectUrl,
      provision,
      skipProject,
    });

  if (command === "check") {
    let plan;
    let projectSkipped = Boolean(values["skip-project"]);
    let scopeUnavailable = false;
    try {
      plan = build(projectSkipped, false);
    } catch (error) {
      if (error?.code === "PROJECT_SCOPE" || isProjectScopeError(errorText(error))) {
        if (values["require-project"]) {
          stderr(`error: ${projectScopeMessage(projectUrl ?? "(projectUrl)")}`);
          return 1;
        }
        scopeUnavailable = true;
        projectSkipped = true;
        stderr(
          `warning: project board drift check skipped: token is missing the "project" scope; re-run with a project-scoped token or use --require-project to make this fatal`,
        );
        try {
          plan = build(true, false);
        } catch (secondError) {
          stderr(`error: ${errorText(secondError).trim()}`);
          return 1;
        }
      } else {
        stderr(`error: ${errorText(error).trim()}`);
        return 1;
      }
    }
    const drift = driftSummary(plan, projectSkipped || !projectUrl);
    if (values.json) {
      stdout(
        JSON.stringify(
          {
            ok: drift.length === 0,
            repo,
            source: sourcePath,
            project: plan.project,
            scopeUnavailable,
            drift,
            warnings: plan.warnings,
            items: plan.items.map((entry) => ({
              id: entry.id,
              issueNumber: entry.issueNumber,
              issueState: entry.issueState,
              targetStatus: entry.targetStatus,
              currentStatus: entry.currentStatus,
              warnings: entry.warnings,
              errors: entry.errors,
            })),
          },
          null,
          2,
        ),
      );
    } else {
      printWarningsAndErrors(plan, stderr);
      if (scopeUnavailable) {
        stderr("project: skipped (missing project scope)");
      } else if (!projectUrl) {
        stdout("project: not configured (no projectUrl); board drift not checked");
      } else if (values["skip-project"]) {
        stdout("project: skipped (--skip-project)");
      }
      if (drift.length === 0) {
        stdout(`No roadmap drift detected for ${repo}.`);
      } else {
        stdout(`Roadmap drift detected for ${repo}:`);
        for (const line of drift) stdout(`  - ${line}`);
      }
    }
    return drift.length === 0 ? 0 : 1;
  }

  if (command === "plan") {
    let plan;
    try {
      plan = build(values["skip-project"]);
    } catch (error) {
      stderr(`error: ${errorText(error).trim()}`);
      return error instanceof UsageError ? 2 : 1;
    }
    if (values.json) {
      stdout(JSON.stringify(plan, null, 2));
    } else {
      stdout(formatPlan(plan));
    }
    return plan.errors.length === 0 ? 0 : 1;
  }

  // apply
  let plan;
  try {
    plan = build(values["skip-project"]);
  } catch (error) {
    stderr(`error: ${errorText(error).trim()}`);
    return error instanceof UsageError ? 2 : 1;
  }
  if (!values.json) stdout(formatPlan(plan));
  if (plan.errors.length > 0) {
    stderr("error: apply aborted before any GitHub writes because the plan has errors.");
    return 1;
  }

  const blocked = releaseBlockedItems(plan);
  if (blocked.length > 0 && !values["accept-release-status"]) {
    stderr(
      "error: apply aborted before any GitHub writes: release status transitions need --accept-release-status after human review.",
    );
    return 1;
  }
  if (blocked.length > 0 && values["accept-release-status"] && !values.json) {
    stderr(
      `warning: applying release status for ${blocked.map((entry) => `"${entry.id}"`).join(", ")} with explicit operator confirmation.`,
    );
  }

  const hasSourceRecords = plan.items.some(
    (entry) => entry.linkedByMarker && entry.recordIssueNumber !== null,
  );
  if (!planHasActions(plan) && !(values["update-source"] && hasSourceRecords)) {
    if (values.json) {
      stdout(
        JSON.stringify(
          {
            ok: true,
            applied: [],
            createdIssues: [],
            sourceUpdated: false,
            warnings: plan.warnings,
          },
          null,
          2,
        ),
      );
    } else {
      stdout("Already in sync; no GitHub changes to apply.");
    }
    return 0;
  }

  const result = applyPlan({
    plan,
    data: source.data,
    sourcePath,
    gh,
    project: plan._project ?? null,
    updateSource: values["update-source"],
  });

  if (values.json) {
    stdout(
      JSON.stringify(
        {
          ok: result.error === null,
          applied: result.actions,
          createdIssues: result.createdIssues,
          sourceUpdated: result.sourceUpdated,
          warnings: plan.warnings,
          error: result.error ? errorText(result.error).trim() : null,
        },
        null,
        2,
      ),
    );
  } else {
    for (const action of result.actions) stdout(`applied: ${action}`);
    if (result.sourceUpdated) stdout(`updated source: ${sourcePath}`);
    if (result.error) stderr(`error: ${errorText(result.error).trim()}`);
    else if (result.actions.length === 0 && result.sourceUpdated) {
      stdout("Recorded linked issue numbers in the roadmap source.");
    }
    else if (result.actions.length > 0) stdout(`Applied ${result.actions.length} change(s).`);
  }
  return result.error === null ? 0 : 1;
}

const isMain =
  process.argv[1] &&
  resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isMain) {
  process.exitCode = main();
}
