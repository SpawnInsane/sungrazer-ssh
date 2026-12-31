#!/usr/bin/env node
// Fixture GitHub CLI used only by scripts/roadmap-sync.test.mjs. It emulates
// the small subset of `gh` commands that roadmap-sync.mjs calls and keeps its
// state in the JSON file named by FAKE_GH_STATE. It never contacts GitHub.

import { readFileSync, writeFileSync } from "node:fs";

const statePath = process.env.FAKE_GH_STATE;
if (!statePath) {
  process.stderr.write("FAKE_GH_STATE is not set\n");
  process.exit(2);
}

const args = process.argv.slice(2);
const state = JSON.parse(readFileSync(statePath, "utf8"));
state.calls ??= [];
state.calls.push(args);

function save() {
  writeFileSync(statePath, `${JSON.stringify(state, null, 2)}\n`, "utf8");
}

function fail(message) {
  save();
  process.stderr.write(`${message}\n`);
  process.exit(1);
}

function output(value) {
  save();
  process.stdout.write(`${JSON.stringify(value)}\n`);
  process.exit(0);
}

function flag(name) {
  const index = args.indexOf(name);
  return index === -1 ? undefined : args[index + 1];
}

function repeatedFlag(name) {
  const values = [];
  for (let index = 0; index < args.length; index += 1) {
    if (args[index] === name) values.push(args[index + 1]);
  }
  return values;
}

function issueUrl(issue) {
  return issue.url ?? issue.html_url ?? `https://github.com/${state.repo}/issues/${issue.number}`;
}

function restIssue(issue) {
  return {
    number: issue.number,
    title: issue.title,
    body: issue.body,
    state: String(issue.state).toLowerCase(),
    html_url: issueUrl(issue),
  };
}

function requireProjectScope() {
  if (state.missingProjectScope) {
    fail("error: your authentication token is missing required scopes [project]");
  }
  if (!state.project) fail("no project configured in fixture state");
}

if (args[0] === "project") {
  requireProjectScope();
  const subcommand = args[1];
  if (subcommand === "view") {
    output({
      id: state.project.id,
      number: state.project.number,
      title: state.project.title,
      owner: { login: state.project.owner },
    });
  }
  if (subcommand === "field-list") {
    output({ fields: state.project.fields, totalCount: state.project.fields.length });
  }
  if (subcommand === "item-list") {
    output({ items: state.project.items, totalCount: state.project.items.length });
  }
  if (subcommand === "item-add") {
    const url = flag("--url");
    if (!url) fail("missing --url");
    const number = Number(url.split("/").pop());
    const existing = state.project.items.find((item) => item.content?.number === number);
    if (existing) {
      output(existing);
    }
    state.nextItemNumber = (state.nextItemNumber ?? state.project.items.length) + 1;
    const item = {
      id: `PVTI_${state.nextItemNumber}`,
      content: {
        id: `I_${number}`,
        number,
        repository: state.repo,
        url,
        type: "Issue",
      },
      status: state.project.defaultStatus ?? null,
    };
    state.project.items.push(item);
    output(item);
  }
  if (subcommand === "item-edit") {
    const itemId = flag("--id");
    const optionId = flag("--single-select-option-id");
    const item = state.project.items.find((candidate) => candidate.id === itemId);
    if (!item) fail(`item not found: ${itemId}`);
    const statusField = state.project.fields.find((field) => field.name === "Status");
    const option = statusField?.options?.find((candidate) => candidate.id === optionId);
    if (!option) fail(`option not found: ${optionId}`);
    item.status = option.name;
    save();
    process.stdout.write("Updated item\n");
    process.exit(0);
  }
  fail(`unsupported project subcommand: ${subcommand}`);
}

if (args[0] === "issue" && args[1] === "view") {
  const number = Number(args[2]);
  const issue = state.issues.find((candidate) => candidate.number === number);
  if (!issue) {
    fail(`GraphQL: Could not resolve to an Issue with the number of ${number}.`);
  }
  output({
    number: issue.number,
    state: String(issue.state).toUpperCase(),
    title: issue.title,
    url: issueUrl(issue),
    body: issue.body,
  });
}

if (args[0] === "repo" && args[1] === "view") {
  save();
  process.stdout.write(`${state.repo}\n`);
  process.exit(0);
}

if (args[0] === "api") {
  const methodIndex = args.indexOf("--method");
  const method = methodIndex === -1 ? "GET" : args[methodIndex + 1];
  const path = args.find(
    (argument) =>
      argument.startsWith("repos/") &&
      !argument.startsWith("--"),
  );
  if (!path) fail("missing api path");
  if (method === "POST" && /^repos\/[^/]+\/[^/]+\/issues$/.test(path)) {
    const fields = Object.fromEntries(
      repeatedFlag("--raw-field").map((entry) => {
        const separator = entry.indexOf("=");
        return [entry.slice(0, separator), entry.slice(separator + 1)];
      }),
    );
    state.nextIssueNumber = Math.max(
      state.nextIssueNumber ?? 1,
      ...state.issues.map((issue) => issue.number + 1),
    );
    const issue = {
      number: state.nextIssueNumber,
      title: fields.title,
      body: fields.body,
      state: "OPEN",
      url: `https://github.com/${state.repo}/issues/${state.nextIssueNumber}`,
    };
    state.nextIssueNumber += 1;
    state.issues.push(issue);
    output(restIssue(issue));
  }
  if (method === "GET" && args.includes("--paginate") && path.includes("/issues")) {
    output([state.issues.map(restIssue)]);
  }
  fail(`unsupported api request: ${method} ${path}`);
}

fail(`unsupported gh command: ${args.join(" ")}`);
