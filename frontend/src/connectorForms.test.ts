import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { CONNECTOR_FORMS, CONNECTOR_GROUPS, buildSettings, initialValues, validateSource, visibleFields } from "./connectorForms.js";
import { CONNECTOR_NAMES } from "./connectorNames.js";
import type { ConnectorType, SourceSettings } from "./types.js";

const types = Object.keys(CONNECTOR_FORMS) as ConnectorType[];

describe("source forms", () => {
  it("gives every connector a name, a known group, and labelled fields", () => {
    assert.equal(types.length, 74);
    for (const type of types) {
      const form = CONNECTOR_FORMS[type];
      assert.ok(CONNECTOR_NAMES[type] && CONNECTOR_GROUPS.includes(form.group), type);
      const keys = visibleFields(type, initialValues(type)).map((field) => field.key);
      assert.equal(new Set(keys).size, keys.length, `${type} shows a setting twice`);
      for (const field of form.fields) {
        assert.ok(field.label, type);
        assert.equal(field.kind === "choice", field.options !== undefined, `${type} ${field.key}`);
      }
    }
  });

  it("gives no two connectors the same name", () => {
    assert.equal(new Set(Object.values(CONNECTOR_NAMES)).size, types.length);
  });

  it("never fills in an address, account or project for someone", () => {
    for (const type of types) {
      const settings = buildSettings(type, initialValues(type));
      assert.equal(settings.mode, "live");
      assert.equal(settings.projectId === undefined || ["public", "neo4j"].includes(settings.projectId), true, type);
      assert.ok(!settings.endpointUrl || /api\.(notion|buildkite)\.com/.test(settings.endpointUrl), type);
      assert.ok(!settings.region || type.startsWith("aws-"), `${type} assumes a location`);
    }
  });

  it("asks only for what the chosen way of signing in needs", () => {
    const values = { ...initialValues("azure-blob"), subscriptionId: "sub-1" };
    assert.deepEqual(Object.keys(validateSource("azure-blob", values)).sort(), ["clientId", "tenantId"]);

    const managed = { ...values, authMode: "MANAGED_IDENTITY", tenantId: "left over" };
    assert.deepEqual(validateSource("azure-blob", managed), {});
    assert.deepEqual(buildSettings("azure-blob", managed), { mode: "live", subscriptionId: "sub-1", authMode: "MANAGED_IDENTITY" });
  });

  it("catches a secret typed where a variable name belongs", () => {
    const values = { ...initialValues("gitlab-repo"), endpointUrl: "https://gitlab.example.gov.au/", delegatedTokenEnvVar: "glpat-abc.123" };
    assert.match(validateSource("gitlab-repo", values).delegatedTokenEnvVar!, /not the secret/);
  });

  it("rejects addresses and numbers that cannot be right", () => {
    const values = { ...initialValues("mattermost-chat"), endpointUrl: "chat.example.gov.au", maxSampleRows: "0" };
    const problems = validateSource("mattermost-chat", values);
    assert.match(problems.endpointUrl!, /https:/);
    assert.match(problems.maxSampleRows!, /1 to 1,000,000/);
  });

  it("keeps settings the form does not cover when a source is changed", () => {
    const saved: SourceSettings = { mode: "local", rootPath: "/mnt/a", excludeDirs: ["tmp", "old"], followSymlinks: true, maxDepth: 4 };
    const values = { ...initialValues("local-fs", saved), rootPath: "/mnt/b", excludeDirs: "tmp" };
    assert.deepEqual(buildSettings("local-fs", values, saved), {
      mode: "live",
      rootPath: "/mnt/b",
      excludeDirs: ["tmp"],
      followSymlinks: true,
      maxDepth: 4,
      includeHidden: false,
    });
  });
});
