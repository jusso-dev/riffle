import { describe, it } from "node:test";
import assert from "node:assert/strict";
import {
  DATA_CLASS_IDS,
  FRAMEWORK_IDS,
  assuranceMark,
  assuranceLabel,
  auditActionLabel,
  buildEntitlementExportUrl,
  buildFilteredReportUrl,
  buildSparklinePoints,
  buildWorkspaceExportUrl,
  connectorLabel,
  contentUnknown,
  missedInItem,
  count,
  dataClassLabel,
  dayFromNow,
  dayOf,
  endOfDay,
  formatDay,
  isActive,
  isWorkspaceId,
  describeCoverageGap,
  describeScanProgress,
  exposureLabel,
  formatBytes,
  formatExactTime,
  frameworkShortLabel,
  ndbRiskTierMark,
  ndbRiskTierLabel,
  pspfClasses,
  sanitiseWorkspaceId,
  severityMark,
  statusClasses,
  unobservedSources,
  dueDate,
  sentence,
  shortTitle,
  viaLabel,
} from "./formatting.js";
import { filterFromHash, itemFromHash, tabFromHash, withFilter } from "./navigation.js";
import type { FindingStatus, ScanRecord, ScanSourceOutcome, ScannedAssetRecord } from "./types.js";

describe("@riffle/web formatting helpers", () => {
  it("never shows an internal code for a data type or framework", () => {
    for (const id of DATA_CLASS_IDS) assert.notEqual(dataClassLabel(id), id);
    for (const id of FRAMEWORK_IDS) assert.ok(!frameworkShortLabel(id).includes("_"), id);
    assert.equal(FRAMEWORK_IDS.length, 12);
    assert.equal(auditActionLabel("policy.suppression_expired"), "Ignore rule ended");
    assert.equal(auditActionLabel("something.new_here"), "Something new here");
  });

  it("counts in plain words", () => {
    assert.deepEqual(
      [count(1, "item"), count(0, "item"), count(1200, "item"), count(2, "match"), count(3, "identity"), count(2, "day")],
      ["1 item", "0 items", "1,200 items", "2 matches", "3 identities", "2 days"],
    );
  });

  it("does not call an unread file clean", () => {
    const asset = (inspectionStatus: string | null, hits: unknown[] = []) => ({ inspectionStatus, classification: { hits } }) as unknown as ScannedAssetRecord;
    assert.equal(contentUnknown(asset("unreadable")), true);
    assert.equal(contentUnknown(asset("not-inspected")), true);
    assert.equal(contentUnknown(asset(null)), false);
    assert.equal(contentUnknown(asset("partly-inspected", [{}])), false);
    const table = { inspectionStatus: "partly-inspected", rowsRead: 200, rowsHeld: 1204331, classification: { warnings: ["Not text"] } } as unknown as ScannedAssetRecord;
    assert.deepEqual(missedInItem(table), ["200 of 1,204,331 rows were read", "Not text"]);
  });

  it("gives evidence times to the second, with their zone", () => {
    assert.match(formatExactTime("2026-12-26T01:02:03Z"), /:\d2?\d?.*\d{2} \S+$/);
    assert.equal(formatExactTime("not a time"), "not a time");
  });

  it("reports sources a scan could not observe, with failures first", () => {
    const outcome = (sourceId: string, status: ScanSourceOutcome["status"]) =>
      ({ sourceId, status, gaps: [] }) as unknown as ScanSourceOutcome;
    const scan = {
      sourceOutcomes: [
        outcome("ok", "complete"),
        outcome("some", "partial"),
        outcome("skipped", "not-targeted"),
        outcome("new", "never-observed"),
        outcome("down", "failed"),
      ],
    } as unknown as ScanRecord;

    assert.deepEqual(unobservedSources(scan).map((o) => o.sourceId), ["down", "new", "some"]);
    assert.deepEqual(unobservedSources(null), []);
    assert.deepEqual(unobservedSources({} as ScanRecord), []);
  });

  it("describes where a running scan is up to", () => {
    const base = { workspaceId: "default", running: true, sourcesListed: 1, sourcesTotal: 4, itemsInspected: 1200, itemsTotal: 5000 };
    assert.equal(describeScanProgress({ ...base, phase: "listing" }), "Listing items, 1 of 4 sources done");
    assert.equal(describeScanProgress({ ...base, phase: "inspecting" }), "Inspecting 1,200 of 5,000 items");
    assert.equal(describeScanProgress({ ...base, sourcesTotal: 0 }), "Starting the scan");
  });

  it("opens the view named in the URL, and the overview for anything unknown", () => {
    assert.equal(tabFromHash("#/findings"), "findings");
    assert.equal(tabFromHash("#/graph?identity=u1"), "graph");
    for (const hash of ["", "#", "#/", "#/nope", "#/constructor"]) assert.equal(tabFromHash(hash), "posture");
    assert.equal(itemFromHash("#/findings/fnd%2F1"), "fnd/1");
    assert.equal(itemFromHash("#/findings/fnd-1?q=a%2Fb"), "fnd-1");
    assert.equal(itemFromHash("#/findings?q=a%2Fb"), null);
    assert.equal(filterFromHash("#/findings/fnd-1?severity=high&q=pay+roll", "q"), "pay roll");
    assert.equal(filterFromHash("#/findings", "q"), null);
    assert.equal(withFilter("#/findings/fnd-1", "q", "a & b"), "#/findings/fnd-1?q=a+%26+b");
    assert.equal(withFilter("#/findings?q=a&due=1", "q", null), "#/findings?due=1");
    assert.equal(withFilter("#/findings?q=a", "q", null), "#/findings");
    for (const hash of ["", "#/findings", "#/findings/", "#/findings/%E0%A4%A"]) assert.equal(itemFromHash(hash), null);
  });

  it("counts a finding as open until someone deals with it", () => {
    const statuses = ["open", "in_review", "accepted_risk", "remediated", "false_positive", "ignored"] as const;
    assert.deepEqual(statuses.filter((status) => isActive({ status })), ["open", "in_review"]);
    assert.equal(isWorkspaceId("team-a_1"), true);
    for (const name of ["", "team a", "../x", "x".repeat(65)]) assert.equal(isWorkspaceId(name), false);
  });

  it("never shows an unproven result as a pass", () => {
    const pass = assuranceMark("compliant");
    for (const status of ["unverified", "not-assessed", "attention", "non-compliant"] as const) {
      assert.notEqual(assuranceMark(status), pass);
      assert.notEqual(assuranceLabel(status), assuranceLabel("compliant"));
    }
  });

  it("explains what a coverage gap means for the results", () => {
    assert.equal(
      describeCoverageGap({ scope: "inventory", detail: "HTTP 403 from example.test", count: 3 }),
      "HTTP 403 from example.test (3 times). Some items may be missing.",
    );
    assert.equal(
      describeCoverageGap({ scope: "posture", detail: "HTTP 403 from example.test.", count: 1 }),
      "HTTP 403 from example.test. Public access or encryption could not be confirmed.",
    );
  });

  it("formats connector names, byte sizes, severity, and PSPF styles", () => {
    assert.equal(connectorLabel("m365-sharepoint"), "SharePoint and OneDrive");
    assert.equal(connectorLabel("aws-s3"), "Amazon S3");
    assert.equal(ndbRiskTierLabel("likely-eligible"), "Indicators of an eligible data breach");
    assert.ok(ndbRiskTierMark("likely-eligible").includes("danger"));
    assert.ok(ndbRiskTierMark("no-current-indicators").includes("ok"));
    assert.equal(formatBytes(512), "512 B");
    assert.equal(formatBytes(2048), "2.0 KB");
    assert.equal(formatBytes(2 * 1024 * 1024), "2.00 MB");
    assert.ok(severityMark("critical").includes("danger"));
    assert.ok(pspfClasses("PROTECTED").includes("mark-protected"));
    assert.equal(statusClasses("open"), null);
    assert.ok(statusClasses("false_positive")!.includes("muted"));
  });

  it("formats all twelve Australian regulatory framework labels", () => {
    assert.equal(frameworkShortLabel("PRIVACY_ACT_1988"), "Privacy Act");
    assert.equal(frameworkShortLabel("PSPF"), "PSPF");
    assert.equal(frameworkShortLabel("ASD_ISM"), "ASD ISM");
    assert.equal(frameworkShortLabel("APRA_CPS_234"), "APRA CPS 234");
    assert.equal(frameworkShortLabel("SOCI_CIRMP"), "SOCI Act");
    assert.equal(frameworkShortLabel("ESSENTIAL_EIGHT"), "Essential Eight");
    assert.equal(frameworkShortLabel("STATE_CYBER_AU"), "State policies");
    assert.equal(frameworkShortLabel("HEALTH_RECORDS_AU"), "Health and NDIS");
    assert.equal(frameworkShortLabel("DEFENCE_DISP"), "Defence DISP");
    assert.equal(frameworkShortLabel("CDR_OPEN_BANKING"), "Consumer Data Right");
    assert.equal(frameworkShortLabel("APRA_CPS_230"), "APRA CPS 230");
    assert.equal(frameworkShortLabel("DIGITAL_ID"), "Digital ID");
    assert.equal(exposureLabel("offshore-region"), "Outside the approved regions");
    assert.equal(exposureLabel("anonymous-link"), "Open to anyone");
  });

  it("builds SIEM NDJSON export URLs with workspace and severity filters", () => {
    assert.equal(
      buildFilteredReportUrl("ndjson", "critical-infra", {
        connectorType: "webdav-store",
        severity: "high",
      }),
      "/api/v1/reports/export?format=ndjson&connectorType=webdav-store&severity=high&workspace=critical-infra",
    );
    assert.equal(
      buildFilteredReportUrl("ndjson", "default"),
      "/api/v1/reports/export?format=ndjson",
    );
    assert.equal(
      buildFilteredReportUrl("inventory-csv", "defence-pilot", {
        connectorType: "confluence-dc",
      }),
      "/api/v1/reports/export?format=inventory-csv&connectorType=confluence-dc&workspace=defence-pilot",
    );
    assert.equal(
      buildFilteredReportUrl("compliance-csv", "defence-pilot"),
      "/api/v1/reports/export?format=compliance-csv&workspace=defence-pilot",
    );
    assert.equal(
      buildFilteredReportUrl("labelling-csv", "defence-pilot", { connectorType: "couchdb-store" }),
      "/api/v1/reports/export?format=labelling-csv&connectorType=couchdb-store&workspace=defence-pilot",
    );
    assert.equal(
      buildFilteredReportUrl("residency-csv", "defence-pilot", { connectorType: "aws-s3" }),
      "/api/v1/reports/export?format=residency-csv&connectorType=aws-s3&workspace=defence-pilot",
    );
    assert.equal(
      buildFilteredReportUrl("ndb-json", "defence-pilot"),
      "/api/v1/reports/export?format=ndb-json&workspace=defence-pilot",
    );
    assert.equal(
      buildFilteredReportUrl("irap-json", "defence-pilot"),
      "/api/v1/reports/export?format=irap-json&workspace=defence-pilot",
    );
    assert.equal(
      buildFilteredReportUrl("board-brief-md", "defence-pilot"),
      "/api/v1/reports/export?format=board-brief-md&workspace=defence-pilot",
    );
    assert.equal(
      buildFilteredReportUrl("remediation-md", "defence-pilot", {
        connectorType: "github-enterprise",
        severity: "critical",
      }),
      "/api/v1/reports/export?format=remediation-md&connectorType=github-enterprise&severity=critical&workspace=defence-pilot",
    );
  });

  it("sanitises sovereign workspace IDs and constructs workspace-scoped export URLs", () => {
    assert.equal(sanitiseWorkspaceId("  defence-pilot_1 "), "defence-pilot_1");
    assert.equal(sanitiseWorkspaceId(""), "default");
    assert.equal(sanitiseWorkspaceId("../etc/passwd"), "default");
    assert.equal(sanitiseWorkspaceId("bad workspace!"), "default");

    assert.equal(
      buildWorkspaceExportUrl("/api/v1/reports/export?format=sarif", "default"),
      "/api/v1/reports/export?format=sarif",
    );
    assert.equal(
      buildWorkspaceExportUrl("/api/v1/reports/export?format=sarif", "defence-pilot"),
      "/api/v1/reports/export?format=sarif&workspace=defence-pilot",
    );
    assert.equal(
      buildWorkspaceExportUrl("/api/v1/alignr/assessor-pack", "finance-au"),
      "/api/v1/alignr/assessor-pack?workspace=finance-au",
    );
    assert.equal(
      buildFilteredReportUrl("csv", "defence-pilot", {
        connectorType: "gcs-bucket",
        severity: "critical",
      }),
      "/api/v1/reports/export?format=csv&connectorType=gcs-bucket&severity=critical&workspace=defence-pilot",
    );
    assert.equal(
      buildEntitlementExportUrl("csv", "defence-pilot", "anonymous"),
      "/api/v1/graph/export?format=csv&scope=anonymous&workspace=defence-pilot",
    );
    assert.equal(
      buildEntitlementExportUrl("json", "default", "all"),
      "/api/v1/graph/export?format=json",
    );
  });

  it("keeps an end date on the day that was chosen, wherever the reader is", () => {
    const fixed = new Date(2026, 11, 25, 9, 30);
    assert.equal(dayFromNow(90, fixed), "2027-03-25");
    assert.equal(dayFromNow(30, fixed), "2027-01-24");
    assert.equal(dayOf(endOfDay("2027-03-25")), "2027-03-25");
    assert.equal(formatDay(endOfDay("2027-03-25")), "25 Mar 2027");
    assert.equal(dayOf(null), "");
  });

  it("works out when a finding is due the way the server does", () => {
    const policy = { criticalDays: 7, highDays: 30, mediumDays: 90, lowDays: 180 };
    const now = new Date("2026-12-26T12:00:00Z");
    const seen = (firstSeenAt: string, status: FindingStatus = "open") => dueDate({ status, severity: "critical", firstSeenAt }, policy, now);
    assert.deepEqual([seen("2026-12-26T00:00:00Z")!.state, seen("2026-12-26T00:00:00Z")!.daysLeft], ["soon", 7]);
    assert.deepEqual([seen("2026-12-16T00:00:00Z")!.state, seen("2026-12-16T00:00:00Z")!.daysLeft], ["overdue", -3]);
    assert.equal(dueDate({ status: "open", severity: "high", firstSeenAt: "2026-12-26T00:00:00Z" }, policy, now)!.state, "later");
    assert.equal(seen("2026-12-01T00:00:00Z", "remediated"), null);
  });

  it("joins labels into a sentence without lowering names", () => {
    assert.equal(sentence(["Bank account", "Tax file number", "Medicare number", "AWS access key"]), "Bank account, tax file number, Medicare number, AWS access key");
  });

  it("leaves the file name out of a title that is shown beside it", () => {
    assert.equal(shortTitle({ title: "Bank account that anyone can read (pay.csv)", assetName: "pay.csv" }), "Bank account that anyone can read");
  });

  it("says how someone gets in without internal names", () => {
    assert.equal(viaLabel("Anyone -> sharing-link-anonymous (read)", "Anyone"), "Link that anyone can open (read)");
    assert.equal(viaLabel("Sam -> Payroll -> rbac-role (write)", "Sam"), "Payroll → Role assignment (write)");
    assert.equal(viaLabel("AD Group: all-staff (ro) -> smb-share (read)", "Sam"), "AD Group: all-staff (ro) → Smb share (read)");
  });

  it("generates bounded SVG polyline points for posture history sparklines", () => {
    assert.equal(buildSparklinePoints([80]), "");
    const pts = buildSparklinePoints([0, 50, 100], 104, 26);
    assert.equal(pts, "2.0,23.0 52.0,13.0 102.0,3.0");
  });
});
