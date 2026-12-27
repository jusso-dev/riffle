import assert from "node:assert/strict";
import { test } from "node:test";
import { firstRange, joinRows } from "./serverList";
import { queryString } from "./api";

test("a new question starts at the first page, and a refresh keeps the rows shown", () => {
  assert.deepEqual(firstRange(true, 300), { offset: 0, limit: 100 });
  assert.deepEqual(firstRange(false, 300), { offset: 0, limit: 300 });
  assert.deepEqual(firstRange(false, 0), { offset: 0, limit: 100 });
  assert.deepEqual(firstRange(false, 4_000), { offset: 0, limit: 1_000 });
});

test("a row that moved to the next page is not shown twice", () => {
  assert.deepEqual(joinRows([{ id: "a" }, { id: "b" }], [{ id: "b" }, { id: "c" }]), [{ id: "a" }, { id: "b" }, { id: "c" }]);
});

test("a request holds only what was asked for", () => {
  assert.equal(queryString({ search: "", severity: undefined, shadowOnly: false, offset: 0, limit: 100 }), "?offset=0&limit=100");
  assert.equal(queryString({ search: "tax file & payroll", dueOnly: true }), "?search=tax+file+%26+payroll&dueOnly=true");
  assert.equal(queryString({}), "");
});
