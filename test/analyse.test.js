import test from "node:test";
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { analyseBundle } from "../src/analyse.js";
import { BundleError, parseBundle } from "../src/bundle.js";
import { toMarkdown, toText } from "../src/report.js";

const fixture = async (name) => parseBundle(await readFile(new URL(`../fixtures/${name}.json`, import.meta.url), "utf8"));

test("fixture suite distinguishes five common termination categories", async () => {
  const examples = new Map([
    ["oom", "out-of-memory"],
    ["uncaught-exception", "uncaught-exception"],
    ["unhandled-rejection", "unhandled-rejection"],
    ["native-crash", "native-crash"],
    ["external-termination", "external-termination"]
  ]);
  for (const [name, expected] of examples) {
    const report = analyseBundle(await fixture(name));
    assert.ok(report.hypotheses.some((item) => item.category === expected), `${name} should include ${expected}`);
    for (const hypothesis of report.hypotheses) assert.ok(hypothesis.supports.length > 0);
  }
});

const stderrBundle = (text, outcome = { exitCode: 1, signal: null }) => parseBundle({
  format: "node-coroner.bundle.v1",
  nodeVersion: "22.21.1",
  command: "node service.mjs",
  outcome,
  evidence: [{
    id: "stderr-1",
    kind: "stderr",
    source: "captured stderr",
    timestamp: "2026-07-24T01:00:00.000Z",
    timestampQuality: "exact",
    text
  }]
});

test("uncaught exceptions are recognised from CommonJS and top-level module frames", () => {
  const commonJs = [
    "/srv/app/worker.cjs:1",
    "TypeError: Cannot read properties of null (reading 'x')",
    "    at submit (/srv/app/worker.cjs:1:26)",
    "    at Object.<anonymous> (/srv/app/worker.cjs:2:1)",
    "    at Module._compile (node:internal/modules/cjs/loader:1706:14)"
  ].join("\n");
  const topLevelModule = [
    "SyntaxError: Expected property name or '}' in JSON at position 1 (line 1 column 2)",
    "    at JSON.parse (<anonymous>)",
    "    at file:///srv/app/start.mjs:1:6",
    "    at ModuleJob.run (node:internal/modules/esm/module_job:343:25)"
  ].join("\n");
  for (const text of [commonJs, topLevelModule]) {
    const report = analyseBundle(stderrBundle(text));
    assert.ok(report.hypotheses.some((item) => item.category === "uncaught-exception"), text);
  }
  const rejection = analyseBundle(stderrBundle([
    "UnhandledPromiseRejection: The promise rejected with the reason \"upstream request rejected\".",
    "    at throwUnhandledRejectionsMode (node:internal/process/promises:392:7)",
    "    at process.processTicksAndRejections (node:internal/process/task_queues:106:32) {",
    "  code: 'ERR_UNHANDLED_REJECTION'"
  ].join("\n")));
  assert.deepEqual(rejection.hypotheses.map((item) => item.category), ["unhandled-rejection"]);
});

test("heap exhaustion followed by SIGABRT ranks above a generic native abort", async () => {
  const report = analyseBundle(await fixture("oom"));
  assert.equal(report.hypotheses[0].category, "out-of-memory");
  assert.equal(report.hypotheses[0].confidence, "high");
  assert.ok(report.hypotheses[0].supports.includes("observed-outcome"));
  const abort = analyseBundle(stderrBundle(
    " 1: 0x104eb8b0c node::Abort(v8::FunctionCallbackInfo<v8::Value> const&) [/usr/local/bin/node]",
    { exitCode: null, signal: "SIGABRT" }
  ));
  assert.deepEqual(abort.hypotheses.map((item) => item.category), ["native-crash"]);
});

test("signal exit codes without a recorded signal give low-confidence findings", () => {
  const outcomeOnly = (exitCode) => analyseBundle(parseBundle({
    format: "node-coroner.bundle.v1",
    nodeVersion: "22.21.1",
    outcome: { exitCode, signal: null },
    evidence: []
  }));
  const expected = new Map([
    [137, ["external-termination", "SIGKILL"]],
    [139, ["native-crash", "SIGSEGV"]],
    [143, ["external-termination", "SIGTERM"]]
  ]);
  for (const [exitCode, [category, signal]] of expected) {
    const report = outcomeOnly(exitCode);
    assert.deepEqual(report.hypotheses.map((item) => item.category), [category], `exit ${exitCode}`);
    assert.equal(report.hypotheses[0].confidence, "low");
    assert.deepEqual(report.hypotheses[0].supports, ["observed-outcome"]);
    const inferred = `Exit code ${exitCode} usually means ${signal}, but no signal was recorded.`;
    assert.ok(report.hypotheses[0].explanation.startsWith(inferred), report.hypotheses[0].explanation);
    assert.ok(report.hypotheses[0].missing.some((item) => item.includes(`exit with code ${exitCode}`)));
    const text = toText(report);
    const markdown = toMarkdown(report);
    for (const rendered of [text, markdown, JSON.stringify(report)]) {
      assert.doesNotMatch(rendered, /observed signal|The signal or diagnostic text/);
    }
    assert.match(text, new RegExp(`^ {2}${inferred.replaceAll(".", "\\.")}`, "m"));
    assert.match(text, /^ {2}Missing: No matching textual or diagnostic record was supplied\. No signal was recorded/m);
  }
  assert.deepEqual(outcomeOnly(1).hypotheses, []);
});

test("a recorded signal keeps the observed-signal wording", async () => {
  const report = analyseBundle(await fixture("external-termination"));
  assert.equal(
    report.hypotheses[0].explanation,
    "The observed signal is normally delivered by another process, an operator or the operating system."
  );
  assert.doesNotMatch(toText(report), /Missing:/);
});

test("a clean exit does not manufacture an incident", async () => {
  const report = analyseBundle(await fixture("clean-exit"));
  assert.equal(report.observedOutcome.status, "clean-exit");
  assert.deepEqual(report.hypotheses, []);
});

test("reports redact credentials and paths before rendering evidence", async () => {
  const external = analyseBundle(await fixture("external-termination"));
  assert.match(external.timeline[0].text, /\[redacted named credential\]/);
  assert.equal(external.sanitisation.replacementCount, 1);
  const oom = analyseBundle(await fixture("oom"));
  assert.doesNotMatch(JSON.stringify(oom), /\/Users\/example/);
  assert.equal(oom.sanitisation.replacementCount, 1);
});

test("paths are redacted inside file URLs, option values and native stack frames", async () => {
  const uncaught = analyseBundle(await fixture("uncaught-exception"));
  assert.doesNotMatch(JSON.stringify(uncaught), /\/srv\/app/);
  const report = analyseBundle(stderrBundle([
    "    at submit (file:///Users/example/app/service.mjs:20:9)",
    "    at file:///home/example/app/start.mjs:2:1",
    " 1: 0x1025603e4 node::OOMErrorHandler(char const*) [/home/example/.nvm/versions/node/v22.21.1/bin/node]",
    "node --report-directory=/Users/example/reports service.mjs"
  ].join("\n")));
  const text = report.timeline[0].text;
  assert.doesNotMatch(text, /example/);
  assert.match(text, /at submit \(\[redacted Unix path\]\)/);
  assert.match(text, /\[\[redacted Unix path\]\]/);
  assert.equal(report.sanitisation.replacementCount, 4);
});

test("named credentials are redacted whole when quoted, prefixed or JSON-keyed", () => {
  const report = analyseBundle(stderrBundle([
    'login failed password="correct horse battery staple"',
    '{"level":50,"password":"json-hidden","msg":"login failed"}',
    "DB_PASSWORD: prefixed-hidden",
    "access_token: token-hidden",
    "client_secret: 'quoted words hidden'"
  ].join("\n")));
  const text = report.timeline[0].text;
  assert.doesNotMatch(text, /horse|battery|staple|hidden/);
  assert.equal(report.sanitisation.replacementCount, 5);
  assert.deepEqual(report.sanitisation.categories, ["named credential"]);
});

test("credentials embedded in URLs are redacted while the host is kept", () => {
  const report = analyseBundle(stderrBundle([
    "connect ECONNREFUSED postgres://admin:url-hidden@db.example.test:5432/app",
    "cache unavailable at redis://:url-hidden@cache.example.test:6379",
    "health check https://status.example.test:8443/ready"
  ].join("\n")));
  const text = report.timeline[0].text;
  assert.doesNotMatch(text, /admin|url-hidden/);
  assert.match(text, /postgres:\/\/\[redacted URL credential\]@db\.example\.test:5432\/app/);
  assert.match(text, /https:\/\/status\.example\.test:8443\/ready/);
  assert.equal(report.sanitisation.replacementCount, 2);
});

test("Basic authorisation credentials are redacted and Bearer stays covered", () => {
  const report = analyseBundle(stderrBundle([
    "> Authorization: Basic dXNlcjpiYXNpYy1oaWRkZW4=",
    "{\"authorization\":\"Basic YmFzaWMtaGlkZGVuOnF1b3RlZA==\"}",
    "headers: { authorization: 'Bearer bearer-hidden-value' }",
    "Basic authentication failed"
  ].join("\n")));
  const text = report.timeline[0].text;
  assert.doesNotMatch(text, /dXNlcjpi|YmFzaWMt|bearer-hidden/);
  assert.match(text, /Authorization: Basic \[redacted basic credential\]/);
  assert.match(text, /Basic authentication failed/);
  assert.deepEqual(report.sanitisation.categories, ["basic credential", "bearer credential"]);
});

test("private and root paths, host names and network interfaces are redacted", () => {
  const report = analyseBundle(parseBundle({
    format: "node-coroner.bundle.v1",
    nodeVersion: "22.21.1",
    command: "node /root/example-app/server.js",
    outcome: { exitCode: 1, signal: null },
    evidence: [{
      id: "diagnostic-1",
      kind: "diagnostic",
      source: "Node diagnostic report",
      timestamp: "2026-07-24T01:00:00.000Z",
      timestampQuality: "exact",
      data: {
        header: {
          host: "example-laptop",
          cwd: "/private/tmp/example-project",
          commandLine: ["node", "--report-directory=/private/var/example-reports", "/root/example-app/server.js"],
          networkInterfaces: [{ name: "en0", internal: false, mac: "aa:bb:cc:dd:ee:ff", address: "192.0.2.10", family: "IPv4" }]
        }
      }
    }]
  }));
  assert.doesNotMatch(JSON.stringify(report), /example-laptop|example-project|example-reports|example-app|aa:bb:cc|192\.0\.2\.10/);
  assert.equal(report.timeline[0].data.header.host, "[redacted host name]");
  assert.equal(report.timeline[0].data.header.networkInterfaces, "[redacted network interfaces]");
  for (const category of ["host name", "network interfaces", "Unix path"]) {
    assert.ok(report.sanitisation.categories.includes(category), category);
  }
});

test("malformed and duplicate evidence is rejected", () => {
  const malformed = {
    format: "node-coroner.bundle.v1",
    nodeVersion: "22.17.0",
    outcome: { exitCode: 1, signal: null },
    evidence: [
      { id: "same", kind: "stderr", source: "one", timestamp: "2026-07-24T00:00:00Z", timestampQuality: "exact", text: "one" },
      { id: "same", kind: "stderr", source: "two", timestamp: "2026-07-24T00:00:01Z", timestampQuality: "exact", text: "two" }
    ]
  };
  assert.throws(() => parseBundle(malformed), BundleError);
  assert.throws(() => parseBundle("{"), BundleError);
});

test("a leading byte-order mark is accepted and stripped", async () => {
  const source = await readFile(new URL("../fixtures/oom.json", import.meta.url), "utf8");
  const bundle = parseBundle(`\uFEFF${source}`);
  assert.equal(bundle.format, "node-coroner.bundle.v1");
  assert.equal(analyseBundle(bundle).hypotheses[0].category, "out-of-memory");
  assert.throws(() => parseBundle(`{}\uFEFF`), BundleError);
});

test("environment-shaped and sensitive-key values are redacted with truthful disclosure", () => {
  const bundle = parseBundle({
    format: "node-coroner.bundle.v1",
    nodeVersion: "22.17.0",
    command: "node service.mjs",
    outcome: { exitCode: 1, signal: null },
    evidence: [{
      id: "diagnostic-1",
      kind: "diagnostic",
      source: "local report",
      timestamp: "2026-07-24T01:00:00.000Z",
      timestampQuality: "exact",
      data: {
        environment: { DATABASE_URL: "postgres://private" },
        apiKey: "plain-value-that-pattern-scanning-would-miss",
        nested: { password: "another-plain-value" }
      }
    }]
  });
  const report = analyseBundle(bundle);
  const rendered = JSON.stringify(report);
  assert.doesNotMatch(rendered, /postgres:\/\/private|plain-value/);
  assert.ok(report.sanitisation.categories.includes("environment values"));
  assert.ok(report.sanitisation.categories.includes("sensitive field"));
  assert.deepEqual(report.sanitisation.excludedByBundleContract, ["unselected files"]);
});

test("evidence identifiers and environment assignments are sanitised before JSON export", () => {
  const bundle = parseBundle({
    format: "node-coroner.bundle.v1",
    nodeVersion: "NODE_VERSION=22.17.0 PRIVATE_TOKEN=hidden-version",
    command: "node service.mjs",
    outcome: { exitCode: 1, signal: null },
    evidence: [{
      id: "/Users/private-account/evidence-1",
      kind: "stderr",
      source: "captured stderr",
      timestamp: "2026-07-24T01:00:00.000Z",
      timestampQuality: "exact",
      text:
        'DATABASE_URL=postgres://user:private-password@db.example.test/app customSecret="prefix \\"hidden value\\"" unhandled rejection'
    }]
  });
  const report = analyseBundle(bundle);
  const rendered = JSON.stringify(report);
  assert.doesNotMatch(
    rendered,
    /private-account|private-password|hidden value|hidden-version/
  );
  assert.equal(report.timeline[0].id, "evidence-1-redacted");
  assert.ok(report.hypotheses[0].supports.includes("evidence-1-redacted"));
  assert.ok(report.sanitisation.categories.includes("Unix path"));
  assert.ok(report.sanitisation.categories.includes("environment assignment"));
});

test("a zero exit remains successful when evidence supports a contradictory hypothesis", () => {
  const bundle = parseBundle({
    format: "node-coroner.bundle.v1",
    nodeVersion: "22.17.0",
    command: "node service.mjs",
    outcome: { exitCode: 0, signal: null },
    evidence: [{
      id: "stderr-1",
      kind: "stderr",
      source: "captured stderr",
      timestamp: "2026-07-24T01:00:00.000Z",
      timestampQuality: "exact",
      text: "FATAL ERROR: JavaScript heap out of memory"
    }]
  });
  const report = analyseBundle(bundle);
  assert.equal(
    report.observedOutcome.status,
    "successful-exit-with-contradictory-evidence"
  );
  assert.ok(report.hypotheses[0].contradicts.includes("The recorded exit code is zero."));
  assert.match(toText(report), /successful zero exit with contradictory/);
});

test("Markdown rendering neutralises imported HTML and active Markdown", () => {
  const report = analyseBundle(parseBundle({
    format: "node-coroner.bundle.v1",
    nodeVersion: "22.17.0",
    command: "node service.mjs",
    outcome: { exitCode: 1, signal: null },
    evidence: [{
      id: "![identifier](https://example.test/id)",
      kind: "stderr",
      source: "<script>alert(1)</script> ![source](https://example.test/source)",
      timestamp: "2026-07-24T01:00:00.000Z",
      timestampQuality: "exact",
      text: "<b>unhandled rejection</b> ![tracker](https://example.test/pixel)"
    }]
  }));
  const markdown = toMarkdown(report);
  assert.doesNotMatch(markdown, /<script>|<img|<b>/);
  assert.doesNotMatch(markdown, /!\[(?:identifier|source|tracker)\]\(https:/);
  assert.doesNotMatch(markdown, /https:\/\//);
  assert.match(markdown, /&lt;script&gt;/);
  assert.match(
    markdown,
    /&#33;&#91;tracker&#93;&#40;https&#58;\/\/example&#46;test\/pixel&#41;/
  );
});

test("Markdown evidence links show identifiers with punctuation as real characters", async () => {
  const report = analyseBundle(parseBundle({
    format: "node-coroner.bundle.v1",
    nodeVersion: "22.21.1",
    outcome: { exitCode: 1, signal: null },
    evidence: [{
      id: "stderr_1.log",
      kind: "stderr",
      source: "captured stderr",
      timestamp: "2026-07-24T01:00:00.000Z",
      timestampQuality: "exact",
      text: "unhandled rejection"
    }]
  }));
  const supporting = toMarkdown(report).split("\n").find((line) => line.startsWith("Supporting evidence:"));
  assert.doesNotMatch(supporting, /`[^`]*&#\d+;[^`]*`/);
  assert.match(supporting, /stderr&#95;1&#46;log/);
  const plain = toMarkdown(analyseBundle(await fixture("uncaught-exception")));
  assert.match(plain, /Supporting evidence: `stderr-1`\./);
});

test("the text report includes a sanitised evidence timeline", async () => {
  const text = toText(analyseBundle(await fixture("uncaught-exception")));
  assert.match(text, /^Evidence timeline:$/m);
  assert.match(
    text,
    /^ {2}2026-07-24T01:02:00\.000Z \[stderr-1\] captured stderr: Uncaught Exception: Error: order invariant failed {5}at submit \(\[redacted Unix path\]\)$/m
  );
  const coloured = toText(analyseBundle(stderrBundle("\u001b[31mFATAL ERROR: JavaScript heap out of memory\u001b[0m\nnext line")));
  assert.doesNotMatch(coloured, /\u001b/);
  assert.match(coloured, /captured stderr: .*heap out of memory.* next line$/m);
});
