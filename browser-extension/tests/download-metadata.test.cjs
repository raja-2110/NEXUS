const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const ts = require("typescript");
const vm = require("node:vm");

const sourcePath = path.join(__dirname, "../src/background/download-metadata.ts");
const source = fs.readFileSync(sourcePath, "utf8");
const compiled = ts.transpileModule(source, {
  compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022 },
}).outputText;
const sandbox = { exports: {} };
vm.runInNewContext(compiled, sandbox);
const { getDownloadExtension } = sandbox.exports;

assert.equal(getDownloadExtension("/home/alice/Downloads/README"), "");
assert.equal(getDownloadExtension("C:\\Users\\Alice\\Downloads\\README"), "");
assert.equal(getDownloadExtension("/home/alice/archive.with.dots/README"), "");
assert.equal(getDownloadExtension("/home/alice/Downloads/Report.PDF"), "pdf");
assert.equal(getDownloadExtension("/home/alice/Downloads/.profile"), "");
assert.equal(getDownloadExtension("/tmp/file.invalid-extension-that-is-too-long"), "");

console.log("Download metadata privacy tests passed");
