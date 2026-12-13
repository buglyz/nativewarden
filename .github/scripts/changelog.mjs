// Prints one version's section of CHANGELOG.md, without its heading: the release notes a
// release publishes on GitHub and in the update lists the apps read (see AGENTS.md, Changelog).
//
//   node .github/scripts/changelog.mjs 1.2.0
//       The section `## [1.2.0] - YYYY-MM-DD`. Fails if there is none, it has no date, or it
//       is empty, so a version is never released without notes.
//
//   node .github/scripts/changelog.mjs Unreleased
//       The section `## [Unreleased]`, or nothing if there is none: a release commit leaves
//       none, and the first change after it that users notice adds it.

import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

function fail(message) {
  console.error(`::error file=CHANGELOG.md::${message}`);
  process.exit(1);
}

const wanted = process.argv[2];
if (!wanted || !(wanted === "Unreleased" || /^\d+\.\d+\.\d+$/.test(wanted))) {
  fail("Give a version, as 1.2.0, or Unreleased.");
}

const file = fileURLToPath(new URL("../../CHANGELOG.md", import.meta.url));
const lines = readFileSync(file, "utf8").split(/\r?\n/);
const heading = /^## \[([^\]]+)\](?: - (\d{4}-\d{2}-\d{2}))?\s*$/;

const starts = [];
lines.forEach((line, at) => {
  const found = heading.exec(line);
  if (found) starts.push({ at, name: found[1], date: found[2] });
});
const sections = starts.filter((start) => start.name === wanted);
if (sections.length === 0 && wanted === "Unreleased") process.exit(0);
if (sections.length === 0) fail(`There is no "## [${wanted}]" section.`);
if (sections.length > 1) fail(`There is more than one "## [${wanted}]" section.`);
const [section] = sections;
if (wanted !== "Unreleased" && !section.date) fail(`"## [${wanted}]" has no date; write it as "## [${wanted}] - YYYY-MM-DD".`);

const body = [];
for (const line of lines.slice(section.at + 1)) {
  if (line.startsWith("## ")) break;
  body.push(line);
}
const text = body.join("\n").trim();
if (!text && wanted !== "Unreleased") fail(`"## [${wanted}]" is empty.`);
if (text) process.stdout.write(`${text}\n`);
