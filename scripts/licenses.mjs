// Collects the licenses of everything that is built into the program:
// node scripts/licenses.mjs THIRD-PARTY-LICENSES.txt
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";

const TARGET = "x86_64-pc-windows-msvc";
const cargo = (...args) =>
  execFileSync("cargo", [...args, "--locked"], { encoding: "utf8", maxBuffer: 1 << 28 });

const output = process.argv[2];
if (!output) throw new Error("Give the name of the file to write");

const metadata = JSON.parse(cargo("metadata", "--format-version", "1", "--filter-platform", TARGET));
const tree = cargo("tree", "-e", "normal", "--target", TARGET, "--prefix", "none", "-f", "{p}");
const used = new Set(tree.split("\n").map((line) => line.trim().split(" ").slice(0, 2).join(" ")));

const texts = new Map(); // License text to the packages that have it.
const without = [];
let count = 0;
for (const p of metadata.packages) {
  const id = `${p.name} v${p.version}`;
  if (!used.has(id) || p.name === "harscope") continue;
  count++;
  const root = path.dirname(p.manifest_path);
  const find = (folder, pattern) =>
    fs.existsSync(folder)
      ? fs.readdirSync(folder, { withFileTypes: true })
          .filter((entry) => entry.isFile() && pattern.test(entry.name))
          .map((entry) => path.join(folder, entry.name))
      : [];
  const files = [
    ...find(root, /^(licen[sc]e|copying|notice|unlicense|copyright)/i),
    ...find(path.join(root, "LICENSES"), /./),
    ...find(path.join(root, "fonts"), /\.txt$/i),
  ];
  if (files.length === 0) {
    const authors = p.authors.map((a) => a.replace(/\s*<.*>/, "")).join(", ") || "its contributors";
    without.push(`  ${id} (${p.license}) ${p.repository ?? ""} by ${authors}`);
  }
  for (const file of files) {
    const text = fs.readFileSync(file, "utf8").replaceAll("\r\n", "\n").trim();
    texts.set(text, (texts.get(text) ?? new Set()).add(`${id} (${p.license})`));
  }
}
if (count === 0) throw new Error("Found no packages");

const parts = [
  "HarScope includes the following third-party software.",
  "It also includes the Rust standard library (MIT OR Apache-2.0), https://github.com/rust-lang/rust",
];
if (without.length > 0) {
  parts.push(
    "",
    "These packages name their license but ship no license text. The standard texts of the licenses are below.",
    ...without,
  );
}
for (const [text, packages] of texts) {
  parts.push("", "=".repeat(78), ...packages, "-".repeat(78), text);
}
fs.writeFileSync(output, parts.join("\n") + "\n");
console.log(`${count} packages, ${texts.size} license texts, ${without.length} without a text`);
