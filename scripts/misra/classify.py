#!/usr/bin/env python3
"""Judge MISRA C:2012 analyzer reports against deviations.json.

Usage: classify.py REPORT...    cppcheck text (*.txt) and CodeQL SARIF (*.sarif)
       classify.py --docs       rewrite the tables in the English and Japanese
                                misra-compliance.md

Fails on any Mandatory finding, any finding with no deviation, any deviation
that no longer matches a finding, any CodeQL report that leaves out a Mandatory
rule, and any report from a broken analyzer run.
"""

import collections
import hashlib
import json
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parent.parent.parent
POLICY = ROOT / "scripts/misra/deviations.json"
# The key is the suffix of a record's text in that language
DOCS = {"": "docs/misra-compliance.md", "_ja": "docs/ja/misra-compliance.md"}
JAPANESE = {
    "Rules": "ルール", "Where and why": "対象と理由",
    "Risk and control": "リスクと対策", "Why": "理由", "Category": "分類",
    "Status": "状態", "Count": "数", "Guidelines": "ガイドライン",
    "Mandatory": "必須", "Required": "必要", "Advisory": "推奨",
    "Compliant": "準拠", "Deviations": "逸脱あり", "Violations": "違反あり",
    "Not assessed": "未評価",
}
SCOPE = re.compile(r"(src/tpm[^/]*\.c|wolftpm/[^/]+\.h|hal/tpm_io\.[ch])$")
# Mandatory in MISRA C:2012 with Amendments 1 and 2. CodeQL must run them all.
CHECKED = frozenset("""9.1 12.5 13.6 17.3 17.4 17.6 19.1 21.13 21.17 21.18
    21.19 21.20 22.2 22.4 22.5 22.6""".split())
# The rest are Mandatory in later amendments. None of these can be deviated.
MANDATORY = CHECKED | frozenset("""7.5 9.7 17.9 18.10 21.22 22.12 22.14
    22.20""".split())
# How many rules each section of MISRA C:2012 has, with Amendments 1 and 2
SECTIONS = (4, 7, 2, 2, 9, 2, 4, 14, 5, 8, 9, 5, 6, 4, 7, 7, 8, 8, 2, 14, 21, 10)
GUIDELINES = [f"{section}.{number}"
              for section, count in enumerate(SECTIONS, 1)
              for number in range(1, count + 1)]
GUIDELINES += [f"Dir {section}.{number}" for section, count in
               ((1, 1), (2, 1), (3, 1), (4, 14))
               for number in range(1, count + 1)]
ADVISORY = frozenset("""1.2 2.3 2.4 2.5 2.6 2.7 4.2 5.9 8.7 8.9 8.11 8.13 10.5
    11.4 11.5 12.1 12.3 12.4 13.3 13.4 15.1 15.4 15.5 17.5 17.8 18.4 18.5 19.2
    20.1 20.5 20.10 21.12""".split()) | frozenset(
        f"Dir 4.{number}" for number in (2, 4, 5, 6, 8, 9, 13))
# No tool checks these
REVIEW = frozenset("Dir " + number for number in
                   ("1.1", "3.1", "4.1", "4.9", "4.13", "4.14"))
CPPCHECK_RE = re.compile(r"([^:]+):(\d+):\d+: (\w+): (.*) \[([\w.-]+)\]$")
BROKEN_RE = re.compile(r"Failed to execute addon|Bailing out|"
                       r"preprocessorErrorDirective|syntaxError|internalError")

ENUM_RE = re.compile(r"\benum\b[^{;()]*\{(.*?)\}", re.S)

Finding = collections.namedtuple("Finding", "tool rule path line text")


def source(path, line, column=1, last=None, end=None):
    """The source text that an analyzer points at, on one line."""
    if not SCOPE.match(path):
        return ""
    lines = (ROOT / path).read_text(encoding="utf-8").splitlines()
    lines = lines[line - 1:last or line]
    if end is not None:
        lines[-1] = lines[-1][:end - 1]
    lines[0] = lines[0][column - 1:]
    return " ".join(part.strip() for part in lines)


def read_cppcheck(path):
    text = path.read_text(encoding="utf-8")
    if BROKEN_RE.search(text) or "misra-c2012-" not in text:
        raise ValueError(f"{path}: cppcheck did not finish cleanly")
    # With one text for all rules, cppcheck reports one finding per line
    if "rule-texts=<file>" in text or "rule-texts-file not found" in text:
        raise ValueError(f"{path}: cppcheck ran without a rule text file")
    for line in text.splitlines():
        match = CPPCHECK_RE.match(line)
        # misra-config: the addon could not size an array, not a finding
        if match is None or match[5] == "misra-config":
            continue
        rule = match[5].removeprefix("misra-c2012-")
        # cppcheck's own errors cover Mandatory rules the addon leaves out
        if rule != match[5] or match[3] == "error":
            line = int(match[2])
            yield Finding("cppcheck", rule, match[1], line,
                          f"{match[4]}: {source(match[1], line)}")


def read_sarif(path):
    runs = json.loads(path.read_text(encoding="utf-8"))["runs"]
    if len(runs) != 1 or not runs[0]["results"]:
        raise ValueError(f"{path}: expected one CodeQL run with results")
    run = runs[0]
    rules = {}
    tool = run["tool"]
    for part in [tool["driver"]] + tool.get("extensions", []):
        for rule in part.get("rules", []):
            for tag in rule["properties"]["tags"]:
                match = re.search(r"/id/(rule|dir)-(\d+)-(\d+)$", tag)
                if match:
                    name = f"{match[2]}.{match[3]}"
                    rules[rule["id"]] = ("Dir " if match[1] == "dir" else "") + name
    missing = CHECKED.difference(rules.values())
    if missing:
        raise ValueError(f"{path}: CodeQL did not check Mandatory rules "
                         + ", ".join(sorted(missing)))
    for result in run["results"]:
        if result["ruleId"] not in rules:
            raise ValueError(f"{path}: {result['ruleId']} has no MISRA rule")
        where = result["locations"][0]["physicalLocation"]
        name = where["artifactLocation"]["uri"]
        region = where.get("region", {})
        line = region.get("startLine", 1)
        code = source(name, line, region.get("startColumn", 1),
                      region.get("endLine"), region.get("endColumn"))
        # CodeQL puts all it found at one place in one result, a line for each
        for text in sorted(set(result["message"]["text"].splitlines())):
            yield Finding("codeql", rules[result["ruleId"]], name, line,
                          f"{text}: {code}")


def category(rule):
    if rule in CHECKED:
        return "Mandatory"
    return "Advisory" if rule in ADVISORY else "Required"


def enumerators(path):
    """The names that the enums in a header define."""
    text = (ROOT / path).read_text(encoding="utf-8")
    text = re.sub(r"/\*.*?\*/", "", text, flags=re.S)
    text = re.sub(r"^\s*#(.*\\\n)*.*$", "", text, flags=re.M)
    return {match[1] for body in ENUM_RE.findall(text)
            for match in re.finditer(r"(?:^|,)\s*(\w+)", body)}


def function_body(entry):
    """Source text of a function, from its name to the closing brace."""
    text = (ROOT / entry["path"]).read_text(encoding="utf-8")
    match = re.search(r"^\w[^\n;]*\b" + re.escape(entry["function"])
                      + r"\([^;{]*\)\n\{.*?^\}\n", text, re.M | re.S)
    if match is None:
        raise ValueError(f"{entry['path']}: {entry['function']} not found")
    first = text.count("\n", 0, match.start()) + 1
    return match[0], first, first + match[0].count("\n") - 1


def load_policy():
    policy = json.loads(POLICY.read_text(encoding="utf-8"))
    seen = set()
    for entry in policy["deviations"]:
        for rule in entry["rules"]:
            if rule in MANDATORY:
                raise ValueError(f"{entry['id']}: rule {rule} is Mandatory")
            if rule in seen:
                raise ValueError(f"{entry['id']}: rule {rule} is listed twice")
            if rule not in GUIDELINES or category(rule) != entry["category"]:
                raise ValueError(f"{entry['id']}: {rule} is not "
                                 f"{entry['category']} in this edition")
            seen.add(rule)
        if "enums" in entry:
            entry["names"] = enumerators(entry["enums"]).union(entry["names"])
    for entry in policy["false_positives"]:
        body, entry["first"], entry["last"] = function_body(entry)
        digest = hashlib.sha256(body.encode("utf-8")).hexdigest()
        if digest != entry["sha256"]:
            raise ValueError(f"{entry['function']} changed: review rule "
                             f"{entry['rule']} again, then record {digest}")
    return policy


def uses_name(item, entry):
    """True if the code uses a name that the deviation covers."""
    return not set(entry["names"]).isdisjoint(re.findall(r"\w+", item.text))


def classify(findings, policy):
    """Return (problems, count of deviated findings)."""
    problems = []
    lines = collections.defaultdict(set)
    allowed = {rule: entry for entry in policy["deviations"]
               for rule in entry["rules"]}
    used = set()
    findings = sorted(set(findings))
    # cppcheck reports only a line, so CodeQL's reason holds for that line too
    named = {item[1:4] for item in findings
             if "names" in allowed.get(item.rule, ())
             and uses_name(item, allowed[item.rule])}
    for item in findings:
        if not SCOPE.match(item.path):
            continue
        entry = next((e for e in policy["false_positives"]
                      if (e["tool"], e["rule"], e["path"]) == item[:3]
                      and e["first"] <= item.line <= e["last"]
                      and item.text in e["reports"]), None)
        if entry is not None:
            used.add((entry["function"], entry["rule"], item.text))
        elif item.rule in allowed and (
                "names" not in allowed[item.rule]
                or uses_name(item, allowed[item.rule])
                or (item.tool == "cppcheck" and item[1:4] in named)):
            lines[item.rule].add((item.path, item.line))
        else:
            kind = "Mandatory" if item.rule in MANDATORY else "undocumented"
            problems.append(f"{item.path}:{item.line}: {kind} rule "
                            f"{item.rule} ({item.tool}): {item.text}")
    for rule, entry in allowed.items():
        found = len(lines[rule])
        limit = entry["rules"][rule]
        if found == 0:
            problems.append(f"{entry['id']}: rule {rule} has no finding left, "
                            "remove it")
        elif limit is not None and found > limit:
            where = ", ".join(f"{p}:{n}" for p, n in sorted(lines[rule]))
            problems.append(f"{entry['id']}: rule {rule} has {found} findings, "
                            f"{limit} are documented: {where}")
    for entry in policy["false_positives"]:
        for text in entry["reports"]:
            if (entry["function"], entry["rule"], text) not in used:
                problems.append(f"{entry['function']}: rule {entry['rule']} is "
                                "no longer reported, remove it from the false "
                                f"positive: {text}")
    return problems, {rule: len(found) for rule, found in lines.items()}


def told(entry, key, lang):
    return entry.get(key + lang, entry[key])


# The PDF takes its column widths from the dashes in a table's second row
def table_row(cells, lang=""):
    if lang:
        cells = [JAPANESE.get(cell, cell) for cell in cells]
    return "| " + " | ".join(cells) + " |"


def required_table(policy, lang=""):
    rows = [table_row(["ID", "Rules", "Where and why", "Risk and control"],
                      lang), "|---|------|---------------|-------------|"]
    rows += [table_row([entry["id"], limits(entry),
                        told(entry, "reason", lang), told(entry, "risk", lang)])
             for entry in policy["deviations"]
             if entry["category"] == "Required"]
    return rows


def advisory_table(policy, lang=""):
    rows = [table_row(["ID", "Rules", "Why"], lang),
            "|---|----------|--------------------|"]
    rows += [table_row([entry["id"], limits(entry),
                        told(entry, "reason", lang)])
             for entry in policy["deviations"]
             if entry["category"] == "Advisory"]
    return rows


def limits(entry):
    return ", ".join(rule if limit is None else f"{rule} ({limit})"
                     for rule, limit in entry["rules"].items())


def summary_table(policy, lang=""):
    deviated = {rule for entry in policy["deviations"]
                for rule in entry["rules"]}
    groups = collections.defaultdict(list)
    for rule in GUIDELINES:
        if rule in deviated:
            status = {"Required": "Deviations",
                      "Advisory": "Violations"}[category(rule)]
        else:
            status = "Not assessed" if rule in REVIEW else "Compliant"
        groups[category(rule), status].append(rule)
    rows = [table_row(["Category", "Status", "Count", "Guidelines"], lang),
            "|-----|-----|---|----------------------|"]
    for name in ("Mandatory", "Required", "Advisory"):
        for status in ("Compliant", "Deviations", "Violations", "Not assessed"):
            rules = groups[name, status]
            if rules:
                rows.append(table_row([name, status, str(len(rules)),
                                       ", ".join(rules)], lang))
    return rows


def docs_with_tables(policy, lang):
    text = (ROOT / DOCS[lang]).read_text(encoding="utf-8")
    for name, table in (("required", required_table),
                        ("advisory", advisory_table),
                        ("summary", summary_table)):
        begin, end = f"<!-- {name}:begin -->\n", f"<!-- {name}:end -->\n"
        before, rest = text.split(begin)
        after = rest.split(end)[1]
        rows = "\n".join(table(policy, lang)) + "\n"
        text = before + begin + rows + end + after
    return text


def main(args):
    policy = load_policy()
    if args == ["--docs"]:
        for lang, page in DOCS.items():
            text = docs_with_tables(policy, lang)
            (ROOT / page).write_text(text, encoding="utf-8")
        return 0
    findings = []
    for path in map(Path, args):
        read = read_sarif if path.suffix == ".sarif" else read_cppcheck
        findings.extend(read(path))
    problems, counts = classify(findings, policy)
    for lang, page in DOCS.items():
        text = (ROOT / page).read_text(encoding="utf-8")
        if docs_with_tables(policy, lang) != text:
            problems.append(f"{page} is out of date, run "
                            "scripts/misra/classify.py --docs")
    for problem in problems:
        print(problem)
    print(f"{len(problems)} problems. {sum(counts.values())} documented "
          f"findings over {len(counts)} rules, "
          f"{len(policy['false_positives'])} false positives.")
    return 1 if problems else 0


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv[1:]) if len(sys.argv) > 1 else __doc__)
    except (OSError, ValueError, LookupError) as error:
        sys.exit(f"MISRA classifier error: {error}")
