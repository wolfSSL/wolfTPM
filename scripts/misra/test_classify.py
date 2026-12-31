#!/usr/bin/env python3
"""Self-test for classify.py: each kind of bad input must be caught."""

import collections
import copy
import json
from pathlib import Path
import re
import tempfile
import unittest
from unittest import mock

import classify
from classify import Finding

POLICY = {
    "deviations": [
        {"id": "D-1", "category": "Required", "reason": "test", "risk": "test",
         "enums": "wolftpm/tpm2.h", "names": ["TPM_ALG_RSA"],
         "rules": {"10.3": None}},
        {"id": "D-2", "category": "Required", "reason": "test", "risk": "test",
         "rules": {"18.6": 1}}],
    "false_positives": [{"tool": "codeql", "rule": "21.18",
                         "path": "src/tpm2_wrap.c", "function": "f",
                         "first": 10, "last": 20,
                         "reports": ["reads 4 of 8: copy();"]}],
}
CLEAN = [
    Finding("cppcheck", "10.3", "src/tpm2.c", 5, "text: alg = TPM_ALG_RSA;"),
    Finding("codeql", "10.3", "wolftpm/tpm2.h", 6, "text: TPM_ALG_RSA"),
    Finding("codeql", "18.6", "src/tpm2.c", 7, ""),
    Finding("codeql", "21.18", "src/tpm2_wrap.c", 15, "reads 4 of 8: copy();"),
]
RULES = [{"id": "c/init", "properties": {"tags": ["external/misra/id/rule-9-1"]}},
         {"id": "c/heap", "properties": {"tags": ["external/misra/id/dir-4-12"]}}]
RULES += [{"id": rule, "properties": {
    "tags": ["external/misra/id/rule-" + rule.replace(".", "-")]}}
          for rule in sorted(classify.CHECKED - {"9.1"})]
FILE = {"artifactLocation": {"uri": "src/tpm2.c"}}
RESULT = [
    {"ruleId": "c/init", "message": {"text": "text\nmore"}, "locations": [
        {"physicalLocation": dict(FILE, region={"startLine": 3})}]},
    {"ruleId": "c/heap", "message": {"text": "text"}, "locations": [
        {"physicalLocation": FILE}]},
]


class TestClassify(unittest.TestCase):
    def problems(self, findings):
        return classify.classify(findings, copy.deepcopy(POLICY))[0]

    def sarif(self, runs, rules=None):
        tool = {"driver": {}, "extensions": [{"rules": rules or RULES}]}
        report = {"runs": [{"tool": tool, "results": run} for run in runs]}
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "r.sarif"
            path.write_text(json.dumps(report), encoding="utf-8")
            return list(classify.read_sarif(path))

    def test_clean(self):
        self.assertEqual(self.problems(CLEAN), [])

    def test_mandatory_fails(self):
        bad = Finding("codeql", "9.1", "src/tpm2.c", 1, "")
        self.assertIn("Mandatory rule 9.1", self.problems(CLEAN + [bad])[0])

    def test_undocumented_rule_fails(self):
        bad = Finding("cppcheck", "15.3", "src/tpm2.c", 1, "")
        self.assertIn("undocumented rule 15.3", self.problems(CLEAN + [bad])[0])

    def test_analyzer_error_fails(self):
        bad = Finding("cppcheck", "uninitvar", "src/tpm2.c", 1, "")
        self.assertIn("uninitvar", self.problems(CLEAN + [bad])[0])

    def test_new_site_over_limit_fails(self):
        bad = Finding("codeql", "18.6", "src/tpm2.c", 8, "")
        self.assertIn("2 findings, 1 are", self.problems(CLEAN + [bad])[0])

    def test_conversion_without_a_covered_name_fails(self):
        bad = Finding("codeql", "10.3", "src/tpm2.c", 5, "text: size")
        self.assertIn("undocumented rule 10.3", self.problems(CLEAN + [bad])[0])

    def test_cppcheck_takes_the_reason_codeql_gives(self):
        same = Finding("cppcheck", "10.3", "wolftpm/tpm2.h", 6, "text: x;")
        self.assertEqual(self.problems(CLEAN + [same]), [])
        self.assertIn("undocumented rule 10.3", self.problems(
            CLEAN + [same._replace(line=7)])[0])

    def test_enum_without_a_covered_name_fails(self):
        bad = Finding("codeql", "10.3", "src/tpm2.c", 9,
                      "Assignment of essentially Enum Type value: hashType")
        self.assertIn("undocumented rule 10.3", self.problems(CLEAN + [bad])[0])

    def test_same_line_from_both_tools_counts_once(self):
        same = Finding("cppcheck", "18.6", "src/tpm2.c", 7, "")
        self.assertEqual(self.problems(CLEAN + [same]), [])

    def test_stale_deviation_fails(self):
        self.assertIn("no finding left", self.problems(CLEAN[:2] + CLEAN[3:])[0])

    def test_false_positive_is_narrow(self):
        for change in {"line": 21}, {"text": "reads 5 of 8: copy();"}:
            bad = CLEAN[3]._replace(**change)
            problems = self.problems(CLEAN + [bad])
            self.assertEqual(len(problems), 1)
            self.assertIn("Mandatory rule 21.18", problems[0])

    def test_unused_false_positive_fails(self):
        self.assertIn("no longer reported", self.problems(CLEAN[:3])[0])

    def test_out_of_scope_ignored(self):
        other = Finding("cppcheck", "9.1", "src/fwtpm/fwtpm.c", 1, "")
        self.assertEqual(self.problems(CLEAN + [other]), [])

    def test_broken_cppcheck_rejected(self):
        line = "src/tpm2.c:1:1: style: misra violation (%s) [misra-c2012-9.1]\n"
        for text in ("", "src/tpm2.c:1:1: error: Bailing out [x]\n",
                     line % "use --rule-texts=<file> to get proper output",
                     line % "rule-texts-file not found: rules.cfg"):
            with tempfile.TemporaryDirectory() as tmp:
                path = Path(tmp) / "r.txt"
                path.write_text(text, encoding="utf-8")
                with self.assertRaises(ValueError):
                    list(classify.read_cppcheck(path))

    def test_second_false_positive_in_a_function_goes_stale(self):
        policy = copy.deepcopy(POLICY)
        policy["false_positives"].append(
            dict(policy["false_positives"][0], rule="17.4"))
        problems = classify.classify(CLEAN, policy)[0]
        self.assertEqual(len(problems), 1)
        self.assertIn("rule 17.4 is no longer reported", problems[0])

    def test_sarif(self):
        with mock.patch.object(classify, "source", return_value="code"):
            self.assertEqual(self.sarif([RESULT]), [
                Finding("codeql", "9.1", "src/tpm2.c", 3, "more: code"),
                Finding("codeql", "9.1", "src/tpm2.c", 3, "text: code"),
                Finding("codeql", "Dir 4.12", "src/tpm2.c", 1, "text: code")])

    def test_source_is_the_flagged_code(self):
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "src").mkdir()
            (Path(tmp) / "src/tpm2.c").write_text(
                "one\n  a = b +\n      c;\n", encoding="utf-8")
            with mock.patch.object(classify, "ROOT", Path(tmp)):
                source = classify.source
                self.assertEqual(source("src/tpm2.c", 2), "a = b +")
                self.assertEqual(source("src/tpm2.c", 2, 3, 2, 4), "a")
                self.assertEqual(source("src/tpm2.c", 2, 7, 3, 8), "b + c")
                self.assertEqual(source("lib/other.c", 2), "")

    def test_enumerators(self):
        names = classify.enumerators("wolftpm/tpm2.h")
        self.assertLess({"TPM_ALG_RSA", "TPMA_OBJECT_decrypt"}, names)
        self.assertTrue(names.isdisjoint({"defined", "int", "UINT32"}))

    def test_bad_sarif_rejected(self):
        unmapped = [dict(RESULT[0], ruleId="c/other")]
        for runs in ([], [[]], [RESULT, RESULT], [RESULT + unmapped]):
            with self.assertRaises(ValueError):
                self.sarif(runs)

    def test_unchecked_mandatory_rule_rejected(self):
        for rule in RULES:
            if rule["id"] == "c/heap":
                continue
            rest = [other for other in RULES if other is not rule]
            with self.assertRaisesRegex(ValueError, "did not check Mandatory"):
                self.sarif([RESULT[1:]], rest)

    @staticmethod
    def section(lang, title):
        text = (classify.ROOT / classify.DOCS[lang]).read_text(encoding="utf-8")
        return text.split(f"\n## {title}\n")[1].split("\n## ")[0]

    def test_docs_list_every_mandatory_rule(self):
        for lang, title in ("", "Mandatory rules"), ("_ja", "必須ルール"):
            rows = re.findall(r"^\| (\d[\d., ]*) \|",
                              self.section(lang, title), re.M)
            rules = [rule for row in rows for rule in row.split(", ")]
            self.assertEqual(sorted(rules), sorted(classify.CHECKED))

    def test_docs_fall_back_to_english(self):
        policy = copy.deepcopy(POLICY)
        policy["deviations"][0]["risk_ja"] = "translated"
        rows = classify.required_table(policy, "_ja")
        self.assertIn("ルール", rows[0])
        self.assertEqual(rows[2:], ["| D-1 | 10.3 | test | translated |",
                                    "| D-2 | 18.6 (1) | test | test |"])

    def test_docs_plans_match(self):
        count = r"^\|[^|]+(\| \d+ \| .*)$"
        plans = [re.findall(count, self.section(lang, title), re.M)[1:]
                 for lang, title in (("", "Enforcement plan"),
                                     ("_ja", "適用計画"))]
        self.assertEqual(len(plans[0]), 4)
        self.assertEqual(*plans)

    def test_docs_plan_covers_every_guideline(self):
        section = self.section("", "Enforcement plan")
        rows = re.findall(r"^\| ([^|]+) \| (\d+) \| ([^|]+) \|", section, re.M)
        self.assertEqual(sum(int(row[1]) for row in rows), 175)
        listed = []
        for tool, count, names in rows[1:]:
            listed += names.split(", ")
            self.assertEqual(int(count), len(names.split(", ")), tool)
            if tool == "Manual review":
                self.assertEqual(set(names.split(", ")), classify.REVIEW)
        self.assertEqual(len(set(listed)), len(listed))
        self.assertLess(set(listed), set(classify.GUIDELINES))

    def test_summary_covers_every_guideline(self):
        rows = classify.summary_table(classify.load_policy())[2:]
        cells = [row.strip("| ").split(" | ") for row in rows]
        listed = [rule for row in cells for rule in row[3].split(", ")]
        self.assertEqual(sorted(listed), sorted(classify.GUIDELINES))
        self.assertEqual(len(listed), 175)
        count = collections.Counter(map(classify.category, listed))
        self.assertEqual(count, {"Mandatory": 16, "Required": 120,
                                 "Advisory": 39})

    def load_with(self, rule):
        policy = json.loads(classify.POLICY.read_text(encoding="utf-8"))
        policy["deviations"][0]["rules"] = {rule: None}
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "p.json"
            path.write_text(json.dumps(policy), encoding="utf-8")
            with mock.patch.object(classify, "POLICY", path):
                classify.load_policy()

    def test_mandatory_cannot_be_deviated(self):
        for rule in classify.MANDATORY:
            with self.assertRaisesRegex(ValueError, "is Mandatory"):
                self.load_with(rule)

    def test_wrong_category_rejected(self):
        for rule in ("15.5", "Dir 4.6", "1.9"):
            with self.assertRaisesRegex(ValueError, "is not Required"):
                self.load_with(rule)

    def test_real_policy_loads(self):
        for entry in classify.load_policy()["false_positives"]:
            path = classify.ROOT / entry["path"]
            lines = path.read_text(encoding="utf-8").splitlines()
            self.assertIn(entry["function"], lines[entry["first"] - 1])
            self.assertEqual(lines[entry["last"] - 1], "}")


if __name__ == "__main__":
    unittest.main()
