import json
import unittest
from dataclasses import replace
from pathlib import Path

from observer import Observation, Observer
from session import Session
from replay import benchmark, qualify, reference, workload


class ConvergenceTests(unittest.TestCase):
    def test_golden_replay(self):
        golden = json.loads(Path(__file__).with_name("expected.json").read_text())
        result = qualify(tuple(workload()))
        self.assertEqual(result, golden)
        self.assertEqual(result["observations"], 1000)
        self.assertEqual(result["stale_control"], 272)
        self.assertEqual(result["blocked"], 50)

    def test_each_relevant_input_invalidates(self):
        initial = Observation()
        for change in (dict(session=2), dict(source="Terminal B"), dict(step=4),
                       dict(hidden=True), dict(project="Breakwater")):
            with self.subTest(change=change):
                observer = Observer()
                observer.observe(initial)
                changed = replace(initial, **change)
                self.assertEqual(observer.observe(changed), ("built", reference(changed)))
                self.assertEqual(observer.observe(initial), ("built", reference(initial)))

    def test_private_fields_excluded(self):
        observer = Observer()
        event = Observation(hidden=True)
        _, first = observer.observe(event)
        self.assertEqual(first.project, "[hidden]")
        other = replace(event, project="Other", scratch="discard")
        self.assertEqual(observer.observe(other), ("reused", first))
        for field in (event.project, other.project, event.scratch, other.scratch):
            self.assertNotIn(field, repr(vars(observer)))

    def test_denial_precedes_lookup_and_evicts(self):
        observer = Observer()
        for value in (False, None, 1, "yes"):
            event = Observation()
            observer.observe(event)
            self.assertEqual(observer.observe(replace(event, allowed=value)), ("blocked", None))
            self.assertEqual(observer.observe(event)[0], "built")

    def test_preview_controls(self):
        session = Session()
        self.assertEqual(session.update("repeat")[0], "built")
        self.assertEqual(session.update("repeat")[0], "reused")
        self.assertEqual(session.update("privacy")[1].project, "[hidden]")
        self.assertEqual(session.update("source")[1].source, "Terminal B")
        self.assertEqual(session.update("access"), ("blocked", None))
        self.assertEqual(session.update("advance"), ("blocked", None))
        self.assertEqual(session.update("access")[0], "built")
        self.assertEqual(session.event.session, 2)
        self.assertEqual(session.update("advance")[1].stage, "Test")

    def test_benchmark_separates_timings(self):
        events = tuple(workload())
        report = benchmark(events, 2)
        self.assertEqual(set(report["pass_ns"]), {"fresh", "cached"})
        for samples in report["pass_ns"].values():
            self.assertEqual(len(samples), 2)
        self.assertNotIn("pass_ns", qualify(events))


if __name__ == "__main__":
    unittest.main()
