"""Check new citations against approved replays while preserving the original judgment."""
import argparse
import ctypes
import json
from pathlib import Path
import runpy
import shutil


def sibling(name):
    return runpy.run_path(str(Path(__file__).with_name(name)))


image = sibling("test-image-followup.py")
irp = sibling("test-irp-followup.py")
sha, encode, saved = image["sha"], image["encode"], image["saved"]
inspect = sibling("validate-public-content.py")["inspect"]
support = sibling("followup-test-support.py")


def private(raw):
    assert "private-evidence-bundle" in {row["rule"] for row in inspect("renamed.txt", raw)}


def inputs(args, work, family, case, producer, run):
    root = work / "private counts"
    if family == "image":
        artifacts = work / "artifacts"
        shutil.copytree(args.slices / ("sweep_" + case), artifacts)
        full = artifacts / "image-sweeps" / "sweep-7-1.knsweep"
        source = full.with_name("partial.knsweep")
        payload = json.loads(full.read_bytes())["payload"]
        assert len(payload["slices"]) == 2
        source.write_bytes(image["manifest"](dict(payload, slices=payload["slices"][1:],
                                                  retained_entries="1", missing_entries="1")))
        parts = root, source, full, artifacts
        proof = json.loads(run(producer, "--offline", "!kmon", "replay-image", full, "/json"))["proof"]
        digest = sha(encode(proof))
        verdict, compared, changed, excluded, unreadable = image["CASES"][case]
        observation = dict(extent_bytes="8192", compared_bytes=str(compared), excluded_bytes=str(excluded),
                           unreadable_bytes=str(unreadable), unobserved_bytes="0", changed_bytes=str(changed),
                           reference_qualified=True)
        facts = {image["MATCH"]: (verdict, image["POINTERS"])}
    else:
        work.mkdir()
        ref, = args.irps.glob("irp-reference-*.knblob")
        ref = Path(shutil.copyfile(ref, work / ref.name))
        raw = args.irps / f"case-{case}.knirp"
        source = Path(shutil.copyfile(raw, work / raw.name))
        publication = work / "published.knirp"
        run(args.publisher, "--publish-irp", source, publication)
        parts = root, publication, ref if int(json.loads(source.read_bytes())["reference_captured_bytes"]) else "none"
        recorded = raw.with_suffix(".knirp.knclaims").read_bytes()
        report = json.loads(recorded)
        digest = sha(recorded)
        counts = {k: report[k] for k in ("claims_possible", "claims_emitted", "claims_omitted")}
        counts.update(report["counts"])
        observation = dict(recorded_claims=counts)
        facts = {}
        for name, fields in irp["FIELDS"].items():
            positive = int(counts[fields[-1]]) > 0
            facts[name] = ("supported" if positive else "refuted", ["/recorded_claims/" + f for f in fields])
    encrypted = args.efs and case in ("modified", 21)
    flags = [] if encrypted else ["/acl-only"]
    status = run(producer, "--offline", "!kmon", f"redact-{family}", source, root, *flags, "/json")
    assert json.loads(status)["status"] == "ready"
    if encrypted:
        assert all(ctypes.windll.kernel32.GetFileAttributesW(str(p)) & 0x4000 for p in (root, *root.iterdir()))
    return parts, digest, observation, facts


def expected_resolution(family, report, receipt, digest, observation, facts):
    pin = sha(encode(receipt["request"]))
    assert receipt["review_sha256"] == pin
    proof = "restored_proof_sha256" if family == "image" else "recorded_report_sha256"
    assert receipt[proof] == digest
    old = {row["claim"]: row for row in report["checks"]}
    prefix = f"kn.{family}_followup_fact.v1\n{pin}\n{digest}\n"
    pointers = {}
    updates = []
    for name, (verdict, fields) in facts.items():
        if old and name not in old:
            continue
        original = None
        unresolved = verdict == "inconclusive"
        if old:
            assert old[name]["result"] == "verdict_not_established"
            prediction = old[name]["proposed_verdict"]
            original = dict(proposed_verdict=prediction, result="verdict_not_established",
                            agrees_with_update=None if unresolved else prediction == verdict)
        for field in fields:
            pointers[field] = sha((prefix + field).encode())
        updates.append(dict(claim=name, previous_verdict="inconclusive", original_check=original,
                            verdict=verdict, evidence_ids=[pointers[f] for f in fields],
                            missing_evidence="comparison_of_remaining_extent" if unresolved else None))
    assert updates
    exhausted = any(u["missing_evidence"] for u in updates)
    return dict(schema="kn.followup_resolution.v1", policy=report["policy"], manifest_sha256=report["manifest_sha256"],
                facts_sha256=report["facts_sha256"], investigation_sha256=sha(encode(report)),
                original_proposal_sha256=report["proposal_sha256"], review_sha256=pin, receipt_sha256=sha(encode(receipt)),
                receipt_verified=True, observation=observation, evidence=[dict(id=pointers[p], pointer=p) for p in sorted(pointers)],
                updates=updates, stop_reason="evidence_exhausted" if exhausted else "updated_claims_decided",
                revision_sha256=None, checks=[], all_revisions_verified=None)


def revision_for(expected):
    rows = [dict(claim=u["claim"], verdict="supported" if u["verdict"] == "inconclusive" else u["verdict"],
                 evidence_ids=u["evidence_ids"][::-1]) for u in reversed(expected["updates"])]
    return dict(schema="kn.followup_claim_proposal.v1", policy=expected["policy"], review_sha256=expected["review_sha256"],
                receipt_sha256=expected["receipt_sha256"], claims=rows)


def exercise(args, folder, runner):
    run = runner.run
    reader = args.reader or args.cli
    producer = args.producer or args.cli
    if not args.reader:
        usage = run(reader, "--help")
        for family in ("irp", "image"):
            line, = [line for line in usage.splitlines() if f"--offline ai follow-{family} resolve ".encode() in line]
            assert b"<review-sha256> <receipt.json> [/proposal <file>] [/check-claims <file>]" in line
        capabilities = json.loads(run(reader, "--mode", "offline", "--capabilities"))["capabilities"]
        assert [c["backend"] for c in capabilities if c["operation"] == "followup_resolution"] == ["local_files"]

    def ai(exe, *argv, **kwargs):
        return run(exe, "--offline", "ai", *argv, **kwargs)

    def cycle(family, case, mode, foreign):
        runner.family = family
        action = "follow-" + family
        work = folder / f"{case} {mode}"
        parts, digest, observation, facts = inputs(args, work, family, case, producer, run)
        root = parts[0]
        before = saved(work)
        baseline = json.loads(ai(producer, "investigate", root))
        packet = folder / "original proposal.json"
        flags = ()
        if mode != "absent":
            rows = []
            for h in baseline["hypotheses"]:
                name = h["claim"]
                if name not in facts or (mode == "subset" and name != list(facts)[-1]):
                    continue
                assert h["verdict"] == "inconclusive"
                prediction = "refuted" if mode == "subset" or name == "contradiction_in_emitted_claims" else "supported"
                rows.append(dict(claim=name, verdict=prediction, evidence_ids=h["evidence_ids"]))
            if mode == "mixed":
                # A previously settled check must not appear in the updates.
                first = baseline["hypotheses"][0]
                assert first["verdict"] != "inconclusive"
                rows.append({k: first[k] for k in ("claim", "verdict", "evidence_ids")})
            packet.write_bytes(encode(dict(schema="kn.disclosure_claim_proposal.v1", policy=baseline["policy"],
                                          manifest_sha256=baseline["manifest_sha256"], facts_sha256=baseline["facts_sha256"],
                                          claims=rows[::-1])))
            flags = ("/proposal", packet)
            report = json.loads(ai(producer, "check-claims", root, proposal=packet.read_bytes(), status=1))
            assert report["proposal_sha256"] == sha(packet.read_bytes()) and report["all_verified"] is False
            if mode == "mixed":
                assert report["checks"][0]["result"] == "verified"
        else:
            report = baseline
        preview = ai(producer, action, "preview", *parts, *flags)
        pin = json.loads(preview)["review_sha256"]
        reply = ai(producer, action, "run", *parts, pin, *flags)
        receipt = folder / "receipt.json"
        receipt.write_bytes(reply)
        record = json.loads(reply)
        canonical = encode(record)
        assert canonical == reply.rstrip(b"\r\n")
        expected = expected_resolution(family, report, record, digest, observation, facts)
        assert expected["review_sha256"] == pin
        assert ai(reader, action, "preview", *parts, *flags) == preview
        assert ai(reader, action, "run", *parts, pin, *flags) == reply
        verify = ai(reader, action, "verify", *parts, pin, receipt, *flags)
        assert verify == ai(producer, action, "verify", *parts, pin, receipt, *flags)
        assert json.loads(verify)["receipt_sha256"] == expected["receipt_sha256"]

        def follow(*tail, **kwargs):
            return ai(reader, action, "resolve", *parts, pin.upper(), receipt, *flags, *tail, **kwargs)

        raw = follow()
        assert raw.rstrip(b"\r\n") == encode(expected), (case, mode)
        private(raw)
        for u in expected["updates"]:
            private(encode(u))
            if u["original_check"]:
                private(encode(u["original_check"]))
        revision = folder / "new proposal.json"
        options = ("/check-claims", revision)
        proposal = revision_for(expected)
        valid = encode(proposal)
        private(valid)
        outcomes = ["verdict_not_established" if u["verdict"] == "inconclusive" else "verified"
                    for u in reversed(expected["updates"])]

        def assess(data, results):
            revision.write_bytes(data)
            outcome = follow(*options, assessment=True)
            ok = all(code == "verified" for code in results)
            assert outcome.returncode == (0 if ok else 1)
            claims = json.loads(data)["claims"]
            assert len(results) == len(claims)
            checks = [dict(claim=c["claim"], proposed_verdict=c["verdict"], evidence_ids=c["evidence_ids"], result=code)
                      for c, code in zip(claims, results)]
            forecast = dict(expected, revision_sha256=sha(data), checks=checks, all_revisions_verified=ok)
            assert outcome.stdout.rstrip(b"\r\n") == encode(forecast), (case, mode, results)
            return outcome.stdout

        assessment = assess(valid, outcomes)
        private(assessment)
        if not args.reader:
            runner.interactive("ReSoLvE", *parts, pin, receipt, *flags, expected=raw)
            runner.interactive("resolve", *parts, pin, receipt, *flags, *options, expected=assessment)
        if mode == "mixed":
            for ending in (b"", b"\n", b"\r\n"):
                receipt.write_bytes(canonical + ending)
                assert follow() == raw
            for corrupt in (canonical + b"\r", canonical + b"\n\n", canonical + b" ",
                            encode(dict(record, package_modified=True)), canonical[:-1], encode(expected),
                            canonical.replace(b'"previous_verdict":"inconclusive"', b'"previous_verdict":"refuted"')):
                assert corrupt != canonical
                receipt.write_bytes(corrupt)
                result = follow("/check-claims", "NUL", status=1, diagnostic=True)
                assert b"receipt does not match" in result.stderr
            if not args.reader:
                runner.interactive("resolve", *parts, pin, receipt, *flags, error=b"receipt does not match")
            receipt.write_bytes(reply)
            ai(reader, action, "resolve", *parts, "0" * 64, receipt, *flags, status=1)
            ai(reader, action, "resolve", *parts, pin[:-1], receipt, *flags, status=2)
            ai(reader, action, "resolve", *parts, pin, receipt, status=1)
            ai(reader, action, "resolve", *parts, pin, "NUL", *flags, status=2)
            original = packet.read_bytes()
            packet.write_bytes(original + b" ")
            follow(status=1)
            packet.write_bytes(original)
            for extra in (("/check-claims",), ("/unknown", revision), flags, options + options, ("unused",)):
                follow(*extra, status=2)
            ai(reader, action, "resolve", *parts, pin, receipt, *options, *flags, status=2)
            for stage, tail in (("preview", ()), ("run", (pin,)), ("verify", (pin, receipt))):
                ai(reader, action, stage, *parts, *tail, *flags, *options, status=2)
            for path in ("NUL", folder / "missing.json", root):
                follow("/check-claims", path, status=2)
            prior = parts[1].read_bytes()
            parts[1].write_bytes(prior + b" ")
            follow(*options, status=1)
            parts[1].write_bytes(prior)
            assert follow() == raw

            rows = proposal["claims"]
            one = rows[0]
            ids = one["evidence_ids"]
            old_id = baseline["hypotheses"][-1]["evidence_ids"][0]
            wrong = "refuted" if one["verdict"] == "supported" else "supported"

            def changed(**fields):
                return encode(dict(proposal, claims=[dict(one, **fields)] + rows[1:]))

            def reject(data):
                revision.write_bytes(data)
                follow(*options, status=2)

            for key in proposal:
                reject(encode({k: v for k, v in proposal.items() if k != key}))
            for key in ("review_sha256", "receipt_sha256"):
                for value in (pin.upper(), "0" * 64, None, proposal[key].upper()):
                    reject(encode(dict(proposal, **{key: value})))
            for invalid in (dict(schema="kn.disclosure_claim_proposal.v1"), dict(policy="unknown"),
                            dict(claims=[]), dict(claims=[one, one]), dict(claims=one), dict(command="unused")):
                reject(encode(dict(proposal, **invalid)))
            for bad in (b"", b"\xff", valid + b"\x00", valid + valid, valid[:-1], valid.ljust(8193),
                        b'{"sc\\u0068ema":"other",' + valid[1:], original, raw, reply,
                        changed(claim=baseline["hypotheses"][0]["claim"]), changed(claim="unknown"),
                        changed(verdict="inconclusive"), changed(followup="run"), changed(evidence_ids=[]),
                        changed(evidence_ids=[ids[0], ids[0]]), changed(evidence_ids=[ids[0].upper()]),
                        changed(evidence_ids=[None]), changed(evidence_ids=[ids[0][1:]])):
                reject(bad)
            if not args.reader:
                runner.interactive("resolve", *parts, pin, receipt, *flags, *options,
                                   error=b"invalid follow-up claim proposal")
            assess(changed(verdict=wrong), ["verdict_not_established"] + outcomes[1:])
            assess(changed(evidence_ids=ids[:-1]), ["missing_required_witness"] + outcomes[1:])
            stale = [old_id, "0" * 64]
            if foreign:
                reject(encode(foreign))
                stale.append(foreign["claims"][0]["evidence_ids"][0])
            if len(rows) == 2:
                other = next(i for i in rows[1]["evidence_ids"] if i not in ids)
                stale.append(other)
                assess(encode(dict(proposal, claims=[one])), ["verified"])
            for other in stale:
                assess(changed(evidence_ids=[other, *ids[1:]]), ["citation_outside_decisive_evidence"] + outcomes[1:])
            assess(json.dumps(proposal, indent=2).encode(), outcomes)
            assess(valid.ljust(8192), outcomes)
            assert assess(valid, outcomes) == assessment
            sink = folder / f"saved {family} {case}.json"
            with sink.open("xb") as file:
                follow(*options, stdout=file)
            with sink.open("ab") as file:
                follow(*options, stdout=file, status=1)
            assert sink.read_bytes() == assessment
            with (root / "forbidden.json").open("xb") as file:
                follow(*options, stdout=file, status=1)
            assert (root / "forbidden.json").read_bytes() == b""
            (root / "forbidden.json").unlink()
            assert follow(*options) == assessment

        if flags:
            assert json.loads(ai(reader, "check-claims", root, proposal=packet.read_bytes(), status=1)) == report
        assert json.loads(ai(reader, "investigate", root)) == baseline
        assert saved(work) == before
        print(f"[resolution] {family} {case} {mode} {[u['verdict'] for u in expected['updates']]} {outcomes}")
        return proposal

    absent = cycle("image", "clean", "absent", None)
    clean = cycle("image", "clean", "mixed", absent)
    cycle("image", "modified", "subset", None)
    cycle("image", "excluded", "subset", None)
    cycle("image", "unstable", "absent", None)
    cycle("irp", 21, "mixed", clean)
    cycle("irp", 20, "mixed", clean)
    cycle("irp", 21, "subset", None)
    cycle("irp", 20, "absent", None)
    assert runner.console_calls == (0 if args.reader else 24)
    print(f"[resolution] calls={runner.calls} console={runner.console_calls} denied_origins={runner.console_calls * 3} "
          f"efs={args.efs} previous_producer={bool(args.producer)}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for flag in ("cli", "slices", "irps", "publisher", "producer", "reader"):
        parser.add_argument("--" + flag, type=lambda name: Path(name).resolve(strict=True),
                            required=flag not in ("producer", "reader"))
    parser.add_argument("--efs", action="store_true")
    support["exercise_local"](parser.parse_args(), "image", exercise)
