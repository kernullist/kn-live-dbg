"""Join the two selected issuers' disk queries to the original file and hard-fault records."""
from collections import defaultdict

from etl_disk_waits import Unavailable
import etl_fault_io as fault
import etl_file_operations as file
from mutex_wait_evidence import tick
from owned_module_benchmark import check
import scheduler_disk_reader as disk


class Records:
    def __init__(self, report, runtime, file_reader, etl, folder, files, result, limit):
        self.report, self.runtime, self.file_reader = report, runtime, file_reader
        self.etl, self.folder, self.files = etl, folder, files
        self.result, self.limit = result, limit
        self.disks = report["scheduler_disk"]
        self.common = self.disks["source"]
        self.originals = {}

    def read(self, program, args, query):
        try:
            disk.read(*program, args, self.folder, self.files, query)
        except Unavailable as exc:
            raise Unavailable("file_reader_unavailable") from exc
        return query["page"]

    def page(self, selectors, *, faults=False):
        pages = self.result["operation_pages"]
        if len(pages) >= self.limit:
            raise Unavailable("file_page_budget")
        check(0 < len(selectors) <= file.LIMIT and selectors == sorted(set(selectors)), "invalid file selectors")
        args = [self.etl, self.report["etl_sha256"], ",".join(map(str, selectors))]
        expected = None
        if faults:
            args.append("--include-hard-faults")
            expected = dict(provider_guid="3d6fa8d3-fe05-11d0-9dda-00c04fd7ba7c",
                            decoded_hard_faults=self.report["scheduler_faults"]["source"]["decoded_hard_faults"])
        query = dict(operation_selectors=selectors, includes_faults=faults)
        pages.append(query)
        self.read(self.file_reader, args, query)
        rows = file.check_page(query, selectors, self.common, fault_page=expected)
        # Label numbers are local to a page. A record's reported values and presence bits must be stable.
        for n, r in rows.items():
            stable = {k:(v is not None if k in ("packet_label", "file_object_label") else v)
                      for k, v in r.items() if k != "transfer_bytes"}
            check(self.originals.setdefault(n, stable) == stable, "different original operation record")
        return len(pages)-1, rows

    def contexts(self):
        queries = self.result["file_queries"]
        result, used_rows, used_records = [], set(), set()
        groups = defaultdict(list)
        for i, req in enumerate(self.disks["requests"]):
            groups[req["disk_query"]].append((i, req))
        identity = None
        work = list(disk.scopes(self.report))
        for j, (q, (binding, side, window)) in enumerate(zip(self.disks["disk_queries"], work, strict=True)):
            check(q["issuer_binding"] == binding and q["actor"] == side, "file issuer changed")
            if not groups[j]:
                continue
            if len(groups[j]) > file.LIMIT:
                raise Unavailable("file_context_limit")
            indices = {r["table_row"]: i for i, r in groups[j]}
            subset = dict(sdk_query=q, summary=dict(requests=[r for i, r in groups[j]]))
            actor = self.report["actors"][side]
            args = [self.etl, "--file-operations", actor["pid"], actor["tid"], *q["disk_filter_qpc"]]
            entry = dict(file_disk_query=j, issuer_binding=binding, actor=side)
            queries.append(entry)
            doc = self.read(self.runtime[:2], args, entry)
            links = file.candidates(doc, self.common, subset)
            counts = (doc["table_counts"], doc["file_records"], doc["operation_ends"])
            check(identity is None or identity == counts, "file tables changed between queries")
            identity = counts
            for item in doc["files"]:
                key = item["operation"], item["table_row"]
                endpoints = item["begin_record"], item["end_record"]
                check(key not in used_rows and used_records.isdisjoint(endpoints), "reused file row or endpoint")
                used_rows.add(key)
                used_records.update(endpoints)
            for offset in range(0, len(links), file.CONTEXTS_PER_PAGE):
                batch = links[offset:offset+file.CONTEXTS_PER_PAGE]
                selectors = sorted({v for f, d, _ in batch for v in file.locations(f, d)})
                page, rows = self.page(selectors)
                for f, d, link in batch:
                    context = file.bind(f, d, link, rows, doc["clock"], window)
                    context.update(file_query=len(queries)-1, operation_page=page, disk_index=indices[d["table_row"]])
                    result.append(context)
        return result

    def comparisons(self, keys):
        faults = self.report["scheduler_faults"]["selected"]
        requests, contexts = self.disks["requests"], self.result["contexts"]
        tables = {r["table_row"]: r for q in self.disks["disk_queries"] for r in q["page"]["activities"]}
        by_disk = defaultdict(list)
        for i, context in enumerate(contexts):
            by_disk[context["disk_index"]].append(i)
        work, refs = [], {}
        for fi, di in keys:
            f, d = faults[fi]["fault"], requests[di]
            span = max(tick(f["initial_time_raw"]), tick(d["start_qpc"])), min(tick(f["raw_timestamp"]), tick(d["stop_qpc"]))
            check(span[0] < span[1] and d["operation"] == "read" and faults[fi]["actor"] == d["actor"],
                  "incompatible disk and fault observations")
            for ci in by_disk.get(di, [None]):
                if len(work) >= 4096:
                    raise Unavailable("file_comparison_budget")
                c = contexts[ci] if ci is not None else None
                work.append((f, d, c, span))
                refs[f["record_ordinal"], d["table_row"], c["file_table_row"] if c is not None else None] = fi, di, ci
        pairs = {}
        if work:
            for batch, selectors in fault.batches(work):
                page, rows = self.page(selectors, faults=True)
                for f, d, c, span in batch:
                    fi, di, ci = refs[f["record_ordinal"], d["table_row"], c["file_table_row"] if c is not None else None]
                    original = rows[f["record_ordinal"]]
                    fault.check_fault(f, original)
                    match = fault.compare_disk(f, original, d, tables[d["table_row"]], rows, span)
                    if (fi, di) not in pairs:
                        pairs[fi, di] = dict(fault_index=fi, disk_index=di, operation_page=page, disk_fields=match, file_reads=[])
                    entry = pairs[fi, di]
                    check(match == entry["disk_fields"], "disk fields changed across operation pages")
                    if c is not None:
                        check(file.relation(rows[c["file_start_record"]]["packet_label"], rows[d["init_record"]]["packet_label"])
                              == c["packet_value"], "packet comparison changed across operation pages")
                        details = fault.compare_file(c, d, original, rows)
                        entry["file_reads"].append(dict(details, file_context=ci, operation_page=page))
        check(list(pairs) == keys, "missing disk and fault comparison")
        return list(pairs.values())
