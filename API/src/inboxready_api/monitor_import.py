"""Read a customer's domain list without changing their watchlist."""
import csv
from dataclasses import dataclass, field
from io import StringIO

from pydantic import ValidationError

from inboxready_api.models import MonitorCreateRequest


MAX_IMPORT_ROWS = 100
MAX_IMPORT_BYTES = 64 * 1024
COLUMNS = ("domain", "cadence", "selectors", "expected_providers")


@dataclass
class ImportRow:
    line: int
    domain: str
    status: str
    monitor: MonitorCreateRequest | None = None


@dataclass
class MonitorImport:
    rows: list[ImportRow] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)

    @property
    def additions(self) -> list[MonitorCreateRequest]:
        return [row.monitor for row in self.rows if row.monitor is not None]


def parse_monitor_import(source: str, existing_domains: set[str]) -> MonitorImport:
    preview = MonitorImport()
    if len(source.encode("utf-8")) > MAX_IMPORT_BYTES:
        preview.errors.append("The list exceeds 64 KiB. Split it into smaller files.")
        return preview

    reader = csv.reader(StringIO(source.removeprefix("\ufeff"), newline=""), strict=True)
    columns: list[str] | None = None
    seen: dict[str, MonitorCreateRequest] = {}
    count = 0
    try:
        for fields in reader:
            if not fields or (len(fields) == 1 and not fields[0].strip()):
                continue
            if columns is None:
                header = [name.strip().lower() for name in fields]
                if "domain" in header:
                    if len(set(header)) != len(header) or any(name not in COLUMNS for name in header):
                        preview.errors.append("Use each CSV header once. Supported columns are " + ", ".join(COLUMNS) + ".")
                        return preview
                    columns = header
                    continue
                columns = ["domain"]

            count += 1
            if count > MAX_IMPORT_ROWS:
                preview.errors.append(f"Import up to {MAX_IMPORT_ROWS} rows at a time.")
                break
            if len(fields) != len(columns):
                preview.errors.append(f"Line {reader.line_num} has {len(fields)} columns. Expected {len(columns)}.")
                continue
            values = dict(zip(columns, (value.strip() for value in fields)))
            try:
                monitor = MonitorCreateRequest(
                    domain=values["domain"],
                    cadence=values.get("cadence", "").lower() or "weekly",
                    selectors=_list_values(values.get("selectors", "")),
                    expected_providers=_list_values(values.get("expected_providers", "")),
                )
            except ValidationError as exc:
                error = exc.errors(include_url=False)[0]
                reason = error["msg"].removeprefix("Value error, ")
                preview.errors.append(f"Line {reader.line_num} ({error['loc'][0]}) — {reason}")
                continue
            if monitor.domain in existing_domains:
                status = "Already on watchlist"
            elif monitor.domain in seen:
                status = "Repeated in list"
                if seen[monitor.domain] != monitor:
                    preview.errors.append(f"Line {reader.line_num} gives different settings for {monitor.domain}. Choose one set.")
            else:
                seen[monitor.domain] = monitor
                preview.rows.append(ImportRow(reader.line_num, monitor.domain, "Add to watchlist", monitor))
                continue
            preview.rows.append(ImportRow(reader.line_num, monitor.domain, status))
    except csv.Error:
        preview.errors.append(f"Check the CSV quoting near line {reader.line_num}.")
    if count == 0 and not preview.errors:
        preview.errors.append("Enter at least one domain to preview.")
    return preview


def _list_values(value: str) -> list[str]:
    return [item.strip() for item in value.split("|") if item.strip()]
