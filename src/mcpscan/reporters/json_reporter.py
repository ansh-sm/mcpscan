"""JSON security audit report generator for pipeline automation and SIEM ingestion."""

import json
from typing import Any

from mcpscan.models import AssessmentReport
from mcpscan.reporters.file_utils import write_report_text


class JsonReporter:
    """Serializes complete AssessmentReport objects to standard JSON."""

    def generate(self, report: AssessmentReport) -> dict[str, Any]:
        """Convert AssessmentReport into a dictionary."""
        return report.model_dump()

    def save(self, report: AssessmentReport, output_path: str) -> None:
        """Write AssessmentReport to a file formatted as JSON."""
        data = self.generate(report)
        write_report_text(output_path, json.dumps(data, indent=2))
