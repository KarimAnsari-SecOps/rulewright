"""The one place that decides how rulewright turns Sigma into Lucene.

deploy.py, replay.py and the SIEM MCP server all import from here, so a rule is tested,
previewed and deployed as exactly the same query.
"""
from pathlib import Path

from sigma.backends.elasticsearch import LuceneBackend
from sigma.pipelines.elasticsearch import ecs_windows
from sigma.pipelines.sysmon import sysmon_pipeline
from sigma.processing.pipeline import ProcessingPipeline

CLOUDTRAIL = Path(__file__).with_name("cloudtrail_ecs.yml")


def make_backend(**kwargs) -> LuceneBackend:
    """A fresh backend per call: pipelines keep state and mutate the rules they process."""
    cloudtrail = ProcessingPipeline.from_yaml(CLOUDTRAIL.read_text(encoding="utf-8"))
    return LuceneBackend(processing_pipeline=sysmon_pipeline() + ecs_windows() + cloudtrail, **kwargs)
