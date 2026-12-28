"""Data sources and paths. No credentials here: they come from environment variables."""

from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
RAW_DIR = ROOT / "data" / "raw"
RESULTS_DIR = ROOT / "results"
SQL_DIR = ROOT / "sql"

LOGHUB_LICENCE = "CC BY 4.0 on Zenodo; README: free for research or academic work, cite Loghub"
LOGHUB_URL = "https://zenodo.org/records/8196385/files/{}?download=1"
CTU_LICENCE = "CC BY (Stratosphere Laboratory, CTU-13)"
CTU_URL = (
    "https://mcfp.felk.cvut.cz/publicDatasets/CTU-Malware-Capture-Botnet-{}"
    "/detailed-bidirectional-flow-labels/capture{}.binetflow"
)


@dataclass(frozen=True)
class Source:
    name: str
    log_type: str  # "syslog", "apache" or "flow"
    file_name: str
    url: str
    sha256: str  # of the downloaded file (archive for Loghub)
    licence: str
    start_year: int = 0  # syslog lines carry no year


SOURCES: dict[str, Source] = {
    s.name: s
    for s in [
        # 2017 is inferred from the file date inside the archive (7 January 2018).
        Source("openssh", "syslog", "SSH.log", LOGHUB_URL.format("SSH.tar.gz"),
               "296610a35773f58b7c295e5407fc5ccdf48beb3c544fc14a6309addf904a2712", LOGHUB_LICENCE, 2017),
        # 2005 is inferred from the Apache log, which starts at the same date and does carry a year.
        Source("linux", "syslog", "Linux.log", LOGHUB_URL.format("Linux.tar.gz"),
               "7e1f820d8d45ae086032e515d9ce8d079a102a9b37dcff5b41a8e60b1f857820", LOGHUB_LICENCE, 2005),
        Source("apache", "apache", "Apache.log", LOGHUB_URL.format("Apache.tar.gz"),
               "f2cb5014453c8a0f71596838e1639a2131ff6d360839ad280409f621a6cac452", LOGHUB_LICENCE),
        Source("ctu46", "flow", "ctu_46.binetflow", CTU_URL.format(46, "20110815-2"),
               "ef5c9ed6895d4ca5aec723449dae30054ccd1f6b091713a52ffcb681ff78a02c", CTU_LICENCE),
        Source("ctu47", "flow", "ctu_47.binetflow", CTU_URL.format(47, "20110816"),
               "801800eeda9a5a44868b1e3e492f93dc6d52b5d14566c1d8431c9e85d0d2adaa", CTU_LICENCE),
        Source("ctu48", "flow", "ctu_48.binetflow", CTU_URL.format(48, "20110816-2"),
               "df0b5338190b967bd340a0d6c1bb3c34d1bbfb4b7ffa764c2dd26f77f1a26680", CTU_LICENCE),
        Source("ctu52", "flow", "ctu_52.binetflow", CTU_URL.format(52, "20110818-2"),
               "cee542d4b5efe4fa1cd59b87ece5aaea9a13d8f0abe56cd07cee31590736428c", CTU_LICENCE),
        Source("ctu53", "flow", "ctu_53.binetflow", CTU_URL.format(53, "20110819"),
               "1098f0addacedc321c7baefad63ef0d9a0f26630d0155087d37e8da770dd9f2e", CTU_LICENCE),
    ]
}
