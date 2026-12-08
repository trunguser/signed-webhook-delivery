import json
import subprocess


CONTAINER = "webhook-runtime"
DATABASE = "/data/webhook-events.sqlite3"


def cleanup(retention_seconds):
    return subprocess.run(
        [
            "docker",
            "exec",
            CONTAINER,
            "python",
            "retention_policy.py",
            "--database",
            DATABASE,
            "--retention-seconds",
            str(retention_seconds),
            "--timestamp-tolerance",
            "300",
            "--limit",
            "1",
        ],
        capture_output=True,
        text=True,
        check=False,
    )


def database_counts():
    command = (
        "import json,sqlite3;"
        "c=sqlite3.connect('/data/webhook-events.sqlite3');"
        "print(json.dumps({'receipts':c.execute('SELECT COUNT(*) FROM received_events').fetchone()[0],"
        "'queued':c.execute(\"SELECT COUNT(*) FROM processing_jobs WHERE state='queued'\").fetchone()[0]}))"
    )
    result = subprocess.run(
        ["docker", "exec", CONTAINER, "python", "-c", command],
        capture_output=True,
        text=True,
        check=True,
    )
    return json.loads(result.stdout)


def main():
    rejected = cleanup(599)
    if rejected.returncode == 0:
        raise RuntimeError("unsafe retention policy was accepted")
    if "invalid retention policy or database path" not in rejected.stderr:
        raise RuntimeError("unsafe retention failure was not sanitized")

    accepted = cleanup(600)
    if accepted.returncode != 0:
        raise RuntimeError("minimum safe retention policy was rejected")
    result = json.loads(accepted.stdout)
    if result["deleted"] != 0 or result["limit"] != 1:
        raise RuntimeError("unexpected retention cleanup result")
    if database_counts() != {"receipts": 1, "queued": 1}:
        raise RuntimeError("retention cleanup changed active delivery state")
    print("container retention smoke passed: unsafe rejected, queued receipt retained")


if __name__ == "__main__":
    main()
