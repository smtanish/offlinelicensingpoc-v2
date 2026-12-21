"""Stand-in for the ETL container: 'processes' a batch every few seconds and logs it.

When the licence is not valid the enforcer stops this container, and the log stops growing.
"""
import os
import time
from datetime import datetime, timezone

interval = float(os.environ.get("ETL_INTERVAL_SECONDS", "5"))
batch = 0
print("etl stand-in started", flush=True)
while True:
    batch += 1
    print(f"{datetime.now(timezone.utc).isoformat()} processed batch {batch}", flush=True)
    time.sleep(interval)
