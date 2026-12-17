import logging, os
from threatview.db import connect, DB_PATH
from threatview.seed import seed_users
from threatview.ingest import ingest_all
from threatview.ingestors.fixtures import FeedA, FeedB
from threatview.ingestors.feodo import Feodo
from threatview.ingestors.openphish import OpenPhish
from threatview.ingestors.otx import OTX
from threatview.ingestors.phishtank import PhishTank
from threatview import scheduler
from threatview.api.server import serve
logging.basicConfig(level=logging.INFO)
ING = [Feodo(), OpenPhish(), OTX(), PhishTank()] + ([FeedA(), FeedB()] if os.environ.get("THREATVIEW_DEMO") else [])
if __name__ == "__main__":
    conn = connect(); seed_users(conn); print(ingest_all(conn, ING))
    scheduler.start(DB_PATH, ING, int(os.environ.get("INGEST_INTERVAL_SECONDS", 120)))
    print("Open http://localhost:%s  (API keys: demo-u1 free, demo-u2 pro)" % os.environ.get("PORT", 8000))
    serve(conn)
