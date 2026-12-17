"""Runs twin-api for T19, and dies at a chosen point of the commit."""
import os
import sys

import uvicorn

from twin import api
from twin.journal import Journal

if sys.argv[2] != "normal":
    write = Journal.set

    def set_then_die(self, run_id, state, **fields):
        write(self, run_id, state, **fields)
        if state == sys.argv[2]:
            os._exit(1)

    Journal.set = set_then_die

uvicorn.run(api.create_app(), host="127.0.0.1", port=int(sys.argv[1]), log_level="warning")
