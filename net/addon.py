"""net-proxy: mitmproxy in regular mode on port 3128, with NET's checks as its one addon (specs/04-NET.md).

Run as `python -m net.addon`, not `mitmdump -s`: mitmdump reloads a script when it changes, and one that then fails
to load leaves it running with no checks, an open proxy. Here the addon is part of the program and loads once, so
broken rules or a broken import stop net-proxy instead.
"""
import asyncio
import os

from mitmproxy import http, options
from mitmproxy.tools.dump import DumpMaster

from .gate import Gate, blocked_body
from .policy import REQUEST_HEADER, Request


class NetAddon:
    def __init__(self, gate: Gate):
        self.gate = gate

    async def http_connect(self, flow: http.HTTPFlow) -> None:
        await self._handle(flow)

    async def request(self, flow: http.HTTPFlow) -> None:
        await self._handle(flow)

    async def _handle(self, flow: http.HTTPFlow) -> None:
        r = flow.request
        connect = r.method == "CONNECT"
        req = Request(client=flow.client_conn.peername[0], method=r.method, host=r.host, port=r.port,
                      path="" if connect else r.path, headers=list(r.headers.items(multi=True)),
                      body=b"" if connect else (r.get_content(strict=False) or b""))
        decision = await asyncio.to_thread(self.gate.check, req)
        for name in {k for k in r.headers if k.lower() == REQUEST_HEADER or k.lower().startswith("proxy-")}:
            del r.headers[name]
        if decision.verdict != "allow":
            flow.response = http.Response.make(decision.status, blocked_body(req, decision),
                                               {"Content-Type": "application/json", "X-Blocked-By": "NET"})
        elif decision.address:  # connect to the checked address, so a second lookup cannot change it (step 11)
            host_header = r.host_header
            r.host = decision.address
            r.host_header = host_header
        asyncio.get_running_loop().run_in_executor(None, self.gate.report, req, decision)  # log second


async def main() -> None:
    gate = Gate(os.environ)  # broken rules: refuse to start
    master = DumpMaster(options.Options(), with_termlog=True, with_dumper=False)
    master.options.update(mode=["regular@3128"], connection_strategy="lazy", ignore_hosts=[".*"],
                          confdir="/tmp/mitm", body_size_limit="70k", termlog_verbosity="warn")
    master.addons.add(NetAddon(gate))
    await master.run()


if __name__ == "__main__":
    asyncio.run(main())
