#!/usr/bin/env python3
"""Minimal consumer of the R-Pingmesh path healing event stream.

It connects to the agent's Unix socket, checks the stream's schema and
version, and prints one line per advisory. A real consumer (an NCCL net
plugin, a host daemon) would move the queue pair that uses the degraded flow
label instead of printing. The format is described in docs/path-healing.md.
"""

import argparse
import json
import socket
import sys

SCHEMA = "rpingmesh.path_healing"
VERSION = 1


def describe(msg):
    """Return the line printed for one advisory."""
    flow = msg["flow"]
    head = "seq={} dst={} flow_label={} udp_sport={}".format(
        msg["seq"], msg["destination"]["gid"], flow["flow_label"], flow["udp_sport"]
    )
    if msg["advice"] == "steer":
        alternates = ",".join(
            "{}/{}".format(a["flow_label"], a["udp_sport"]) for a in msg["alternates"]
        )
        return "steer {} alternates={}".format(head, alternates)
    # "none", or an advice value of a later revision: never steer on it.
    return "none {} reason={}".format(head, msg["reason"])


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--socket", default="/run/rpingmesh/path-healing.sock")
    parser.add_argument(
        "--count", type=int, default=0, help="exit after this many advisories (0: never)"
    )
    args = parser.parse_args()

    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    sock.connect(args.socket)
    seen = 0
    with sock, sock.makefile("rb") as stream:
        for line in stream:
            if not line.endswith(b"\n"):
                break  # the agent closed the connection in the middle of a line
            msg = json.loads(line)
            if msg.get("schema") != SCHEMA or msg.get("version") != VERSION:
                sys.exit("unsupported stream: {} version {}".format(msg.get("schema"), msg.get("version")))
            kind = msg.get("type")
            if kind == "hello":
                print("hello agent={} window_ms={} degraded_windows={}".format(
                    msg["agent_id"], msg["window_ms"], msg["degraded_windows"]))
            elif kind == "dropped":
                print("dropped count={}".format(msg["count"]))
            elif kind == "advisory":
                print(describe(msg))
                seen += 1
            # Any other type belongs to a later revision: ignore it.
            sys.stdout.flush()
            if args.count and seen >= args.count:
                return
    print("connection closed by the agent")


if __name__ == "__main__":
    main()
