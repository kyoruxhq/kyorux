"""Send fresh HTTP connections through the NodePort throughout an image update."""

import http.client
import json
import signal
import sys
import time


def sample(host):
    conn = http.client.HTTPConnection(host, 32080, timeout=1)
    try:
        conn.request("GET", "/ingress/hello", headers={
            "Host": "ingress.kic.test",
            "apikey": "kic-alice-key",
            "Connection": "close",
        })
        response = conn.getresponse()
        if response.status != 200:
            return f"http-{response.status}"
        if json.load(response) != {
            "path": "/hello",
            "consumer": "alice",
            "transformed": "after",
        }:
            return "unexpected-body"
        return "ok"
    except (OSError, http.client.HTTPException, ValueError) as error:
        return type(error).__name__
    finally:
        conn.close()


def main(host):
    stopping = False

    def stop(*_):
        nonlocal stopping
        stopping = True

    signal.signal(signal.SIGTERM, stop)
    while not stopping:
        start = time.monotonic()
        result = sample(host)
        print(f"{start:.6f}\t{result}", flush=True)
        time.sleep(max(0, 0.04 - (time.monotonic() - start)))


if __name__ == "__main__":
    main(sys.argv[1])
