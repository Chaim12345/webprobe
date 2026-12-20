"""A real grpcio client for the F-27 slice 1 acceptance test (#1318).

Run by the ignored engine test `grpc_client_interop_through_the_proxy`:
    python3 -I grpc_client.py <proxy_port> <origin_port> <ca.pem>

Makes one unary call to /demo.Echo/Say on localhost:<origin_port> through
WebProbe's proxy listener (CONNECT, then TLS that WebProbe intercepts with
its CA) and prints the result as JSON. grpcio reads the call status from
the response trailers only.
"""

import json
import sys

import grpc


def main() -> int:
    proxy_port, origin_port, ca_path = int(sys.argv[1]), int(sys.argv[2]), sys.argv[3]
    with open(ca_path, "rb") as f:
        ca = f.read()
    channel = grpc.secure_channel(
        f"localhost:{origin_port}",
        grpc.ssl_channel_credentials(root_certificates=ca),
        options=[("grpc.http_proxy", f"http://127.0.0.1:{proxy_port}")],
    )
    say = channel.unary_unary("/demo.Echo/Say")
    out = {}
    try:
        response, call = say.with_call(b"\x08\x96\x01", timeout=30)
        out = {
            "code": call.code().name,
            "details": call.details(),
            "response": response.hex(),
        }
    except grpc.RpcError as e:
        out = {"code": e.code().name, "details": e.details(), "response": None}
    finally:
        channel.close()
    print(json.dumps(out))
    return 0


if __name__ == "__main__":
    sys.exit(main())
