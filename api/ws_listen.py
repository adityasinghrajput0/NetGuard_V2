"""Dev helper: print every event pushed over /ws/flows.

    python -m api.ws_listen
"""

import asyncio
import json
import os

import websockets

URL = os.environ.get("WS_URL", "ws://localhost:8000/ws/flows")


async def main() -> None:
    async with websockets.connect(URL) as ws:
        print(f"Connected to {URL}; waiting for events (Ctrl+C to stop)")
        async for message in ws:
            e = json.loads(message)
            flag = "ALERT" if e["is_alert"] else "     "
            print(f"{flag} #{e['id']} {e['label']:6} {e['confidence']:.2f} "
                  f"{e['src_ip']} -> :{e['dst_port']}  {e['top_reasons']}")


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        pass