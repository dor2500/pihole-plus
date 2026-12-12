"""Runs inside iSponsorBlockTV's own Python environment and prints the YouTube TV apps it found as JSON.
  youtube_tv.py scan        only listens: TVs that have YouTube open right now (never opens the app on a TV)
  youtube_tv.py add CODE    pairs with the code from YouTube on the TV: Settings > Link with TV code"""
import asyncio
import json
import sys

import aiohttp
from iSponsorBlockTV import api_helpers, dial_client
from iSponsorBlockTV.helpers import Config

DATA = "/var/lib/isponsorblocktv"


async def main():
    found = {}
    async with aiohttp.ClientSession() as web:
        helper = api_helpers.ApiHelper(Config(DATA), web)
        if sys.argv[1] == "add":
            d = await helper.pair_with_code(sys.argv[2])
            if d:
                found[d["screen_id"]] = d
        else:
            try:
                async with asyncio.timeout(35):
                    async for d in dial_client.discover(web, helper, active=False):
                        found[d["screen_id"]] = d
            except TimeoutError:
                pass
    print("RESULT " + json.dumps([{"screen_id": d["screen_id"], "name": d.get("name") or "YouTube"} for d in found.values()]))


asyncio.run(main())
