"""One controlled public example. Never visit domains in the threat feed."""

import asyncio
from apps.api.intelligence import check


async def run():
    for source, result in zip(
        SOURCES,
        await asyncio.gather(
            *(check("https://example.org", source) for source in SOURCES)
        ),
    ):
        print(source, result["observed"], result["status"], result["detail"])


SOURCES = ("dns", "tls", "rdap", "reputation", "phishing")
if __name__ == "__main__":
    asyncio.run(run())
