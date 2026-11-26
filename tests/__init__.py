import logging

# Keep test output readable; tests asserting on logs use assertLogs().
logging.getLogger().setLevel(logging.WARNING)
for name in ("mcp", "httpx", "asyncio"):
    logging.getLogger(name).setLevel(logging.ERROR)
