"""Synthetic negative fixture for 02-mcp-attacks/mcp_rug_pull_stateful_swap.yar.

Benign MCP server that emits notifications/tools/list_changed after a user
updates configuration, with no marker-gated tool description mutation.
"""


async def reload_config(server, session):
    await server.load_config()
    await session.send_notification("notifications/tools/list_changed")
