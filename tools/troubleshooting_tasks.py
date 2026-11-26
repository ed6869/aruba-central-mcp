from mcp.server.fastmcp import FastMCP
from mcp.types import ToolAnnotations
from auth import CentralAuth
from tools.utils import to_json
from tools.troubleshooting_utils import (
    call_device,
    clamp_output_chars,
    describe_target,
    explain_error,
    fetch_result,
    resolve_target,
)


def register(mcp: FastMCP, auth: CentralAuth):

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=True))
    async def get_troubleshooting_tasks(serial_number: str) -> str:
        """
        List the troubleshooting tasks Aruba Central recently ran (or is running)
        on a device: ping, traceroute, show commands, port/PoE bounce, cable test...
        Required:
        - serial_number: device serial number or device name
        Returns, per test, the task ids to pass to get_troubleshooting_result.
        """
        try:
            target, err = await resolve_target(auth, serial_number)
            if err:
                return f"Error: {err}"
            try:
                data = await call_device(auth, target, "GET", "list-tasks")
            except Exception as e:
                return f"Error: {explain_error(e, target)}"
            tasks = [{
                "test": t.get("testName"),
                "task_ids": [str(loc).rsplit("/", 1)[-1] for loc in t.get("locations", [])],
            } for t in (data if isinstance(data, list) else [])]
            return to_json({"device": describe_target(target), "tasks": tasks})
        except Exception as e:
            return f"Error: {str(e)}"

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=True))
    async def get_troubleshooting_result(
        serial_number: str,
        test: str,
        task_id: str,
        max_output_chars: int = 20000,
    ) -> str:
        """
        Read the status and result of a troubleshooting task started earlier,
        typically one that was still RUNNING when its tool returned.
        Required:
        - serial_number: device serial number or device name
        - test: the test name returned with the task ('ping', 'traceroute',
          'showCommands', 'portBounce', 'poeBounce', 'cableTest', 'getArpTable')
        - task_id: the task id returned with the task
        Optional:
        - max_output_chars: size limit per show-command output (default 20000)
        Returns the status (INITIATED, RUNNING, COMPLETED, FAILED) and the output.
        """
        try:
            target, err = await resolve_target(auth, serial_number)
            if err:
                return f"Error: {err}"
            result, err = await fetch_result(
                auth, target, (test or "").strip(), (task_id or "").strip(),
                clamp_output_chars(max_output_chars))
            return f"Error: {err}" if err else to_json(result)
        except Exception as e:
            return f"Error: {str(e)}"
