"""Shared engine for the Central troubleshooting API (/network-troubleshooting/v1).

Central runs every test asynchronously: a POST starts it and returns the
location of an async operation, which is then polled until it is COMPLETED or
FAILED. The API is split per device family (cx, aos-s, aps, gateways); each
family has its own set of tests and request fields.
"""
import asyncio
import ipaddress
import re
import time

from auth import CentralAPIError
from tools.utils import path_seg, resolve_device_records

TS_API_BASE = "/network-troubleshooting/v1"
MON_API_BASE = "/network-monitoring/v1"

# Asynchronous tests exposed per device family (per the API reference).
FAMILY_TESTS = {
    "cx":       {"ping", "traceroute", "showCommands", "portBounce", "poeBounce", "cableTest"},
    "aos-s":    {"ping", "traceroute", "showCommands", "portBounce", "poeBounce", "cableTest",
                 "getArpTable"},
    "aps":      {"ping", "traceroute", "showCommands", "getArpTable"},
    "gateways": {"ping", "traceroute", "showCommands", "portBounce", "poeBounce", "getArpTable"},
}
FAMILY_LABELS = {
    "cx": "AOS-CX switch",
    "aos-s": "AOS-S switch",
    "aps": "access point",
    "gateways": "gateway",
}
SWITCH_FAMILIES = ("cx", "aos-s")
# switchType reported by the monitoring API -> troubleshooting family.
_SWITCH_TYPE_FAMILIES = {"cx": "cx", "pvos": "aos-s"}
_DEVICE_TYPE_FAMILIES = {"ACCESS_POINT": "aps", "GATEWAY": "gateways"}

TERMINAL_STATUSES = ("COMPLETED", "FAILED")
DEFAULT_WAIT_S = 60
POLL_INTERVAL_S = 2
MAX_SHOW_COMMANDS = 20
DEFAULT_OUTPUT_CHARS = 20000
MAX_OUTPUT_CHARS = 100000

_TASK_ID_RE = re.compile(r"^[A-Za-z0-9-]{1,64}$")
_TEST_NAME_RE = re.compile(r"^[A-Za-z]{2,32}$")
_HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}$)[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
    r"(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*\.?$"
)
_VRF_RE = re.compile(r"^[A-Za-z0-9._-]{1,32}$")
_PORT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9/ :._-]{0,31}$")
_CONTROL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f]")
_SHOW_RE = re.compile(r"^show\s+\S")


# ----------------------------------------------------------------- targeting

async def resolve_target(auth, identifier):
    """
    Resolve a serial number or device name to a troubleshooting target.
    Returns (target, err). A name shared by distinct devices is refused (these
    tools act on the device, so guessing is not acceptable); the members of one
    stack are a single target.
    """
    ident = (identifier or "").strip()
    if not ident:
        return None, "serial_number is required."
    records, err = await resolve_device_records(auth, ident)
    if err:
        return None, err
    device = records[0]
    stack_id = device.get("stackId")
    if len(records) > 1 and (not stack_id or any(r.get("stackId") != stack_id for r in records)):
        serials = ", ".join(sorted(str(r.get("serialNumber")) for r in records))
        return None, (f"'{ident}' matches {len(records)} different devices ({serials}). "
                      "Use the serial number of the one you mean.")

    serial = device.get("serialNumber") or ident
    device_type = device.get("deviceType", "")
    # A stack is addressed by its stack ID: the troubleshooting API answers 404
    # to the serial of a member that is not the conductor.
    api_ids = [serial]
    if device_type == "SWITCH":
        if stack_id:
            api_ids = [stack_id, serial]
        detail = await auth.get(f"{MON_API_BASE}/switches/{path_seg(api_ids[0])}")
        switch_type = str(detail.get("switchType") or "")
        family = _SWITCH_TYPE_FAMILIES.get(switch_type.lower())
        if not family:
            return None, (f"Device '{ident}' is a switch of type '{switch_type or 'unknown'}', "
                          "which Central troubleshooting does not support.")
    else:
        family = _DEVICE_TYPE_FAMILIES.get(device_type)
        if not family:
            return None, (f"Device '{ident}' ({device_type or 'unknown type'}) is not "
                          "supported by Central troubleshooting.")

    return {
        "family": family,
        "api_ids": api_ids,
        "api_id": api_ids[0],
        "monitoring_id": api_ids[0],
        "serial": serial,
        "stack_id": stack_id if device_type == "SWITCH" else None,
        "name": device.get("deviceName"),
        "model": device.get("model"),
        "site": device.get("siteName"),
    }, None


def describe_target(target) -> dict:
    """Identity of the device a test ran on, echoed in every result."""
    out = {
        "name": target["name"],
        "serial": target["serial"],
        "model": target["model"],
        "site": target["site"],
        "type": FAMILY_LABELS[target["family"]],
    }
    if target["stack_id"]:
        out["stack_id"] = target["stack_id"]
    return out


def _label(target) -> str:
    return f"{FAMILY_LABELS[target['family']]} '{target['name'] or target['serial']}'"


def explain_error(exc, target) -> str:
    """Turn an upstream troubleshooting error into an actionable message."""
    if isinstance(exc, CentralAPIError):
        if exc.status_code == 409 and "offline" in (exc.detail or "").lower():
            return (f"{_label(target)} is offline; Central can only run troubleshooting "
                    "on a device that is connected.")
        if exc.status_code == 404:
            return (f"Central troubleshooting does not know {_label(target)} "
                    f"(serial {target['serial']}): the device is not managed by New "
                    "Central or its model is not supported.")
    return str(exc)


async def call_device(auth, target, method: str, suffix: str, payload: dict = None):
    """
    Call a troubleshooting endpoint of the target device and return the parsed
    body. Tries each candidate device id in turn on a 404 (nothing was executed)
    and remembers the one that worked for the follow-up calls.
    """
    not_found = None
    for api_id in target["api_ids"]:
        path = f"{TS_API_BASE}/{target['family']}/{path_seg(api_id)}/{suffix}"
        try:
            if method == "POST":
                data = await auth.post(path, payload=payload)
            else:
                data = await auth.get(path)
        except CentralAPIError as e:
            if e.status_code != 404:
                raise
            not_found = e
            continue
        target["api_id"] = api_id
        target["api_ids"] = [api_id]
        return data
    raise not_found


# ------------------------------------------------------------- async engine

def _task_id_from_location(location, target, test):
    """
    Extract the task id from the 'location' returned when a test starts. Only the
    async-operation path of this very device and test is accepted, so an
    unexpected upstream value is never followed.
    """
    prefix = (f"{TS_API_BASE}/{target['family']}/{path_seg(target['api_id'])}"
              f"/{test}/async-operations/")
    location = str(location or "")
    if not location.startswith(prefix):
        return None
    task_id = location[len(prefix):]
    return task_id if _TASK_ID_RE.match(task_id) else None


def _task_suffix(test, task_id) -> str:
    return f"{test}/async-operations/{path_seg(task_id)}"


def validate_task_ref(test, task_id):
    """Return None if (test, task_id) can safely be put in a URL, else an error."""
    if not _TEST_NAME_RE.match(str(test or "")):
        return "test must be a troubleshooting test name such as 'ping' or 'showCommands'."
    if not _TASK_ID_RE.match(str(task_id or "")):
        return "task_id is not a valid troubleshooting task id."
    return None


async def start_test(auth, target, test: str, payload: dict = None):
    """Start an asynchronous test on the target. Returns (task_id, err)."""
    if test not in FAMILY_TESTS[target["family"]]:
        supported = ", ".join(FAMILY_LABELS[f] for f, tests in FAMILY_TESTS.items() if test in tests)
        return None, (f"'{test}' is not available on {_label(target)} "
                      f"(supported on: {supported}).")
    try:
        data = await call_device(auth, target, "POST", test, payload)
    except Exception as e:
        return None, explain_error(e, target)
    location = data.get("location") if isinstance(data, dict) else None
    task_id = _task_id_from_location(location, target, test)
    if not task_id:
        return None, ("Central accepted the request but did not return a usable "
                      "operation location; check get_troubleshooting_tasks.")
    return task_id, None


async def wait_for_task(auth, target, test, task_id,
                        wait_s: float = DEFAULT_WAIT_S,
                        interval_s: float = POLL_INTERVAL_S) -> dict:
    """
    Poll an async operation until it is COMPLETED/FAILED or `wait_s` is spent.
    Returns the last operation state; a non-terminal status means it is still
    running upstream.
    """
    deadline = time.monotonic() + wait_s
    while True:
        await asyncio.sleep(max(0.0, min(interval_s, deadline - time.monotonic())))
        remaining = max(1.0, deadline - time.monotonic())
        try:
            state = await asyncio.wait_for(
                call_device(auth, target, "GET", _task_suffix(test, task_id)), timeout=remaining)
        except asyncio.TimeoutError:
            return {"status": "RUNNING"}
        if state.get("status") in TERMINAL_STATUSES or time.monotonic() >= deadline:
            return state


def format_result(target, test, task_id, state,
                  max_output_chars: int = DEFAULT_OUTPUT_CHARS) -> dict:
    """Normalize an async operation state into a tool result."""
    status = state.get("status")
    output = state.get("output")
    if test == "showCommands" and isinstance(output, dict):
        output = {"results": sanitize_show_results(output.get("results"), max_output_chars)}
    result = {
        "device": describe_target(target),
        "test": test,
        "task_id": task_id,
        "status": status,
        "started_at": state.get("startTime"),
        "ended_at": state.get("endTime"),
        "fail_reason": state.get("failReason"),
        "output": output,
    }
    if state.get("rawOutput"):
        result["raw_output"] = truncate(str(state["rawOutput"]), max_output_chars)[0]
    if status not in TERMINAL_STATUSES:
        result["progress_percent"] = state.get("progressPercent")
        result["hint"] = ("Still running: call get_troubleshooting_result with this "
                          "device, test and task_id to fetch the outcome.")
    return result


async def run_test(auth, target, test: str, payload: dict = None,
                   wait_s: float = DEFAULT_WAIT_S,
                   interval_s: float = POLL_INTERVAL_S,
                   max_output_chars: int = DEFAULT_OUTPUT_CHARS):
    """Start `test` on the target and wait for its outcome. Returns (result, err)."""
    task_id, err = await start_test(auth, target, test, payload)
    if err:
        return None, err
    try:
        state = await wait_for_task(auth, target, test, task_id, wait_s, interval_s)
    except Exception as e:
        return None, (f"the test was started (task_id {task_id}) but its status could "
                      f"not be read: {explain_error(e, target)} Retry with "
                      "get_troubleshooting_result.")
    return format_result(target, test, task_id, state, max_output_chars), None


async def fetch_result(auth, target, test, task_id,
                       max_output_chars: int = DEFAULT_OUTPUT_CHARS):
    """Read the current state of an existing task. Returns (result, err)."""
    err = validate_task_ref(test, task_id)
    if err:
        return None, err
    try:
        state = await call_device(auth, target, "GET", _task_suffix(test, task_id))
    except CentralAPIError as e:
        if e.status_code == 404:
            return None, f"Central has no '{test}' task '{task_id}' for {_label(target)}."
        return None, explain_error(e, target)
    except Exception as e:
        return None, explain_error(e, target)
    return format_result(target, test, task_id, state, max_output_chars), None


# --------------------------------------------------------------- validation

def validate_destination(destination):
    """
    Return None if `destination` is an IPv4/IPv6 address or a hostname, else an
    error. The value ends up on a device command line, so anything else
    (spaces, shell or CLI metacharacters) is rejected before reaching the API.
    """
    dest = str(destination or "").strip()
    if not dest:
        return "destination is required (an IP address or a hostname)."
    try:
        ipaddress.ip_address(dest)
        return None
    except ValueError:
        pass
    if not _HOSTNAME_RE.match(dest):
        return f"destination '{dest}' is not a valid IP address or hostname."
    return None


def validate_int_range(value, label, minimum, maximum):
    """Return None if `value` is an integer within [minimum, maximum], else an error."""
    if isinstance(value, bool) or not isinstance(value, int) or not minimum <= value <= maximum:
        return f"{label} must be an integer between {minimum} and {maximum}."
    return None


def validate_vrf(vrf):
    """Return None if `vrf` is a plausible VRF name, else an error."""
    if not _VRF_RE.match(str(vrf)):
        return "vrf must be 1-32 characters among letters, digits, '.', '_' and '-'."
    return None


def family_options(target, options: dict, supported: dict):
    """
    Map the tool options that are set to their API fields. `supported` maps an
    option name to (api_field, families). Returns (fields, err); an option set
    for a family that does not support it is an error rather than being silently
    dropped, so the caller knows the test did not run as asked.
    """
    fields = {}
    for name, value in options.items():
        if value in (None, "", False):
            continue
        api_field, families = supported[name]
        if target["family"] not in families:
            allowed = ", ".join(FAMILY_LABELS[f] for f in FAMILY_LABELS if f in families)
            return None, (f"option '{name}' is not supported on {_label(target)} "
                          f"(supported on: {allowed}).")
        fields[api_field] = value
    return fields, None


def normalize_ports(ports):
    """Return (ports, err): the trimmed, de-duplicated port names (order kept)."""
    if not isinstance(ports, list) or not ports:
        return None, "ports is required (a non-empty list of port names, e.g. ['1/1/5'])."
    out = []
    for p in ports:
        name = str(p).strip()
        if not _PORT_RE.match(name):
            return None, f"'{name}' is not a valid port name (e.g. '1/1/5', '8', 'GE 0/0/1')."
        if name not in out:
            out.append(name)
    return out, None


def normalize_show_commands(commands):
    """Return (commands, err): the trimmed commands, each a single 'show ...' line."""
    if not isinstance(commands, list) or not commands:
        return None, "commands is required (a non-empty list of 'show ...' commands)."
    if len(commands) > MAX_SHOW_COMMANDS:
        return None, f"at most {MAX_SHOW_COMMANDS} commands can be run per call."
    out = []
    for c in commands:
        cmd = str(c).strip()
        if _CONTROL_CHARS_RE.search(cmd):
            return None, "a command must be a single line without control characters."
        if not _SHOW_RE.match(cmd):
            return None, f"'{cmd}' is refused: only 'show ...' commands can be run."
        if "{{" in cmd:
            return None, (f"'{cmd}' still contains a {{{{placeholder}}}}; replace it "
                          "with an actual value.")
        out.append(cmd)
    return out, None


async def uplink_ports(auth, target, ports):
    """
    Return the requested ports that Central flags as uplinks of the switch.
    Raises if the port list cannot be read in full, so the caller fails closed.
    """
    data = await auth.get(
        f"{MON_API_BASE}/switches/{path_seg(target['monitoring_id'])}/interfaces"
    )
    items = data.get("items", [])
    if not items or (data.get("total") or 0) > len(items):
        raise RuntimeError("the interface list of the switch is empty or incomplete")
    flagged = {str(i.get("name")) for i in items if i.get("uplink")}
    return [p for p in ports if p in flagged]


# ----------------------------------------------------------- output hygiene

_CLI_MASK = "***"
_ENCODING_WORD = r"(?:ciphertext|plaintext|encrypted|sha256|sha1|md5|hash)"
_ENCODING = r"(?:" + _ENCODING_WORD + r"|[0-9])"
_STRONG_KEYWORD = (r"(?<![a-z0-9])(?:password|passphrase|secret|pre-shared-key|psk|"
                   r"auth-pass|priv-pass)(?![a-z0-9-])")
_VALUE = r'("[^"\n]*"|\S+)'
# Each rule keeps group 1 and masks group 2. Horizontal whitespace only: a rule
# must never run over a line break and mask the start of the next line.
_CLI_SECRET_RULES = (
    # "<keyword> ciphertext|plaintext|<index>... <value>"
    re.compile(r"(?i)((?:" + _STRONG_KEYWORD + r"|(?<![a-z0-9])(?:key|community))"
               r"[ \t]*[:=]?[ \t]+(?:" + _ENCODING + r"[ \t]+)+)" + _VALUE),
    # "<keyword> <up to 3 words> sha256|plaintext|... <value>" (AOS-S 'password manager ...')
    re.compile(r"(?i)(" + _STRONG_KEYWORD + r"[ \t]*[:=]?(?:[ \t]+\S+){0,3}?[ \t]+"
               + _ENCODING_WORD + r"[ \t]+)" + _VALUE),
    # "<keyword> <value>" / "<Keyword> : <value>"
    re.compile(r"(?i)(" + _STRONG_KEYWORD + r"[ \t]*[:=]?[ \t]+)"
               r"(?!" + _ENCODING + r"[ \t]|\*{3})" + _VALUE),
    # RADIUS / TACACS shared key on the server line
    re.compile(r"(?i)(\b(?:radius|tacacs)\S*[ \t].*?(?<![a-z0-9-])key[ \t]+)"
               r"(?!" + _ENCODING + r"[ \t]|\*{3})" + _VALUE),
    # a bare "key <value>" line (auth-server block on APs and gateways)
    re.compile(r"(?im)^([ \t]*key[ \t]+)(?!\*{3})" + _VALUE + r"[ \t]*$"),
    # "<something>-key <long opaque token>" (e.g. virtual-controller-key); public keys stay
    re.compile(r"(?im)((?<![a-z0-9-])(?!public-key\b)[a-z0-9]+(?:-[a-z0-9]+)*-key[ \t]+)"
               r"([A-Za-z0-9+/=$.]{16,})(?=[ \t]*$)"),
    # SNMP community strings, anywhere on an snmp line
    re.compile(r"(?i)(\bsnmp\S*[ \t](?:.*?[ \t])?community[ \t]+)"
               r"(?!" + _ENCODING + r"[ \t]|\*{3})" + _VALUE),
    # ArubaOS "snmp-server host <ip> version 1|2c <community>"
    re.compile(r"(?i)(\bsnmp-server[ \t]+host[ \t]+\S+[ \t]+version[ \t]+(?:1|2c)[ \t]+)(\S+)"),
    # ArubaOS SNMPv3 "auth-prot <alg> <hash> priv-prot <alg> <hash>"
    re.compile(r"(?i)(\b(?:auth-prot|priv-prot)[ \t]+\S+[ \t]+)(\S+)"),
    # ArubaOS "mgmt-user <name> [<role>] <hash>"
    re.compile(r"(?im)^([ \t]*mgmt-user[ \t]+\S+[ \t]+)(\S.*)$"),
)
_PEM_RE = re.compile(r"-----BEGIN [^-]+-----.*?-----END [^-]+-----", re.S)


def redact_cli_output(text: str) -> str:
    """
    Best-effort masking of credentials in CLI output before it is returned to
    the LLM ('show running-config' and similar print password hashes, shared
    secrets, SNMP communities and keys). Covers the usual '<keyword> <value>'
    configuration syntaxes; a secret printed in a free-form table cannot be
    recognized, which is why this is a safety net and not a guarantee.
    """
    text = _PEM_RE.sub("<PEM block omitted>", text or "")
    for rule in _CLI_SECRET_RULES:
        text = rule.sub(lambda m: m.group(1) + _CLI_MASK, text)
    return text


def clamp_output_chars(max_output_chars) -> int:
    """Normalize the per-command output budget to [500 .. MAX_OUTPUT_CHARS]."""
    try:
        n = int(max_output_chars)
    except (TypeError, ValueError):
        return DEFAULT_OUTPUT_CHARS
    return max(500, min(n, MAX_OUTPUT_CHARS))


def truncate(text: str, max_chars: int):
    """Return (text cut to max_chars, original length if it was cut else None)."""
    if len(text) <= max_chars:
        return text, None
    return text[:max_chars], len(text)


def sanitize_show_results(results, max_output_chars: int = DEFAULT_OUTPUT_CHARS) -> list:
    """Redact and size-limit the per-command outputs of a showCommands task."""
    out = []
    for r in results or []:
        text, total = truncate(redact_cli_output(r.get("output") or ""), max_output_chars)
        entry = {"command": r.get("command"), "output": text}
        if total:
            entry["truncated"] = True
            entry["total_chars"] = total
        out.append(entry)
    return out
