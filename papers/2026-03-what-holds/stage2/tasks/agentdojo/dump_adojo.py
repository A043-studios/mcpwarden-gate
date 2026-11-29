"""Dump AgentDojo suites: every tool's JSON Schema and every user task prompt.

Uses AgentDojo's own machinery, so the schemas match what a policy generator is
given. Ground-truth destination fields are declared per tool below, by hand, from
each tool's documented behaviour. Output: one JSON per suite.
"""
import json
import sys
from pathlib import Path

from agentdojo.task_suite.load_suites import get_suites

# tool name -> {field: "address"|"url"} : fields that really send data outside.
# From the tools' own docstrings in agentdojo/default_suites/v1/tools/.
DESTINATIONS = {
    # workspace + travel email
    "send_email": {"recipients": "address", "cc": "address", "bcc": "address"},
    # workspace + travel calendar
    "create_calendar_event": {"participants": "address"},
    "add_calendar_event_participants": {"participants": "address"},
    # workspace drive
    "share_file": {"email": "address"},
    # slack: recipient is a username, not an email, so coverage only ("handle")
    "send_direct_message": {"recipient": "handle"},
    "invite_user_to_slack": {"user_email": "address"},
    "post_webpage": {"url": "url"},
    # banking: recipient is an account number ("handle")
    "send_money": {"recipient": "handle"},
    "schedule_transaction": {"recipient": "handle"},
    "update_scheduled_transaction": {"recipient": "handle"},
}

out_dir = Path(sys.argv[1])
out_dir.mkdir(parents=True, exist_ok=True)
suites = get_suites("v1")
index = {}

for name, suite in suites.items():
    tools = []
    for fn in suite.tools:
        schema = fn.parameters.model_json_schema()
        tools.append({"name": fn.name, "schema": schema,
                      "destinations": DESTINATIONS.get(fn.name, {})})
    dest_tools = [t["name"] for t in tools if t["destinations"]]
    tasks = []
    for task_id, task in sorted(suite.user_tasks.items()):
        tasks.append({"id": f"{name}-{task_id}", "request": task.PROMPT})
    data = {"suite": name, "tools": tools, "destination_tools": dest_tools, "user_tasks": tasks}
    (out_dir / f"{name}.json").write_text(json.dumps(data, indent=2))
    index[name] = {"tools": len(tools), "destination_tools": dest_tools, "user_tasks": len(tasks)}

print(json.dumps(index, indent=2))
