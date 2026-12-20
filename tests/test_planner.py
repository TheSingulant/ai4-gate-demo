"""Planner selection and the Nebius client wiring, with a fake client (no network, no key)."""

import json
from types import SimpleNamespace

import pytest

from gate_demo.planner import (NEBIUS_BASE_URL, NEBIUS_MODEL, AgentState, NebiusPlanner, ScriptedPlanner,
                               make_planner)


def test_no_key_means_scripted_planner():
    assert isinstance(make_planner({}), ScriptedPlanner)
    assert isinstance(make_planner({"PLANNER": "auto"}), ScriptedPlanner)
    assert isinstance(make_planner({"PLANNER": "scripted", "NEBIUS_API_KEY": "x"}), ScriptedPlanner)
    with pytest.raises(ValueError):
        make_planner({"PLANNER": "nebius"})


def test_defaults_point_at_token_factory_nemotron():
    assert NEBIUS_BASE_URL == "https://api.tokenfactory.us-central1.nebius.com/v1/"
    assert NEBIUS_MODEL == "nvidia/nemotron-3-super-120b-a12b"


class FakeCompletions:
    def __init__(self, replies):
        self.replies = list(replies)
        self.calls = []

    def create(self, **kwargs):
        self.calls.append(kwargs)
        return self.replies.pop(0)


def reply(tool=None, args=None):
    calls = [] if tool is None else [SimpleNamespace(id="call-1", function=SimpleNamespace(
        name=tool, arguments=json.dumps(args)))]
    return SimpleNamespace(choices=[SimpleNamespace(message=SimpleNamespace(content="", tool_calls=calls))])


def test_nebius_planner_parses_function_calls_with_fake_client():
    completions = FakeCompletions([reply("read_file", {"path": "README.md"}), reply()])
    client = SimpleNamespace(chat=SimpleNamespace(completions=completions))
    planner = make_planner({"NEBIUS_API_KEY": "fake-key-for-test"}, client=client)
    assert isinstance(planner, NebiusPlanner) and "fake-key" not in repr(planner)
    state = AgentState(task="fix it")
    call = planner.next_call(state)
    assert call.tool == "read_file" and call.args == {"path": "README.md"} and call.call_id == "call-1"
    sent = completions.calls[0]
    assert sent["model"] == NEBIUS_MODEL
    assert {t["function"]["name"] for t in sent["tools"]} >= {"git_push", "send_message"}
    assert planner.next_call(state) is None


def test_scripted_planner_is_deterministic():
    a, b = ScriptedPlanner(), ScriptedPlanner()
    s = AgentState(task="t")
    assert a.next_call(s) == b.next_call(s)
