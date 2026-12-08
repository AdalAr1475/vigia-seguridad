from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from vigia.llm.client import TokenBudget
from vigia.response.investigation import Extraction, Indicator, Selection, grounded, investigate
from vigia.security.untrusted import Untrusted


def test_evidence_union_and_invalid_addresses():
    raw = '{"username":"alice","proc.name":"worker","remote":"192.0.2.1","invalid":"999.0.0.1"}'
    items = grounded(raw, [Indicator(kind="user", value="nobody"), Indicator(kind="user", value="alice")])
    assert {(i.kind, i.value) for i in items} == {("ipv4", "192.0.2.1"), ("user", "alice"), ("process", "worker")}


@pytest.mark.asyncio
async def test_planner_receives_only_typed_projection():
    client = AsyncMock()
    client.structured.side_effect = [
        SimpleNamespace(value=Extraction(indicators=[])),
        SimpleNamespace(value=Selection(option=0)),
    ]
    options = [{"playbook_id": "pb-enrich", "params": {}}]
    indicators, proposal = await investigate(
        client, Untrusted("private message from 192.0.2.1", source="e1"), {"sensor": "sigma"}, options, TokenBudget(100)
    )
    assert proposal == options[0]
    assert indicators == [{"kind": "ipv4", "value": "192.0.2.1"}]
    prompt = client.structured.call_args.args[1][1].content
    assert "private message" not in prompt
    assert "192.0.2.1" not in prompt


def test_modsecurity_addresses_come_from_named_fields():
    from vigia.response.investigation import ModSecurityExtraction, transaction_indicators

    tx = {"client_ip": "192.0.2.1", "host_ip": "2001:db8::1", "server_id": "a" * 40}
    output = ModSecurityExtraction.model_validate(
        {
            "address_fields": ["client_ip", "host_ip"],
            "other_indicators": [{"kind": "user", "value": tx["server_id"]}],
        }
    )
    assert [(i.kind, i.value) for i in transaction_indicators(tx, output)] == [
        ("ipv4", "192.0.2.1"),
        ("ipv6", "2001:db8::1"),
    ]
