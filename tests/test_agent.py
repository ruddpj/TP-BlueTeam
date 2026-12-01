import json
import unittest
from datetime import datetime, timezone
from unittest.mock import patch

from fastapi import HTTPException
from fastapi.testclient import TestClient
from pydantic import ValidationError

from agent import main


class FakeResponse:
    def __init__(self, payload):
        self.payload = payload

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return False

    def read(self):
        return json.dumps(self.payload).encode()


class AgentTests(unittest.TestCase):
    def test_kibana_trigger_shape_is_accepted_and_extras_are_rejected(self):
        payload = {
            "source": "kibana",
            "rule_id": "rule-1",
            "rule_name": "High risk",
            "alert_id": "alert-1",
            "triggered_at": "2026-11-26T10:00:00Z",
        }
        trigger = main.AlertTrigger.model_validate(payload)
        self.assertEqual("rule-1", trigger.rule_id)
        self.assertEqual("alert-1", trigger.alert_id)

        with self.assertRaises(ValidationError):
            main.AlertTrigger.model_validate({**payload, "unexpected": True})

    def test_handler_returns_accepted_and_defers_graph(self):
        trigger = main.AlertTrigger(
            rule_id="rule-1",
            rule_name="High risk",
            triggered_at=datetime(2026, 11, 26, 10, tzinfo=timezone.utc),
        )
        with (
            patch.dict("os.environ", {"AGENT_WEBHOOK_TOKEN": "test-token"}),
            patch.object(main.agent_graph, "invoke", return_value={"events": {"values": []}}) as invoke,
            patch.object(main, "write_audit_record") as audit,
        ):
            main.trigger_records.clear()
            with main.trigger_queue.mutex:
                main.trigger_queue.queue.clear()
            response = main.handle_kibana_alert(trigger, "Bearer test-token")

            self.assertEqual("queued", response["status"])
            self.assertEqual("rule-1", response["rule_id"])
            invoke.assert_not_called()
            self.assertEqual(1, main.trigger_queue.qsize())
            audit.assert_called_once()
            queued = main.trigger_records[response["trigger_id"]]
            self.assertEqual("queued", queued["status"])

    def test_http_endpoint_returns_200(self):
        payload = {
            "source": "kibana",
            "rule_id": "rule-1",
            "rule_name": "High risk",
            "alert_id": "alert-1",
            "triggered_at": "2026-11-26T10:00:00Z",
        }
        main.trigger_records.clear()
        with main.trigger_queue.mutex:
            main.trigger_queue.queue.clear()
        with (
            patch.dict("os.environ", {"AGENT_WEBHOOK_TOKEN": "test-token"}),
            patch.object(
                main.agent_graph, "invoke", return_value={"events": {"values": []}}
            ),
            patch.object(main, "write_audit_record"),
        ):
            response = TestClient(main.app).post(
                "/webhook/kibana",
                json=payload,
                headers={"Authorization": "Bearer test-token"},
            )

        self.assertEqual(200, response.status_code)
        self.assertEqual("queued", response.json()["status"])

    def test_queue_and_trigger_status_are_available(self):
        payload = {
            "source": "kibana",
            "rule_id": "rule-1",
            "rule_name": "High risk",
            "triggered_at": "2026-11-26T10:00:00Z",
        }
        main.trigger_records.clear()
        with main.trigger_queue.mutex:
            main.trigger_queue.queue.clear()
        with (
            patch.dict("os.environ", {"AGENT_WEBHOOK_TOKEN": "test-token"}),
            patch.object(main, "write_audit_record"),
        ):
            client = TestClient(main.app)
            accepted = client.post(
                "/webhook/kibana",
                json=payload,
                headers={"Authorization": "Bearer test-token"},
            )
            trigger_id = accepted.json()["trigger_id"]
            trigger_status = client.get(f"/triggers/{trigger_id}")
            queue_status = client.get("/queue")

        self.assertEqual("queued", trigger_status.json()["status"])
        self.assertEqual(1, queue_status.json()["pending"])

    def test_audit_record_is_indexed_with_alert_id(self):
        captured = {}

        def fake_urlopen(request, timeout):
            captured["url"] = request.full_url
            captured["document"] = json.loads(request.data)
            return FakeResponse({})

        trigger = {
            "source": "kibana",
            "rule_id": "rule-1",
            "rule_name": "High risk",
            "alert_id": "alert-1",
            "triggered_at": "2026-11-26T10:00:00+00:00",
        }
        with patch.object(main, "urlopen", fake_urlopen):
            main.write_audit_record("trigger-1", trigger, 2)

        self.assertTrue(captured["url"].endswith("/agent-audit-logs/_doc"))
        self.assertEqual("alert-1", captured["document"]["alert_id"])
        self.assertEqual("trigger-1", captured["document"]["trigger_id"])
        self.assertEqual(2, captured["document"]["matched_events"])

    def test_handler_rejects_bad_token(self):
        trigger = main.AlertTrigger(rule_id="rule-1", rule_name="High risk")
        with patch.dict("os.environ", {"AGENT_WEBHOOK_TOKEN": "expected"}):
            with self.assertRaises(HTTPException) as error:
                main.handle_kibana_alert(trigger, "Bearer wrong")

        self.assertEqual(401, error.exception.status_code)

    def test_query_is_bounded_by_trigger_time_and_target_data_stream(self):
        trigger_time = datetime(2026, 11, 26, 10, tzinfo=timezone.utc)
        captured = {}

        def fake_urlopen(request, timeout):
            captured["query"] = json.loads(request.data)["query"]
            return FakeResponse({"columns": [], "values": []})

        state = {
            "trigger": {"triggered_at": trigger_time.isoformat()},
            "events": {},
        }
        with patch.dict("os.environ", {"ALERT_LOOKBACK_MINUTES": "60"}):
            with patch.object(main, "urlopen", fake_urlopen):
                result = main.query_high_risk_events(state)

        self.assertEqual([], result["events"]["values"])
        self.assertIn("FROM logs-app-*", captured["query"])
        self.assertIn(
            'TO_DATETIME("2026-11-26T09:00:00+00:00")', captured["query"]
        )
        self.assertIn(
            'TO_DATETIME("2026-11-26T10:02:00+00:00")', captured["query"]
        )


if __name__ == "__main__":
    unittest.main()
