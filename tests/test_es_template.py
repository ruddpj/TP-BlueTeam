import unittest
from unittest.mock import MagicMock, call, patch
from urllib.error import HTTPError
from urllib.request import Request

from scripts import setup_es_template


class IndexTemplateTests(unittest.TestCase):
    def test_api_request_adds_api_key_authorization(self):
        response = MagicMock()
        response.__enter__.return_value.read.return_value = b'{"ok": true}'
        with (
            patch.dict("os.environ", {"ELASTICSEARCH_API_KEY": "test-key"}, clear=True),
            patch.object(
                setup_es_template, "urlopen", return_value=response
            ) as urlopen,
        ):
            setup_es_template.api_request("/")

        request = urlopen.call_args.args[0]
        self.assertIsInstance(request, Request)
        self.assertEqual("ApiKey test-key", request.get_header("Authorization"))

    def test_api_request_adds_basic_authorization(self):
        response = MagicMock()
        response.__enter__.return_value.read.return_value = b'{"ok": true}'
        with (
            patch.dict(
                "os.environ",
                {
                    "ELASTICSEARCH_USERNAME": "test-user",
                    "ELASTICSEARCH_PASSWORD": "test-pass",
                },
                clear=True,
            ),
            patch.object(
                setup_es_template, "urlopen", return_value=response
            ) as urlopen,
        ):
            setup_es_template.api_request("/")

        request = urlopen.call_args.args[0]
        self.assertEqual(
            "Basic dGVzdC11c2VyOnRlc3QtcGFzcw==",
            request.get_header("Authorization"),
        )

    def test_api_request_rejects_partial_basic_credentials(self):
        with (
            patch.dict(
                "os.environ",
                {"ELASTICSEARCH_USERNAME": "test-user", "ELASTICSEARCH_PASSWORD": ""},
                clear=True,
            ),
            self.assertRaisesRegex(RuntimeError, "Both ELASTICSEARCH_USERNAME"),
        ):
            setup_es_template.api_request("/")

    def test_installs_template_and_updates_current_data_stream_mappings(self):
        with patch.object(setup_es_template, "api_request") as request:
            setup_es_template.install_template()

        self.assertEqual(
            call(
                f"/_index_template/{setup_es_template.TEMPLATE_NAME}",
                method="PUT",
                body=setup_es_template.INDEX_TEMPLATE,
            ),
            request.call_args_list[0],
        )
        self.assertEqual(
            call(
                "/logs-app-*/_mapping",
                method="PUT",
                body={"properties": setup_es_template.RISK_FIELD_MAPPINGS},
            ),
            request.call_args_list[1],
        )
        self.assertEqual(
            "long",
            setup_es_template.RISK_FIELD_MAPPINGS["event"]["properties"][
                "risk_score"
            ]["type"],
        )
        status = setup_es_template.RISK_FIELD_MAPPINGS["soc"]["properties"][
            "risk"
        ]["properties"]["status"]
        self.assertEqual("keyword", status["fields"]["keyword"]["type"])

    def test_ignores_missing_existing_data_stream_only(self):
        missing_stream = HTTPError(
            "/logs-app-*/_mapping", 404, "not found", {}, None
        )
        with patch.object(
            setup_es_template, "api_request", side_effect=[{}, missing_stream]
        ):
            setup_es_template.install_template()

    def test_propagates_other_mapping_errors(self):
        error = HTTPError("/logs-app-*/_mapping", 400, "bad mapping", {}, None)
        with patch.object(setup_es_template, "api_request", side_effect=[{}, error]):
            with self.assertRaises(HTTPError):
                setup_es_template.install_template()


if __name__ == "__main__":
    unittest.main()
