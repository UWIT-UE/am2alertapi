import copy
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

metric_dir = tempfile.TemporaryDirectory()
unittest.addModuleCleanup(metric_dir.cleanup)
environment = patch.dict(os.environ, {
    'ALERTAPI_TOKEN': 'test',
    'ALERTAPI_URL': 'https://example.invalid',
    'ALERT_ORGANIZATION': 'test',
    'PROMETHEUS_MULTIPROC_DIR': metric_dir.name,
})
environment.start()
unittest.addModuleCleanup(environment.stop)
import am2alertapi


class WatchdogTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        fixture = Path(__file__).with_name('alertmanager-alert-watchdog.json')
        self.payload = json.loads(fixture.read_text())
        self.client = am2alertapi.server.test_client()

    async def test_resolved_alert_is_ignored(self):
        self.payload['alerts'][0]['status'] = 'resolved'
        counter = am2alertapi.response_count.labels(api_endpoint='/watchdog', status_code='200')
        before = counter._value.get()
        with patch.object(am2alertapi.httpx, 'AsyncClient') as api_client:
            response = await self.client.post('/watchdog', json=self.payload)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(counter._value.get(), before + 1)
        api_client.assert_not_called()

    async def test_mixed_alerts_forward_only_firing_and_preserve_upstream_status(self):
        firing = self.payload['alerts'][0]
        firing['labels']['watchdog_timeout'] = '2'
        resolved = copy.deepcopy(firing)
        resolved['status'] = 'resolved'
        for alerts in ([resolved, firing], [firing, resolved]):
            with self.subTest(order=[alert['status'] for alert in alerts]):
                self.payload['alerts'] = alerts
                with patch.object(am2alertapi.httpx, 'AsyncClient') as api_client:
                    post = api_client.return_value.__aenter__.return_value.post
                    post.return_value.status_code = 503
                    response = await self.client.post('/watchdog', json=self.payload)
                self.assertEqual(response.status_code, 503)
                post.assert_awaited_once()
                self.assertEqual(post.await_args.args[0], am2alertapi.keepalive_endpoint)
                sent = json.loads(post.await_args.kwargs['data'])
                self.assertEqual(sent['urgency'], 1)
                self.assertEqual(sent['timeout'], 2)

    async def test_firing_alert_uses_default_timeout(self):
        with patch.object(am2alertapi.httpx, 'AsyncClient') as api_client:
            post = api_client.return_value.__aenter__.return_value.post
            post.return_value.status_code = 202
            response = await self.client.post('/watchdog', json=self.payload)
        self.assertEqual(response.status_code, 202)
        self.assertEqual(json.loads(post.await_args.kwargs['data'])['timeout'], 5)

    async def test_resolved_normal_alert_is_still_forwarded(self):
        self.payload['alerts'][0]['status'] = 'resolved'
        with patch.object(am2alertapi.httpx, 'AsyncClient') as api_client:
            post = api_client.return_value.__aenter__.return_value.post
            post.return_value.status_code = 202
            response = await self.client.post('/', json=self.payload)
        self.assertEqual(response.status_code, 202)
        self.assertEqual(post.await_args.args[0], am2alertapi.alert_endpoint)
        self.assertEqual(json.loads(post.await_args.kwargs['data'])['urgency'], 'OK')


if __name__ == '__main__':
    unittest.main()
