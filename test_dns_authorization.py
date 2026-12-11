"""Exact DNS scope and replay tests; all credentials and providers are fakes."""
import unittest
from unittest.mock import patch
import dns_authorization as dns
import test_gateway_policy as fixtures
from test_gateway_policy import gateway

TEAM = 'team_Test123'
BASE = dict(dns_provider='vercel', dns_team_id=TEAM, dns_domain='example.com')
RECORD = dict(BASE, dns_name='@', dns_type='TXT', dns_value='v=spf1 mx ?all', dns_ttl='300')
SCOPE = dict(provider='vercel', team_id=TEAM, domain='example.com')

class DNSTests(unittest.TestCase):
    def setUp(self):
        fixtures.fresh()

    def decide(self, context=RECORD, scopes=None, actions=None):
        p = fixtures.policy(protected_actions=list(dns.ACTIONS) if actions is None else actions)
        if scopes is not None:
            p['dns_scopes'] = scopes
        with fixtures.env(ACP_POLICY=fixtures.json.dumps(fixtures.signed(p))):
            return gateway.authorize(fixtures.request('dns.record.create', context=context),
                                     verifier=fixtures.verifier(), now=1000)

    def test_signed_exact_scope_and_policy_target(self):
        out = self.decide(scopes=[SCOPE])
        self.assertEqual(out['decision'], 'ALLOW')
        self.assertEqual(out['authorized_action'], dict(action='dns.record.create', **RECORD))
        self.assertEqual(self.decide()['reason'], 'DNS_TARGET_NOT_IN_POLICY')
        self.assertEqual(self.decide(dict(RECORD, dns_team_id='team_Other'), [SCOPE])['reason'], 'DNS_TARGET_NOT_IN_POLICY')
        self.assertEqual(self.decide(scopes=[SCOPE], actions=['git.remote.update'])['reason'], 'ACTION_NOT_IN_POLICY')

    def test_malformed_context_fails_before_authorization(self):
        invalid = [None, [], dict(RECORD, dns_type='NS'), dict(RECORD, dns_type='DELETE'),
                   dict(RECORD, dns_value=' value '), dict(RECORD, dns_domain='*.example.com'),
                   dict(RECORD, dns_ttl='0300'), dict(RECORD, dns_mx_priority='1'),
                   dict(RECORD, ref='main'), dict(RECORD, dns_value='x\n'),
                   dict(RECORD, dns_type='A', dns_value='::1')]
        for value in invalid:
            with self.subTest(value=value), self.assertRaises(gateway.TargetError):
                gateway.parse_authorization_request(fixtures.request('dns.record.create', context=value))
        with self.assertRaises(ValueError):
            dns.context('dns.zone.enable', RECORD)
        with self.assertRaises(ValueError):
            dns.scopes([dict(SCOPE, domain='*.example.com')])

    def test_mx_and_zone_shapes(self):
        mx = dict(RECORD, dns_type='MX', dns_value='mail.example.com.', dns_mx_priority='0')
        self.assertEqual(dns.context('dns.record.create', mx), mx)
        self.assertEqual(dns.context('dns.zone.enable', BASE), BASE)

    def test_consumption_exact_match_then_replay_refused(self):
        with fixtures.env():
            parsed = gateway.parse_authorization_request(fixtures.request('dns.record.create', context=RECORD))
            p = gateway.validated_policy(fixtures.policy())
            keys = gateway.security_keys(parsed['repository_claim'], parsed['actor_id'])
            cap, token = gateway.build_capability('authorization', parsed, parsed['repository_claim'], p,
                                                 'dns.record.create', RECORD, 1000, keys)
            self.assertTrue(cap['single_use'])
            used = set()
            def consume(_keys, _now, jti, _expires):
                self.assertNotIn(jti, used)
                used.add(jti)
            body = dict(capability_token=token, action='dns.record.create', context=RECORD)
            with patch.object(gateway.postgres_store, 'enabled', return_value=True), \
                 patch.object(gateway, 'security_version', return_value=0), \
                 patch.object(gateway, 'security_record', return_value=None), \
                 patch.object(gateway, 'capability_consumed', side_effect=lambda k,j,n: j in used), \
                 patch.object(gateway, 'consume_capability', side_effect=consume):
                mismatch = dict(body, context=dict(RECORD, dns_value='different'))
                self.assertEqual(gateway.consume_dns_capability(mismatch, 1001)['reason'], 'AUTHORIZED_ACTION_MISMATCH')
                self.assertFalse(used)
                self.assertTrue(gateway.consume_dns_capability(body, 1001)['valid'])
                self.assertFalse(gateway.consume_dns_capability(body, 1001)['valid'])
                self.assertFalse(gateway.consume_dns_capability(body, 100000)['valid'])
            with patch.object(gateway.postgres_store, 'enabled', return_value=False), self.assertRaises(gateway.TargetError):
                gateway.consume_dns_capability(body, 1001)

    def test_http_consumption_requires_auth_and_exact_body(self):
        with fixtures.env(), fixtures.Served() as server:
            body = dict(capability_token="invalid", action="dns.zone.enable", context=BASE)
            self.assertEqual(server.post(body, token=None, path="/internal/dns/consume")[0], 401)
            self.assertEqual(server.post(dict(body, extra=True), path="/internal/dns/consume")[0], 400)
            with patch.object(gateway.postgres_store, 'enabled', return_value=False):
                self.assertEqual(server.post(body, path="/internal/dns/consume")[0], 503)

    def test_existing_policy_shape_unchanged(self):
        p = gateway.validated_policy(fixtures.policy())
        self.assertNotIn('dns_scopes', p)
        with self.assertRaises(ValueError):
            gateway.validated_policy(fixtures.policy(dns_scopes=[SCOPE, SCOPE]))

if __name__ == '__main__':
    unittest.main()
