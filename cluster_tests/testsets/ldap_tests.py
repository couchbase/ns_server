# @author Couchbase <info@couchbase.com>
# @copyright 2023-Present Couchbase, Inc.
#
# Use of this software is governed by the Business Source License included in
# the file licenses/BSL-Couchbase.txt.  As of the Change Date specified in that
# file, in accordance with the Business Source License, use of this software
# will be governed by the Apache License, Version 2.0, included in the file
# licenses/APL2.txt.
import socket
import sys
import threading

import testlib
from ldap_test import LdapServer


class LdapTests(testlib.BaseTestSet):
    port = 10389
    admin_dn = 'cn=admin,dc=example,dc=com'
    admin_password = 'pass1'
    user = 'ldap_user'
    user1 = 'ldap.user'
    user_password = 'test_password_472956922354'
    group = 'test_group'


    @staticmethod
    def requirements():
        return testlib.ClusterRequirements(edition="Enterprise")


    def setup(self):
        user_dn = f'cn={LdapTests.user},ou=users,dc=example,dc=com'
        user1_dn = f'cn={LdapTests.user1},ou=users,dc=example,dc=com'
        delay_for_macos = 10 if sys.platform == "darwin" else 0
        self.server = LdapServer({
          'port': LdapTests.port,
          'bind_dn': LdapTests.admin_dn,
          'password': LdapTests.admin_password,
          'base': {'objectclass': ['domain'],
                   'dn': 'dc=example,dc=com',
                   'attributes': {'dc': 'example'}},
          'entries': [
            {'objectclass': 'OrganizationalUnit',
             'dn': 'ou=users,dc=example,dc=com',
             'attributes': {'ou': 'users'}},
            {'objectclass': 'person',
             'dn': user_dn,
             'attributes': {'cn': LdapTests.user,
                            'userPassword': LdapTests.user_password}},
            {'objectclass': 'person',
             'dn': user1_dn,
             'attributes': {'cn': LdapTests.user1,
                            'userPassword': LdapTests.user_password}},
            {'objectclass': 'OrganizationalUnit',
             'dn': 'ou=groups,dc=example,dc=com',
             'attributes': {'ou': 'groups'}},
            {'objectclass': 'GroupOfNames',
             'dn': f'cn={LdapTests.group},ou=groups,dc=example,dc=com',
             'attributes': {'cn': LdapTests.group,
                            'member': [user_dn]}}
          ]}, java_delay=delay_for_macos)
        self.server.start()
        testlib.delete_config_key(self.cluster, 'ldap_settings')


    def test_teardown(self):
        # Delete ldap settings first: if a test left ldap authorization
        # enabled with unreachable hosts, deleting an external user would
        # trigger a (potentially slow) ldap groups lookup
        testlib.delete_config_key(self.cluster, 'ldap_settings')
        testlib.ensure_deleted(
            self.cluster, f'/settings/rbac/users/external/{LdapTests.user}')
        testlib.ensure_deleted(
            self.cluster, f'/settings/rbac/users/external/{LdapTests.user1}')
        testlib.ensure_deleted(
            self.cluster, f'/settings/rbac/groups/{LdapTests.group}')


    def teardown(self):
        self.server.stop()


    def basic_set_and_get_test(self):
        actual_defaults = testlib.get_succ(self.cluster,
                                           '/settings/ldap').json()
        expected_defaults = {'authenticationEnabled': False,
                             'authorizationEnabled': False,
                             'hosts': [],
                             'port': 389,
                             'encryption': 'None',
                             'userDNMapping': 'None',
                             'bindDN': '',
                             'bindPass': '',
                             'maxParallelConnections': 100,
                             'maxCacheSize': 10000,
                             'maxGroupCacheSize': 1000,
                             'requestTimeout': 5000,
                             'nestedGroupsEnabled': False,
                             'nestedGroupsMaxDepth': 10,
                             'failOnMaxDepth': False,
                             'cacheValueLifetime': 300000,
                             'middleboxCompMode': True,
                             'serverCertValidation': True}
        assert expected_defaults == actual_defaults, \
                f"Default settings are incorrect {actual_defaults}"
        settings = {'authenticationEnabled': 'true',
                    'authorizationEnabled': 'true',
                    'hosts': 'host1,host2',
                    'port': 636,
                    'encryption': 'TLS',
                    'bindDN': 'cn=test',
                    'bindPass': 'pass',
                    'userDNMapping': '{"query":"dc=example??one?(cn=%u)"}',
                    'middleboxCompMode': 'false',
                    'groupsQuery': 'dc=example??one?(member=%D)'}
        expected = expected_defaults.copy()
        expected.update({'authenticationEnabled': True,
                         'authorizationEnabled': True,
                         'hosts': ['host1', 'host2'],
                         'port': 636,
                         'encryption': 'TLS',
                         'bindDN': 'cn=test',
                         'bindPass': '**********',
                         'userDNMapping': {"query":"dc=example??one?(cn=%u)"},
                         'middleboxCompMode': False,
                         'groupsQuery': 'dc=example??one?(member=%D)'})
        testlib.post_succ(self.cluster, '/settings/ldap', data=settings)
        actual = testlib.get_succ(self.cluster, '/settings/ldap').json()
        assert expected == actual, f"Returned settings are incorrect: {actual}"


    def json_set_and_get_test(self):
        settings = {'authenticationEnabled': True,
                    'authorizationEnabled': True,
                    'hosts': ['host1', 'host2'],
                    'port': 636,
                    'encryption': 'TLS',
                    'bindDN': 'cn=test',
                    'bindPass': 'pass',
                    'userDNMapping': {'query':'dc=example??one?(cn=%u)'},
                    'groupsQuery': 'dc=example??one?(member=%D)',
                    'bindMethod': 'Simple',
                    'maxParallelConnections': 100,
                    'maxCacheSize': 1000,
                    'maxGroupCacheSize': 1000,
                    'cacheValueLifetime': 5000,
                    'requestTimeout': 5000,
                    'nestedGroupsEnabled': False,
                    'nestedGroupsMaxDepth': 10,
                    'failOnMaxDepth': True,
                    'middleboxCompMode': True,
                    'serverCertValidation': True}
        expected = settings.copy()
        expected.update({'bindPass': '**********'})
        testlib.post_succ(self.cluster, '/settings/ldap', json=settings)
        actual = testlib.get_succ(self.cluster, '/settings/ldap').json()
        assert expected == actual, f"Returned settings are incorrect: {actual}"


    def external_user_query_test(self):
        settings = {'authenticationEnabled': 'true',
                    'authorizationEnabled': 'false',
                    'hosts': 'localhost',
                    'port': LdapTests.port,
                    'encryption': 'None',
                    'bindDN': LdapTests.admin_dn,
                    'bindPass': LdapTests.admin_password,
                    'userDNMapping':
                    '{"query":"ou=users,dc=example,dc=com??one?(cn=%u)"}'}
        external_user_test(self, LdapTests.user, settings)


    def external_user_template_test(self):
        settings = {'authenticationEnabled': 'true',
                    'authorizationEnabled': 'false',
                    'hosts': 'localhost',
                    'port': LdapTests.port,
                    'encryption': 'None',
                    'bindDN': LdapTests.admin_dn,
                    'bindPass': LdapTests.admin_password,
                    'userDNMapping':
                    '{"template":"cn=%u,ou=users,dc=example,dc=com"}'}
        external_user_test(self, LdapTests.user, settings)


    def external_user1_query_test(self):
        settings = {'authenticationEnabled': 'true',
                    'authorizationEnabled': 'false',
                    'hosts': 'localhost',
                    'port': LdapTests.port,
                    'encryption': 'None',
                    'bindDN': LdapTests.admin_dn,
                    'bindPass': LdapTests.admin_password,
                    'userDNMapping':
                    '{"query":"ou=users,dc=example,dc=com??one?(cn=%u)"}'}
        external_user_test(self, LdapTests.user1, settings)


    def external_user1_template_test(self):
        settings = {'authenticationEnabled': 'true',
                    'authorizationEnabled': 'false',
                    'hosts': 'localhost',
                    'port': LdapTests.port,
                    'encryption': 'None',
                    'bindDN': LdapTests.admin_dn,
                    'bindPass': LdapTests.admin_password,
                    'userDNMapping':
                    '{"template":"cn=%u,ou=users,dc=example,dc=com"}'}
        external_user_test(self, LdapTests.user1, settings)


    def ldap_group_test(self):
        LDAPSettings = {'authenticationEnabled': 'true',
                        'authorizationEnabled': 'true',
                        'hosts': 'localhost',
                        'port': LdapTests.port,
                        'encryption': 'None',
                        'bindDN': LdapTests.admin_dn,
                        'bindPass': LdapTests.admin_password,
                        'userDNMapping': '{"query":"ou=users,dc=example,dc=com??one?(cn=%u)"}',
                        'groupsQuery': 'ou=groups,dc=example,dc=com??one?(member=%D)'}
        testlib.post_succ(self.cluster, '/settings/ldap', data=LDAPSettings)
        testlib.ensure_deleted(self.cluster, f'/settings/rbac/users/external/{LdapTests.user}')
        testlib.ensure_deleted(self.cluster, f'/settings/rbac/groups/{LdapTests.group}')
        res = testlib.get_succ(self.cluster, '/whoami', auth=(LdapTests.user, LdapTests.user_password))
        assert [] == res.json()['roles']
        testlib.put_succ(self.cluster,
                         f'/settings/rbac/groups/{LdapTests.group}',
                         data={'ldap_group_ref':f'cn={LdapTests.group},ou=groups,dc=example,dc=com',
                               'roles': ''})
        res = testlib.get_succ(self.cluster, '/whoami',
                               auth=(LdapTests.user, LdapTests.user_password))
        assert [] == res.json()['roles']
        testlib.put_succ(self.cluster,
                         f'/settings/rbac/groups/{LdapTests.group}',
                         data={'ldap_group_ref':f'cn={LdapTests.group},ou=groups,dc=example,dc=com',
                               'roles': 'admin'})
        res = testlib.get_succ(self.cluster, '/whoami',
                               auth=(LdapTests.user, LdapTests.user_password))
        assert [{'role': 'admin'}] == res.json()['roles']


    def advanced_mapping_test(self):
        testlib.post_succ(self.cluster, '/settings/ldap',
                          json={'authenticationEnabled': False})
        mapping = [{'match': '^(\\S+)@(\\S+)\\.(\\S+)\\.com$',
                    'substitution': 'cn={0},ou={1},dc={2},dc=com'},
                   {'match': '^(\\S+)@(\\S+)\\.(\\S+)\\.org$',
                    'ldapQuery': 'ou={1},dc={2},dc=com??one?(cn={0})'}]
        LDAPSettings = {'authenticationEnabled': True,
                        'authorizationEnabled': False,
                        'hosts': ['localhost'],
                        'port': LdapTests.port,
                        'encryption': 'None',
                        'bindDN': LdapTests.admin_dn,
                        'bindPass': LdapTests.admin_password,
                        'userDNMapping': {'advanced': mapping}}
        testlib.post_succ(self.cluster, '/settings/ldap', json=LDAPSettings)
        testlib.get_succ(self.cluster, '/whoami',
                         auth=(f'{LdapTests.user}@users.example.com',
                               LdapTests.user_password))
        testlib.get_succ(self.cluster, '/whoami',
                         auth=(f'{LdapTests.user}@users.example.org',
                               LdapTests.user_password))
        testlib.get_fail(self.cluster, '/whoami', 401,
                         auth=(f'{LdapTests.user}@users.example.net',
                               LdapTests.user_password))
        testlib.get_fail(self.cluster, '/whoami', 401,
                         auth=('wrong_username@users.example.com',
                               LdapTests.user_password))


    def user_changes_dont_query_ldap_test(self):
        # Roles of the user being created, updated or deleted are only needed
        # to verify that the requester is allowed to manage this user. Full
        # Admin is allowed to manage any user, so LDAP shouldn't be queried
        # for the user's groups, even if LDAP authorization is enabled.
        # Deleting a non-existent user also doesn't need any roles, whoever
        # the requester is.
        user = 'ldap_lookup_free_user'
        user_path = f'/settings/rbac/users/external/{user}'
        # roles_cache renews the roles of external users who logged in
        # earlier (e.g. in other tests) on any ldap settings or user change,
        # which queries LDAP regardless of the code under test
        for node in self.cluster.connected_nodes:
            testlib.diag_eval(
                node,
                'ok = active_cache:flush(roles_cache), '
                'ok = active_cache:flush('
                '{roles_cache, ns_node_disco:couchdb_node()}).')
        with LdapConnectionCounter() as ldap, \
             local_user(self.cluster, 'user_admin_external') as user_admin:
            settings = {'authenticationEnabled': 'true',
                        'authorizationEnabled': 'true',
                        'hosts': '127.0.0.1',
                        'port': ldap.port,
                        'encryption': 'None',
                        'bindDN': LdapTests.admin_dn,
                        'bindPass': LdapTests.admin_password,
                        'userDNMapping':
                        '{"query":"ou=users,dc=example,dc=com??one?(cn=%u)"}',
                        'groupsQuery':
                        'ou=groups,dc=example,dc=com??one?(member=%D)'}
            testlib.post_succ(self.cluster, '/settings/ldap', data=settings)
            try:
                testlib.delete_fail(self.cluster, user_path, 404)
                testlib.delete_fail(self.cluster, user_path, 404,
                                    auth=user_admin)
                testlib.put_succ(self.cluster, user_path,
                                 data={'roles': 'ro_admin'})
                testlib.put_succ(self.cluster, user_path,
                                 data={'roles': 'admin'})
                testlib.delete_succ(self.cluster, user_path)
                assert ldap.count == 0, \
                    f'LDAP was queried {ldap.count} times'

                # Make sure the check above is meaningful: a less privileged
                # admin needs the user's LDAP groups to be checked, so it
                # should reach the server
                testlib.put_succ(self.cluster, user_path,
                                 data={'roles': 'ro_admin'})
                testlib.delete(self.cluster, user_path, auth=user_admin)
                assert ldap.count > 0, 'LDAP was not queried'
            finally:
                testlib.delete_config_key(self.cluster, 'ldap_settings')
                testlib.ensure_deleted(self.cluster, user_path)


    def ldap_group_admin_protected_test(self):
        # A user who is Full Admin via an LDAP group can't be updated or
        # deleted by a less privileged admin (MB-65164)
        user_path = f'/settings/rbac/users/external/{LdapTests.user}'
        group_path = f'/settings/rbac/groups/{LdapTests.group}'
        group_ref = f'cn={LdapTests.group},ou=groups,dc=example,dc=com'
        settings = {'authenticationEnabled': 'true',
                    'authorizationEnabled': 'true',
                    'hosts': 'localhost',
                    'port': LdapTests.port,
                    'encryption': 'None',
                    'bindDN': LdapTests.admin_dn,
                    'bindPass': LdapTests.admin_password,
                    'userDNMapping':
                    '{"query":"ou=users,dc=example,dc=com??one?(cn=%u)"}',
                    'groupsQuery':
                    'ou=groups,dc=example,dc=com??one?(member=%D)'}
        testlib.post_succ(self.cluster, '/settings/ldap', data=settings)
        with local_user(self.cluster, 'user_admin_external') as user_admin:
            testlib.put_succ(self.cluster, group_path,
                             data={'ldap_group_ref': group_ref,
                                   'roles': 'admin'})
            testlib.put_succ(self.cluster, user_path,
                             data={'roles': 'external_stats_reader'})
            res = testlib.get_succ(self.cluster, '/whoami',
                                   auth=(LdapTests.user,
                                         LdapTests.user_password))
            assert {'role': 'admin'} in res.json()['roles'], \
                f'Unexpected roles: {res.json()["roles"]}'

            testlib.put_fail(self.cluster, user_path, 403,
                             data={'roles': 'external_stats_reader'},
                             auth=user_admin)
            testlib.delete_fail(self.cluster, user_path, 403, auth=user_admin)

            # Make sure the failures above are caused by the role that comes
            # from the LDAP group: once it is gone, the user can be managed
            testlib.put_succ(self.cluster, group_path,
                             data={'ldap_group_ref': group_ref,
                                   'roles': 'ro_admin'})
            testlib.put_succ(self.cluster, user_path,
                             data={'roles': 'external_stats_reader'},
                             auth=user_admin)
            testlib.delete_succ(self.cluster, user_path, auth=user_admin)


class local_user:
    """Temporary local user with given roles, returns its credentials"""
    def __init__(self, cluster, roles):
        self.cluster = cluster
        self.name = 'ldap_tests_' + testlib.random_str(8)
        self.password = testlib.random_str(16)
        self.roles = roles

    def __enter__(self):
        testlib.put_succ(self.cluster,
                         f'/settings/rbac/users/local/{self.name}',
                         data={'roles': self.roles,
                               'password': self.password})
        return (self.name, self.password)

    def __exit__(self, *args):
        testlib.ensure_deleted(self.cluster,
                               f'/settings/rbac/users/local/{self.name}')


class LdapConnectionCounter:
    """Fake LDAP server that counts and immediately closes connections"""
    def __init__(self):
        self.count = 0
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.bind(('127.0.0.1', 0))
        self.port = self.sock.getsockname()[1]

    def __enter__(self):
        self.sock.listen()
        self.sock.settimeout(0.1)
        self.stopped = threading.Event()
        self.thread = threading.Thread(target=self._accept_loop, daemon=True)
        self.thread.start()
        return self

    def __exit__(self, *args):
        self.stopped.set()
        self.thread.join()
        self.sock.close()

    def _accept_loop(self):
        while not self.stopped.is_set():
            try:
                conn, _ = self.sock.accept()
            except socket.timeout:
                continue
            self.count += 1
            conn.close()


def external_user_test(self, user, ldap_settings):
        testlib.post_succ(self.cluster, '/settings/ldap',
                          data={'authenticationEnabled': 'false'})
        testlib.put_succ(self.cluster,
                         f'/settings/rbac/users/external/{user}',
                         data={'roles': 'admin'})
        testlib.get_fail(self.cluster, '/whoami', 401,
                         auth=(user, LdapTests.user_password))
        testlib.post_succ(self.cluster, '/settings/ldap', data=ldap_settings)
        res = testlib.get_succ(self.cluster,
                               '/whoami',
                               auth=(user, LdapTests.user_password))
        assert [{'role': 'admin'}] == res.json()['roles']
