# @author Couchbase <info@couchbase.com>
# @copyright 2025-Present Couchbase, Inc.
#
# Use of this software is governed by the Business Source License included in
# the file licenses/BSL-Couchbase.txt.  As of the Change Date specified in that
# file, in accordance with the Business Source License, use of this software
# will be governed by the Apache License, Version 2.0, included in the file
# licenses/APL2.txt.

import os
import testlib
from testlib.test_tag_decorator import tag, Tag
from testlib.util import Service
from testsets.authn_tests import client_cert_auth
import json
import jwt
import time
import http.server
import threading
import socketserver
import subprocess
import ssl


class MockJWKSServer:
    """Mock HTTP(S) server for serving JWKS.

    Without arguments serves plain HTTP. Pass tls=True to serve HTTPS using
    the static test certs in resources/jwt/ (mock_jwks_chain.pem,
    mock_jwks_server.key, mock_jwks_ca.pem). In TLS mode the server sends the
    full [ServerCert, CACert] chain so OTP's partial_chain callback is invoked;
    the CA cert PEM is exposed via the ca_pem property for use as
    jwksUriTlsCa.
    """

    def __init__(self, initial_jwks, tls=False):
        self.jwks = initial_jwks
        self.port = self._get_free_port()
        self.is_available = True
        self._tls = tls
        self._httpd = None
        self._server_thread = None

        if tls:
            jwt_res = os.path.join(testlib.get_resources_dir(), "jwt")
            self._chain_file = os.path.join(jwt_res, "mock_jwks_chain.pem")
            self._key_file = os.path.join(jwt_res, "mock_jwks_server.key")
            self._ca_file = os.path.join(jwt_res, "mock_jwks_ca.pem")

        server_self = self

        class Handler(http.server.SimpleHTTPRequestHandler):
            def do_GET(handler_self):
                if not server_self.is_available:
                    handler_self.send_response(503)
                    handler_self.end_headers()
                    return

                handler_self.send_response(200)
                handler_self.send_header("Content-Type", "application/json")
                handler_self.send_header(
                    "Cache-Control", "public, max-age=3600"
                )  # 1 hour cache
                handler_self.end_headers()
                handler_self.wfile.write(json.dumps(server_self.jwks).encode())

            def log_message(self, format, *args):
                pass

        self._handler = Handler

    def _get_free_port(self):
        with socketserver.TCPServer(("", 0), None) as s:
            return s.server_address[1]

    def __enter__(self):
        self.start()
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        self.stop()

    @property
    def url(self):
        scheme = "https" if self._tls else "http"
        return f"{scheme}://localhost:{self.port}"

    @property
    def ca_pem(self):
        """PEM of the CA cert (only valid when tls=True)."""
        with open(self._ca_file) as f:
            return f.read()

    def start(self):
        self._httpd = http.server.HTTPServer(("localhost", self.port),
                                             self._handler)
        if self._tls:
            ssl_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ssl_ctx.load_cert_chain(self._chain_file, self._key_file)
            self._httpd.socket = ssl_ctx.wrap_socket(self._httpd.socket,
                                                     server_side=True)
        self._server_thread = threading.Thread(target=self._httpd.serve_forever)
        self._server_thread.daemon = True
        self._server_thread.start()
        self.is_available = True

    def stop(self):
        if self._server_thread:
            self._httpd.shutdown()
            self._httpd.server_close()
            self._server_thread.join()
            self._server_thread = None

    def set_unavailable(self):
        """Simulate server being down"""
        self.is_available = False

    def set_available(self):
        """Restore server availability"""
        self.is_available = True

    def rotate_keys(self, new_jwks):
        """Update the served JWKS"""
        self.jwks = new_jwks


class JWTTests(testlib.BaseTestSet):
    test_bucket = "test-jwt-bucket"

    def __init__(self, cluster):
        super().__init__(cluster)
        # Use single endpoint for all JWT operations
        self.endpoint = "/settings/jwt"
        self.external_users = []

    @staticmethod
    def requirements():
        return testlib.ClusterRequirements(
            edition="Enterprise",
            num_vbuckets=16,
            buckets=[{"name": JWTTests.test_bucket, "ramQuota": 100}],
            include_services=[Service.KV, Service.QUERY],
            # Storing an issuer secret requires config encryption at rest and
            # n2n encryption. Config encryption is on by default on
            # Enterprise; n2n is not, so ask for it here.
            encryption=True,
        )

    def setup(self):
        audit_payload = {"auditdEnabled": "true"}
        testlib.post_succ(self.cluster, "/settings/audit", data=audit_payload)

        # Not configured by default - returns 200 with empty issuers list
        r = testlib.get_succ(self.cluster, self.endpoint)
        assert r.json() == {"enabled": False, "issuers": []}
        r = testlib.get_succ(self.cluster, "/settings/rbac")
        assert r.json()["jwtEnabled"] is False

    def teardown(self):
        testlib.delete_succ(self.cluster, self.endpoint)
        # After DELETE, returns 200 with empty issuers list (not configured)
        r = testlib.get_succ(self.cluster, self.endpoint)
        assert r.json() == {"enabled": False, "issuers": []}

        audit_payload = {"auditdEnabled": "false"}
        testlib.post_succ(self.cluster, "/settings/audit", data=audit_payload)

        # Clean up all test users
        for username in self.external_users:
            testlib.delete_succ(
                self.cluster, f"/settings/rbac/users/external/{username}"
            )

        # Clean up all test groups
        test_groups = [
            "jwt_bucket_admins",
            "jwt_data_admins",
        ]
        for group in test_groups:
            testlib.delete_succ(self.cluster, f"/settings/rbac/groups/{group}")

    def create_test_groups(self):
        """Create RBAC groups used by tests"""
        groups = [
            ("jwt_bucket_admins", "bucket_admin[*],query_select[*]"
             ",query_use_sequential_scans[*]"),
            ("jwt_data_admins", "data_reader[*],data_writer[*]"),
        ]
        for name, roles in groups:
            group_data = {"roles": roles, "description":
                          f"JWT test group for {name}"}
            testlib.put_succ(
                self.cluster, f"/settings/rbac/groups/{name}", data=group_data
            )

    def load_jwks(self):
        """Load JWKS from test resources"""
        jwks_path = os.path.join(testlib.get_resources_dir(), "jwt",
                                 "jwks.json")
        with open(jwks_path, "r") as f:
            return json.load(f)

    def configure_jwt(self, maps=None):
        """Configure JWT with optional mapping patterns"""
        issuer = {
            "name": "test-issuer",
            "audienceHandling": "any",
            "subClaim": "sub",
            "audClaim": "aud",
            "audiences": ["test-audience"],
            "signingAlgorithm": "RS256",
            "publicKeySource": "jwks",
            "jwks": self.jwks,
            "jitProvisioning": True,
        }
        if maps:
            issuer.update(maps)

        payload = {
            "enabled": True,
            "jwksUriRefreshIntervalS": 14400,
            "issuers": [issuer],
        }
        testlib.put_succ(self.cluster, self.endpoint, json=payload)

    @staticmethod
    def get_supported_algorithms():
        """Return the list of all supported JWT signing algorithms."""
        return [
            "RS256", "RS384", "RS512", "PS256", "PS384", "PS512",
            "ES256", "ES256K", "ES384", "ES512", "EdDSA"
        ]

    @staticmethod
    def get_algorithms_for_key_prefix(key_prefix):
        """Maps a PEM file prefix to compatible JWT algorithms.

        Args:
            key_prefix: The key prefix from filename (e.g., "rsa", "es256")

        Returns:
            List of compatible algorithms for this key type
        """
        mapping = {
            "rsa": ["RS256", "RS384", "RS512", "PS256", "PS384", "PS512"],
            "es256": ["ES256"],
            "es256k": ["ES256K"],
            "es384": ["ES384"],
            "es512": ["ES512"],
            "ed25519": ["EdDSA"],
            "ed448": ["EdDSA"]
        }

        if key_prefix not in mapping:
            raise ValueError(f"Unknown key prefix: {key_prefix}")

        return mapping[key_prefix]

    def verify_pem_resources(self):
        """Verify that all required PEM files exist and cover all supported
        algorithms.

        This function:
        1. Checks that all expected PEM files exist in the resources directory
        2. Verifies that the PEM files cover all algorithms in
           get_supported_algorithms()

        Returns:
            Tuple of (pem_files, resources_dir)

        Raises:
            RuntimeError: If prerequisites are not met
        """
        supported_algorithms = set(self.get_supported_algorithms())
        resources_dir = os.path.join(testlib.get_resources_dir(), "jwt")

        pem_files = [
            f for f in os.listdir(resources_dir)
            if f.startswith("mock_") and f.endswith("_public.pem")
        ]

        # We should have test files for RSA, ES256, ES256K, ES384, ES512,
        # ED25519, and ED448
        expected_pem_count = 7
        assert len(pem_files) == expected_pem_count, (
            f"Expected {expected_pem_count} PEM files but found "
            f"{len(pem_files)}: {pem_files}"
        )

        covered_algorithms = set()
        for pem_file in pem_files:
            key_prefix = pem_file.split("_")[1]

            try:
                # Add all algorithms compatible with this key type
                algorithms = self.get_algorithms_for_key_prefix(key_prefix)
                covered_algorithms.update(algorithms)
            except ValueError as e:
                raise RuntimeError(f"Error processing {pem_file}: {str(e)}")

        missing_algorithms = supported_algorithms - covered_algorithms
        if missing_algorithms:
            raise RuntimeError(
                f"The following algorithms are not covered by PEM files: "
                f"{missing_algorithms}"
            )

        return pem_files, resources_dir

    # REST API Configuration Tests
    def basic_api_test(self):
        # Load a JWKS that contains valid ES256 and RSA keys.
        jwks_path = os.path.join(testlib.get_resources_dir(), "jwt",
                                 "jwks.json")
        with open(jwks_path, "r") as f:
            jwks = json.load(f)

        # Test adding first issuer
        payload = {
            "enabled": True,
            "jwksUriRefreshIntervalS": 14400,
            "issuers": [
                {
                    "name": "iss1",
                    "audienceHandling": "any",
                    "subClaim": "sub",
                    "audClaim": "aud",
                    "audiences": ["abc"],
                    "signingAlgorithm": "RS256",
                    "publicKeySource": "jwks",
                    "jwks": jwks,
                }
            ],
        }

        testlib.put_succ(self.cluster, self.endpoint, json=payload)

        # Verify first issuer was added
        r = testlib.get_succ(self.cluster, self.endpoint)
        assert len(r.json()["issuers"]) == 1
        assert r.json()["issuers"][0]["name"] == "iss1"
        assert r.json()["issuers"][0]["jwks"] == jwks
        r = testlib.get_succ(self.cluster, "/settings/rbac")
        assert r.json()["jwtEnabled"] is True

        # Test adding second issuer
        payload["issuers"].append(
            {
                "name": "iss2",
                "audienceHandling": "all",
                "subClaim": "identity",
                "audClaim": "audience",
                "audiences": ["test_audience"],
                "signingAlgorithm": "ES256",
                "publicKeySource": "jwks",
                "jwks": jwks,
            }
        )

        testlib.put_succ(self.cluster, self.endpoint, json=payload)

        # Verify both issuers exist
        r = testlib.get_succ(self.cluster, self.endpoint)
        assert len(r.json()["issuers"]) == 2
        issuer_names = [i["name"] for i in r.json()["issuers"]]
        assert "iss1" in issuer_names
        assert "iss2" in issuer_names

        # Test removing first issuer
        payload["issuers"] = [
            iss for iss in payload["issuers"] if iss["name"] != "iss1"
        ]
        testlib.put_succ(self.cluster, self.endpoint, json=payload)

        # Verify only second issuer remains
        r = testlib.get_succ(self.cluster, self.endpoint)
        assert len(r.json()["issuers"]) == 1
        assert r.json()["issuers"][0]["name"] == "iss2"

        # Test invalid algorithm
        payload["issuers"].append(
            {
                "name": "iss3",
                "audienceHandling": "all",
                "subClaim": "identity",
                "audClaim": "audience",
                "audiences": ["test_audience"],
                "signingAlgorithm": "EdDSA",
                "publicKeySource": "jwks",
                "jwks": jwks,
            }
        )

        r = testlib.put_fail(
            self.cluster, self.endpoint, expected_code=400, json=payload
        )
        assert (
            r.json()["errors"]["issuers"][1]["jwks"]
            == f"No suitable keys in JWKS for signing algorithm: 'EdDSA'"
        )

        payload = {
            "enabled": True,
            "jwksUriRefreshIntervalS": 14400,
            "issuers": [
                {
                    "name": "iss1",
                    "audienceHandling": "any",
                    "subClaim": "sub",
                    "audClaim": "aud",
                    "audiences": ["abc"],
                    "signingAlgorithm": "RS256",
                    "publicKeySource": "jwks",
                    "jwks": jwks,
                },
                {
                    "name": "iss2",
                    "audienceHandling": "all",
                    "subClaim": "identity",
                    "audClaim": "audience",
                    "audiences": ["test_audience"],
                    "signingAlgorithm": "ES256",
                    "publicKeySource": "jwks",
                    "jwks": jwks,
                },
                {
                    "name": "iss1",
                    "audienceHandling": "all",
                    "subClaim": "identity",
                    "audClaim": "audience",
                    "audiences": ["test_audience"],
                    "signingAlgorithm": "ES256",
                    "publicKeySource": "jwks",
                    "jwks": jwks,
                },
            ],
        }

        r = testlib.put_fail(
            self.cluster, self.endpoint, expected_code=400, json=payload
        )
        assert (r.json()["errors"]["issuers"] ==
                "Duplicate issuer names not allowed")

        # Test adding issuer with publicKeySource as jwks but without jwks
        payload["issuers"] = [
            {
                "name": "iss2",
                "audienceHandling": "any",
                "subClaim": "sub",
                "audClaim": "aud",
                "audiences": ["abc"],
                "signingAlgorithm": "RS256",
                "publicKeySource": "jwks",
            }
        ]

        r = testlib.put_fail(
            self.cluster, self.endpoint, expected_code=400, json=payload
        )
        assert r.json()["errors"]["issuers"][0]["_"] == "jwks is required"
        payload = {
            "enabled": True,
            "jwksUriRefreshIntervalS": 14400,
            "issuers": [
                {
                    "name": "issuer2",
                    "audienceHandling": "any",
                    "subClaim": "sub",
                    "audClaim": "aud",
                    "audiences": ["abc"],
                    "signingAlgorithm": "RS256",
                    "publicKeySource": "pem",
                }
            ],
        }

        r = testlib.put_fail(
            self.cluster, self.endpoint, expected_code=400, json=payload
        )
        assert r.json()["errors"]["issuers"][0]["_"] == "publicKey is required"

        payload = {
            "enabled": True,
            "jwksUriRefreshIntervalS": 14400,
            "issuers": [
                {
                    "name": "issuer3",
                    "audienceHandling": "any",
                    "subClaim": "sub",
                    "audClaim": "aud",
                    "audiences": ["abc"],
                    "signingAlgorithm": "RS256",
                    "publicKeySource": "jwks_uri",
                }
            ],
        }

        r = testlib.put_fail(
            self.cluster, self.endpoint, expected_code=400, json=payload
        )
        assert r.json()["errors"]["issuers"][0]["_"] == "jwksUri is required"

        payload = {
            "enabled": True,
            "jwksUriRefreshIntervalS": 14400,
            "issuers": [
                {
                    "name": "issuer4",
                    "audienceHandling": "any",
                    "subClaim": "sub",
                    "audClaim": "aud",
                    "audiences": ["abc"],
                    "signingAlgorithm": "RS256",
                }
            ],
        }

        r = testlib.put_fail(
            self.cluster, self.endpoint, expected_code=400, json=payload
        )
        assert (
            r.json()["errors"]["issuers"][0]["_"]
            == "publicKeySource required for algorithm"
        )

        payload = {
            "enabled": True,
            "jwksUriRefreshIntervalS": 14400,
            "issuers": [
                {
                    "name": "issuer5",
                    "audienceHandling": "any",
                    "subClaim": "sub",
                    "audClaim": "aud",
                    "audiences": ["abc"],
                    "signingAlgorithm": "HS256",
                }
            ],
        }

        r = testlib.put_fail(
            self.cluster, self.endpoint, expected_code=400, json=payload
        )
        assert (
            r.json()["errors"]["issuers"][0]["_"]
            == "sharedSecret required for HMAC algorithm"
        )

    def invalid_pem_test(self):
        """Test JWT authentication with invalid or mismatched PEM keys.

        Tests:
        1. RSA key with insufficient bit length
        2. ES256 key used with ES384 algorithm (curve mismatch)
        3. RSA key used with ES256 algorithm (completely different key type)
        4. ES384 key used with EdDSA algorithm
        """
        resources_dir = os.path.join(testlib.get_resources_dir(), "jwt")

        # Test 1: RSA key with insufficient bit length
        invalid_pem = "mock_rsa_public_invalid.pem"
        pem_path = os.path.join(resources_dir, invalid_pem)
        if not os.path.exists(pem_path):
            raise RuntimeError(
                f"Required test file not found: {invalid_pem}. "
            )

        with open(pem_path, "r") as f:
            invalid_rsa_key = f.read()

            issuer_config = {
                "name": "issuer_short_RS256",
                "audienceHandling": "all",
                "subClaim": "sub",
                "audClaim": "aud",
                "audiences": ["test_short_RS256"],
                "signingAlgorithm": "RS256",
                "publicKeySource": "pem",
                "publicKey": invalid_rsa_key,
            }

            payload = {
                "enabled": True,
                "jwksUriRefreshIntervalS": 14400,
                "issuers": [issuer_config],
            }

            r = testlib.put_fail(
                self.cluster, self.endpoint, expected_code=400, json=payload
            )
            assert (
                r.json()["errors"]["issuers"][0]["publicKey"]
                == "The specified key has 1024 bits. Key length should be "
                "between 2048 and 16384"
            )

        # Test 2: ES256 key used with ES384 algorithm (curve mismatch)
        es256_pem = "mock_es256_public.pem"
        es256_path = os.path.join(resources_dir, es256_pem)
        if not os.path.exists(es256_path):
            raise RuntimeError(f"Required test file not found: {es256_pem}")

        with open(es256_path, "r") as f:
            es256_key = f.read()

            issuer_config = {
                "name": "issuer_es_mismatch",
                "audienceHandling": "any",
                "subClaim": "sub",
                "audClaim": "aud",
                "audiences": ["test-audience"],
                "signingAlgorithm": "ES384",  # Mismatch with ES256 key
                "publicKeySource": "pem",
                "publicKey": es256_key,
            }

            payload = {
                "enabled": True,
                "jwksUriRefreshIntervalS": 14400,
                "issuers": [issuer_config],
            }

            r = testlib.put_fail(
                self.cluster, self.endpoint, expected_code=400, json=payload
            )
            err_msg = r.json()["errors"]["issuers"][0]["publicKey"]
            assert "Mismatch between algorithm in key" in err_msg, (
                f"Expected mismatch error for ES256 key with ES384 algorithm"
            )

        # Test 3: RSA key used with ES256 algorithm (different key type)
        rsa_pem = "mock_rsa_public.pem"
        rsa_path = os.path.join(resources_dir, rsa_pem)
        if not os.path.exists(rsa_path):
            raise RuntimeError(f"Required test file not found: {rsa_pem}")

        with open(rsa_path, "r") as f:
            rsa_key = f.read()

            issuer_config = {
                "name": "issuer_rsa_es_mismatch",
                "audienceHandling": "any",
                "subClaim": "sub",
                "audClaim": "aud",
                "audiences": ["test-audience"],
                "signingAlgorithm": "ES256",
                "publicKeySource": "pem",
                "publicKey": rsa_key,
            }

            payload = {
                "enabled": True,
                "jwksUriRefreshIntervalS": 14400,
                "issuers": [issuer_config],
            }

            r = testlib.put_fail(
                self.cluster, self.endpoint, expected_code=400, json=payload
            )
            err_msg = r.json()["errors"]["issuers"][0]["publicKey"]
            assert "Invalid key for 'ES256' signing algorithm" in err_msg, (
                f"Expected invalid key error for RSA key with ES256 algorithm"
            )

        # Test 4: ES384 key used with EdDSA algorithm
        es384_pem = "mock_es384_public.pem"
        es384_path = os.path.join(resources_dir, es384_pem)
        if not os.path.exists(es384_path):
            raise RuntimeError(f"Required test file not found: {es384_pem}")

        with open(es384_path, "r") as f:
            es384_key = f.read()

            issuer_config = {
                "name": "issuer_es384_eddsa_mismatch",
                "audienceHandling": "any",
                "subClaim": "sub",
                "audClaim": "aud",
                "audiences": ["test-audience"],
                "signingAlgorithm": "EdDSA",
                "publicKeySource": "pem",
                "publicKey": es384_key,
            }

            payload = {
                "enabled": True,
                "jwksUriRefreshIntervalS": 14400,
                "issuers": [issuer_config],
            }

            r = testlib.put_fail(
                self.cluster, self.endpoint, expected_code=400, json=payload
            )
            err_msg = r.json()["errors"]["issuers"][0]["publicKey"]
            assert "Mismatch between algorithm in key" in err_msg, (
                f"Expected mismatch error for ES384 key with EdDSA algorithm"
            )

    def invalid_jwks_test(self):
        jwks_path = os.path.join(testlib.get_resources_dir(), "jwt",
                                "mock_invalid_jwks1.json")
        if not os.path.exists(jwks_path):
            raise RuntimeError(f"Required test file not found: "
                                f"{invalid_jwks}. ")
        with open(jwks_path, "r") as f:
            jwks = json.load(f)

        issuer_config = {
            "name": "ES256_issuer",
            "audienceHandling": "all",
            "subClaim": "sub",
            "audClaim": "aud",
            "audiences": ["test_ES256"],
            "signingAlgorithm": "ES256",
            "publicKeySource": "jwks",
            "jwks": jwks,
        }

        payload = {
            "enabled": True,
            "jwksUriRefreshIntervalS": 14400,
            "issuers": [issuer_config],
        }

        r = testlib.put_fail(
            self.cluster, self.endpoint, expected_code=400, json=payload
        )
        assert (
            r.json()["errors"]["issuers"][0]["jwks"]
            == "Duplicate 'kid' found in JWKS"
            )

        jwks_path = os.path.join(testlib.get_resources_dir(), "jwt",
                                "mock_invalid_jwks2.json")
        if not os.path.exists(jwks_path):
            raise RuntimeError(f"Required test file not found: "
                                f"{invalid_jwks}. ")
        with open(jwks_path, "r") as f:
            jwks = json.load(f)

        issuer_config = {
            "name": "RS256_issuer",
            "audienceHandling": "all",
            "subClaim": "sub",
            "audClaim": "aud",
            "audiences": ["test_RS256"],
            "signingAlgorithm": "RS256",
            "publicKeySource": "jwks",
            "jwks": jwks,
        }

        payload = {
            "enabled": True,
            "jwksUriRefreshIntervalS": 14400,
            "issuers": [issuer_config],
        }

        r = testlib.put_fail(
            self.cluster, self.endpoint, expected_code=400, json=payload
        )
        assert (
            r.json()["errors"]["issuers"][0]["jwks"]
            == "The specified key has 504 bits. Key length should be "
            "between 2048 and 16384; The specified key has 488 bits. Key "
            "length should be between 2048 and 16384"
        )

    # Authentication Tests with Setup
    def auth_setup(self):
        """Setup required for authentication tests"""
        self.create_test_groups()
        self.jwks = self.load_jwks()
        self.base_claims = {
            "iss": "test-issuer",
            "sub": "test-user",
            "aud": "test-audience",
            "exp": int(time.time()) + 3600,
        }

    def direct_auth_test(self):
        """Test JWT authentication without any mapping patterns"""
        self.auth_setup()

        # First test with JIT provisioning disabled
        self.configure_jwt({"jitProvisioning": False})

        claims = self.base_claims.copy()
        claims["groups"] = ["jwt_bucket_admins"]
        token = self.create_token(claims)

        headers = {"Authorization": f"Bearer {token}"}
        r = testlib.get(
            self.cluster, "/pools/default/buckets", auth=None, headers=headers
        )
        assert r.status_code == 401

        # Then test with JIT provisioning enabled
        self.configure_jwt({"jitProvisioning": True})

        r = testlib.get(
            self.cluster, "/pools/default/buckets", auth=None, headers=headers
        )
        assert r.status_code == 200

    def assert_whoami(self, node, expected_id, expected_domain, **kwargs):
        r = testlib.get_succ(node, "/whoami", https=True, auth=None, **kwargs)
        testlib.assert_eq(r.json()["id"], expected_id, name="id")
        testlib.assert_eq(r.json()["domain"], expected_domain, name="domain")

    def client_cert_precedence_test(self):
        """A bearer token outranks a client certificate on the REST API.

        The certificate remains a transport level credential: its chain is
        validated during the handshake and 'mandatory' still refuses a
        connection that carries none. What the token displaces is the
        'prefixes' mapping that turns a certificate into a local username,
        which is identity resolution rather than validation. This mirrors
        cbauth, where the JWT branch of AuthWebCredsCore returns before the
        certificate is consulted.
        """
        self.auth_setup()
        self.configure_jwt()

        # Client certificate settings are applied synchronously on the node
        # that receives them only, so every request here goes to one node.
        node = self.cluster.connected_nodes[0]
        claims = self.base_claims.copy()
        claims["groups"] = ["jwt_bucket_admins"]
        token = self.create_token(claims)
        bearer = {"Authorization": f"Bearer {token}"}
        subject = claims["sub"]

        cert_user = testlib.random_str(8)
        testlib.put_succ(node, f"/settings/rbac/users/local/{cert_user}",
                         data={"roles": "admin",
                               "password": testlib.random_str(16)})
        try:
            for mandatory in [False, True]:
                with client_cert_auth(node, cert_user, True,
                                      mandatory) as cert:
                    # Both credentials: the identity is the token's subject.
                    self.assert_whoami(node, subject, "external", cert=cert,
                                       headers=bearer)

                    # No token: the identity is the certificate principal.
                    self.assert_whoami(node, cert_user, "local", cert=cert)

                    # A token that fails validation is a 401. It never falls
                    # back to the certificate.
                    testlib.get_fail(node, "/whoami", 401, https=True,
                                     auth=None, cert=cert,
                                     headers={"Authorization":
                                              "Bearer not-a-token"})

                    # A certificate that no 'prefixes' rule maps is no longer
                    # fatal when a token supplies the identity, but on its own
                    # it is still a 401.
                    testlib.toggle_client_cert_auth(
                        node, enabled=True, mandatory=mandatory,
                        prefixes=[{"delimiter": "@", "path": "san.email",
                                   "prefix": "unmatched-"}])
                    self.assert_whoami(node, subject, "external", cert=cert,
                                       headers=bearer)
                    testlib.get_fail(node, "/whoami", 401, https=True,
                                     auth=None, cert=cert)
        finally:
            testlib.delete_succ(node,
                                f"/settings/rbac/users/local/{cert_user}")

    def mapped_auth_test(self):
        """Test JWT authentication with mapping patterns and nested claims"""
        self.auth_setup()
        self.configure_jwt(
            {
                "groupsClaim": "user.profile.groups",
                "rolesClaim": "user.roles",
                "groupsMaps": [
                    "^prefix-(.*)-suffix$ jwt_\\1_admins",
                    "^data-(.*)$ jwt_\\1_admins",
                ],
                "rolesMaps": ["^admin-(.*)$ security_\\1"],
            }
        )

        group_test_cases = [
            ("prefix-bucket-suffix", 200),  # Should map to jwt_bucket_admins
            ("data-data", 200),  # Should map to jwt_data_admins
            ("unknown-group", 401),  # No mapping match
        ]

        for group, expected_code in group_test_cases:
            claims = self.base_claims.copy()
            claims["user"] = {"profile": {"groups": [group]}}
            token = self.create_token(claims)

            headers = {"Authorization": f"Bearer {token}"}
            r = testlib.get(
                self.cluster,
                "/pools/default/buckets",
                auth=None,
                headers=headers,
            )
            assert r.status_code == expected_code

        role_test_cases = [
            ("admin-admin", 200),  # Should map to security_admin
            ("unknown-role", 401),  # No mapping match
        ]

        for role, expected_code in role_test_cases:
            claims = self.base_claims.copy()
            claims["user"] = {"roles": [role]}
            token = self.create_token(claims)

            headers = {"Authorization": f"Bearer {token}"}
            r = testlib.get(
                self.cluster, "/pools/default/buckets", auth=None,
                headers=headers
            )
            assert r.status_code == expected_code

        # Test case for missing nested path
        claims = self.base_claims.copy()
        claims["user"] = {
            "groups": [
                "prefix-bucket-suffix"
            ]
        }
        token = self.create_token(claims)

        headers = {"Authorization": f"Bearer {token}"}
        r = testlib.get(
            self.cluster, "/pools/default/buckets", auth=None, headers=headers
        )
        assert r.status_code == 401

    def validation_test(self):
        """Test JWT validation (exp, nbf, aud, signature)"""
        self.auth_setup()
        self.configure_jwt()
        claims = self.base_claims.copy()
        claims["groups"] = ["jwt_bucket_admins"]

        # Test cases: (claim_modifier, alg, key_id, expected_code, error)
        test_cases = [
            # expired
            (
                lambda c: {**c, "exp": int(time.time()) - 3600},
                "RS256",
                "2011-04-29",
                401,
                "Token has expired",
            ),
            # future
            (
                lambda c: {**c, "nbf": int(time.time()) + 3600},
                "RS256",
                "2011-04-29",
                401,
                "Token not yet valid",
            ),
            # wrong audience
            (lambda c: {**c, "aud": "wrong-audience"}, "RS256", "2011-04-29",
             401, "Invalid audience"),
            # wrong signature (algorithm mismatch with configured issuer),
            # rejected before the signature verifies, so the reason is generic
            (lambda c: c, "ES256", "es256-key", 401, "Invalid token"),
        ]

        for modify_claims, alg, key_id, expected_code, error in test_cases:
            token = self.create_token(modify_claims(claims), key_id=key_id,
                                      alg=alg)
            headers = {"Authorization": f"Bearer {token}"}
            r = testlib.get(
                self.cluster, "/pools/default/buckets", auth=None,
                headers=headers
            )
            assert r.status_code == expected_code
            assert r.json() == {"errors": error}

    def max_token_lifetime_test(self):
        """maxTokenLifetimeS rejects a token whose exp - iat exceeds it, and a
        token without iat."""
        self.auth_setup()
        self.configure_jwt({"maxTokenLifetimeS": 3600})
        issuer = testlib.get_succ(self.cluster, self.endpoint).json()[
            "issuers"
        ][0]
        testlib.assert_eq(
            issuer.get("maxTokenLifetimeS"), 3600, name="maxTokenLifetimeS"
        )
        now = int(time.time())
        claims = {**self.base_claims, "groups": ["jwt_bucket_admins"]}

        test_cases = [
            ({**claims, "iat": now, "exp": now + 3600}, 200, None),
            (
                {**claims, "iat": now, "exp": now + 3601},
                401,
                "Token lifetime exceeds the maximum",
            ),
            ({**claims, "exp": now + 600}, 401, "Missing/invalid claim: iat"),
        ]

        for token_claims, expected_code, error in test_cases:
            token = self.create_token(token_claims)
            headers = {"Authorization": f"Bearer {token}"}
            r = testlib.get(
                self.cluster,
                "/pools/default/buckets",
                auth=None,
                headers=headers,
            )
            assert r.status_code == expected_code, r.text
            if error is not None:
                assert r.json() == {"errors": error}

    def reject_tokens_issued_before_test(self):
        """rejectTokensIssuedBefore rejects a token with an earlier iat, and a
        token without iat."""
        self.auth_setup()
        now = int(time.time())
        cutoff = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now - 30))
        self.configure_jwt({"rejectTokensIssuedBefore": cutoff})

        issuer = testlib.get_succ(self.cluster, self.endpoint).json()[
            "issuers"
        ][0]
        testlib.assert_eq(
            issuer.get("rejectTokensIssuedBefore"),
            cutoff,
            name="rejectTokensIssuedBefore",
        )

        claims = {**self.base_claims, "groups": ["jwt_bucket_admins"]}
        test_cases = [
            ({**claims, "iat": now}, 200, None),
            (
                {**claims, "iat": now - 60},
                401,
                "Token was issued before the issuer's cutoff",
            ),
            (claims, 401, "Missing/invalid claim: iat"),
        ]

        for token_claims, expected_code, error in test_cases:
            token = self.create_token(token_claims)
            headers = {"Authorization": f"Bearer {token}"}
            r = testlib.get(
                self.cluster,
                "/pools/default/buckets",
                auth=None,
                headers=headers,
            )
            assert r.status_code == expected_code, r.text
            if error is not None:
                assert r.json() == {"errors": error}

    def invalid_subject_claim_test(self):
        """JWT auth failures caused by an invalid/unmapped sub claim must
        surface a specific reason in the 401 body (MB-72543), instead of a
        bare 401.
        """
        self.auth_setup()

        def assert_reason(reason, claims):
            token = self.create_token(claims)
            headers = {"Authorization": f"Bearer {token}"}
            r = testlib.get(
                self.cluster, "/pools/default/buckets", auth=None,
                headers=headers
            )
            assert r.status_code == 401
            assert r.json() == {"errors": reason}

        # Oversized subject, mapped by the default identity rule: the mapped
        # value is what validate_cred rejects, and its reason is reported.
        self.configure_jwt()
        assert_reason("Username may not exceed 128 characters",
                      {**self.base_claims, "sub": "a" * 129})

        # A subject no rule matches. Nothing was mapped, so there is no
        # specific reason to give, and the rule mismatch internals aren't
        # leaked either.
        self.configure_jwt({"subMaps": ["^prefix-(.*)$ \\1"]})
        assert_reason("Username not provisioned", self.base_claims.copy())

        # A subject that is a valid username on its own, but whose mapped
        # value is not. The reason has to come from the mapped value: the raw
        # subject passes validation, so reporting on it would give the
        # generic "not provisioned" and point the operator at the wrong thing.
        self.configure_jwt({"subMaps": ["^(.*)$ cbuser-\\1"]})
        assert_reason("Username may not exceed 128 characters",
                      {**self.base_claims, "sub": "a" * 122})

        # The first rule to match decides. A later rule that would map the
        # same subject to a usable name must not take over, or the token
        # authenticates as an identity the matched rule never described.
        self.configure_jwt({"subMaps": ["^(.*)$ cbuser-\\1", "^(.*)$ \\1"]})
        assert_reason("Username may not exceed 128 characters",
                      {**self.base_claims, "sub": "a" * 122})

    def auth_success_audit_test(self):
        """A successful JWT authentication can be audited (MB-73364).

        The event is off by default: it is recorded on every request a token
        authenticates, not once per session.
        """
        self.auth_setup()
        node = self.cluster.connected_nodes[0]
        self.configure_jwt({"subMaps": ["^(.*)$ jwt-\\1"],
                            "groupsMaps": ["^data-(.*)$ jwt_\\1_admins"]})

        jti = "token-id-one"
        claims = {**self.base_claims, "sub": "subject-one", "jti": jti,
                  "groups": ["data-bucket"]}
        headers = {"Authorization": f"Bearer {self.create_token(claims)}"}

        offset = testlib.audit_log_offset(node)
        testlib.get_succ(self.cluster, "/whoami", auth=None, headers=headers)
        testlib.assert_no_audit_event(node, 8311, since_offset=offset)

        # The POST derives the enabled set from what is left out of disabled,
        # so the event is turned on by dropping it from that list.
        default_disabled = testlib.get_succ(
            self.cluster, "/settings/audit").json()["disabled"]
        assert 8311 in default_disabled, \
            f"8311 is not disabled by default: {default_disabled}"

        def set_disabled(ids):
            testlib.post_succ(self.cluster, "/settings/audit",
                              data={"disabled": ",".join(map(str, ids))})

        set_disabled([i for i in default_disabled if i != 8311])
        try:
            offset = testlib.audit_log_offset(node)

            # The settings POST returns before memcached has reloaded the
            # audit configuration, so authenticate until the event lands
            # rather than assuming the first token is recorded.
            def authenticate_and_find():
                whoami = testlib.get_succ(self.cluster, "/whoami", auth=None,
                                          headers=headers).json()
                testlib.assert_eq(whoami["id"], "jwt-subject-one", "identity")
                events, _ = testlib.read_audit_events(node, offset)
                for e in events:
                    if e.get("id") == 8311 and e.get("jti") == jti:
                        return e
                return False

            event = testlib.poll_for_condition(
                authenticate_and_find, sleep_time=0.5, timeout=30,
                msg="waiting for the JWT authentication success event")

            # Both halves of the identity: what the token said, and who it
            # was allowed to be.
            testlib.assert_eq(event["sub"], "subject-one", "audited sub")
            testlib.assert_eq(event["iss"], "test-issuer", "audited iss")
            testlib.assert_eq(event["type"], "jwt", "audited type")
            testlib.assert_eq(event["real_userid"]["user"], "jwt-subject-one",
                              "audited user")
            testlib.assert_eq(event["real_userid"]["domain"], "external",
                              "audited domain")
            testlib.assert_eq(event["mapped_groups"], "jwt_bucket_admins",
                              "audited mapped_groups")
            testlib.assert_eq(event["raw_url"], "/whoami", "audited raw_url")

            # Only JWT authentications are recorded here.
            offset = testlib.audit_log_offset(node)
            testlib.get_succ(self.cluster, "/whoami")
            testlib.assert_no_audit_event(node, 8311, since_offset=offset)
        finally:
            set_disabled(default_disabled)

    def utf8_claims_test(self):
        """Claim values are JSON strings, so they may hold any character.

        Asserts that non-ASCII claims reach the identity and the audit
        record byte for byte, and that list claims (aud, groups) are
        audited correctly.
        """
        self.auth_setup()
        node = self.cluster.connected_nodes[0]

        # One name spanning the ranges that encode differently: Cyrillic,
        # CJK, Latin Extended-A and Latin-1 supplement.
        username = "Алекс-你好-Ā-Vérification"
        # Group names are also claim values, and reach the audit record as a
        # list of strings. Two of them, so that a list audited as one joined
        # string is caught rather than read as a single-element list.
        groups = ["группа-data", "группа-bucket"]
        display_name = "Алекс"

        self.configure_jwt(
            {
                "jitProvisioning": True,
                "groupsMaps": ["^группа-(.*)$ jwt_\\1_admins"],
                "customClaims": [
                    {
                        "name": "displayName",
                        "type": "string",
                        "pattern": "^.+$",
                        "mandatory": True,
                    }
                ],
            }
        )

        # aud is a list claim too, and audienceHandling "any" accepts a token
        # that carries an audience the issuer was not configured with.
        audiences = ["test-audience", "аудитория"]

        claims = {
            **self.base_claims,
            "sub": username,
            "aud": audiences,
            "groups": groups,
            "displayName": display_name,
        }
        headers = {"Authorization": f"Bearer {self.create_token(claims)}"}

        # The identity built from the sub claim has to be the same string the
        # token carried, not a mangled re-encoding of it.
        r = testlib.get_succ(self.cluster, "/whoami", auth=None,
                             headers=headers).json()
        assert r["id"] == username, f"whoami returned {r['id']!r}"
        assert r["domain"] == "external"

        def assert_claims_audited(event, expected_groups):
            assert event["sub"] == username, f"sub audited as {event['sub']!r}"
            assert event["aud"] == audiences, \
                f"aud audited as {event['aud']!r}"
            assert event["groups"] == expected_groups, \
                f"groups audited as {event['groups']!r}"
            custom = event["custom_claims"]
            assert custom["displayName"] == display_name, \
                f"displayName audited as {custom['displayName']!r}"

        # A forbidden request records the claims of the token that was used.
        # Neither mapped group grants security admin, so reading the JWT
        # settings is forbidden.
        offset = testlib.audit_log_offset(node)
        testlib.get_fail(self.cluster, self.endpoint, auth=None,
                         headers=headers, expected_code=403)
        assert_claims_audited(
            testlib.wait_for_audit_event(
                node, 8275,  # access forbidden
                since_offset=offset,
                predicate=lambda e: e.get("type") == "jwt"),
            groups)

        # And so does a rejected token: the group matches no mapping rule, so
        # authentication fails after the claims were extracted.
        offset = testlib.audit_log_offset(node)
        unmapped = ["неизвестная-группа", "未知"]
        rejected = self.create_token({**claims, "groups": unmapped})
        testlib.get_fail(
            self.cluster, "/pools/default/buckets", auth=None,
            expected_code=401,
            headers={"Authorization": f"Bearer {rejected}"},
        )
        assert_claims_audited(
            testlib.wait_for_audit_event(
                node, 8264,  # authentication failure
                since_offset=offset,
                predicate=lambda e: e.get("type") == "jwt"),
            unmapped)

    def utf8_settings_test(self):
        """Every string in the issuer settings is a JSON string, so it may hold
        any character: the issuer name, the claim name paths, the audiences,
        the custom claim names and patterns, and the mapping rules.

        Two things have to hold. The settings must round trip byte for byte
        through PUT and GET, and a regex given in the settings must be applied
        per character rather than per utf8 byte, or a pattern that names
        non-ASCII characters silently matches nothing.
        """
        self.auth_setup()

        issuer_name = "издатель-你好"
        subject = "алекс"
        mapped_subject = "кб-" + subject

        issuer = {
            "name": issuer_name,
            "displayName": "Издатель",
            "audienceHandling": "any",
            # Claim name paths are values too, and the token has to be read
            # with the same bytes the settings were stored with.
            "subClaim": "субъект",
            "audClaim": "аудитория",
            "groupsClaim": "группы",
            "audiences": ["аудитория-1", "аудитория-2"],
            "signingAlgorithm": "RS256",
            "publicKeySource": "jwks",
            "jwks": self.jwks,
            "jitProvisioning": True,
            "subMaps": ["^(.+)$ кб-\\1"],
            # The first rule names a range of Cyrillic characters, which only
            # matches if the pattern is read as characters. The second never
            # matches: it is here because its template ends in a character
            # whose utf8 encoding ends in the byte 16#85, which a byte
            # oriented trim of the rule would strip.
            "groupsMaps": ["^[а-я]+$ jwt_data_admins", "^нет-(.*)$ группых"],
            "customClaims": [
                {
                    "name": "профиль",
                    "type": "string",
                    # Both the character range and the count are per
                    # character, not per byte.
                    "pattern": "^[а-я]{8}$",
                    "mandatory": True,
                }
            ],
        }

        testlib.put_succ(self.cluster, self.endpoint, json={
            "enabled": True,
            "jwksUriRefreshIntervalS": 14400,
            "issuers": [issuer],
        })

        # Nothing may be re-encoded on the way to storage and back.
        got = testlib.get_succ(self.cluster, self.endpoint).json()
        assert len(got["issuers"]) == 1
        for key, value in issuer.items():
            assert got["issuers"][0][key] == value, \
                f"{key} round tripped as {got['issuers'][0][key]!r}"

        # A custom claim may not take the name of a claim the issuer already
        # reads, and here that name is non-ASCII, so the error naming it has to
        # survive being turned into JSON.
        conflicting = {
            **issuer,
            "customClaims": [
                {"name": "субъект", "type": "string", "pattern": "^.*$",
                 "mandatory": True}
            ],
        }
        r = testlib.put_fail(self.cluster, self.endpoint, 400, json={
            "enabled": True,
            "jwksUriRefreshIntervalS": 14400,
            "issuers": [conflicting],
        }).json()
        assert "субъект" in str(r), f"error did not name the claim: {r}"

        claims = {
            "iss": issuer_name,
            "субъект": subject,
            "аудитория": ["аудитория-1"],
            "группы": ["любая"],
            "профиль": "значение",
            "exp": int(time.time()) + 3600,
        }
        headers = {"Authorization": f"Bearer {self.create_token(claims)}"}

        r = testlib.get_succ(self.cluster, "/whoami", auth=None,
                             headers=headers).json()
        assert r["id"] == mapped_subject, f"whoami returned {r['id']!r}"

        # The Cyrillic range in the first groupsMaps rule only matches if the
        # pattern is read as characters, and the match is observable only
        # through the roles the group it maps to carries.
        roles = {role["role"] for role in r["roles"]}
        assert "data_reader" in roles, f"whoami returned roles {roles}"

        # The custom claim pattern must reject as well as accept per
        # character: seven characters is fourteen bytes, so a byte oriented
        # ^[а-я]{8}$ would accept it.
        seven = {**claims, "профиль": "значени"}
        testlib.get_fail(
            self.cluster, "/pools/default/buckets", auth=None,
            expected_code=401,
            headers={"Authorization": f"Bearer {self.create_token(seven)}"},
        )

        # Verify an HMAC shared secret with a non-ASCII secret.
        # Thirty characters, sixty bytes is within the HS256 bound of 32 to
        # 64 bytes.
        secret = "пароль" * 5
        testlib.put_succ(self.cluster, self.endpoint, json={
            "enabled": True,
            "jwksUriRefreshIntervalS": 14400,
            "issuers": [{
                "name": issuer_name,
                "audienceHandling": "any",
                "subClaim": "sub",
                "audClaim": "aud",
                "audiences": ["аудитория-1"],
                "signingAlgorithm": "HS256",
                "sharedSecret": secret,
                "jitProvisioning": True,
                "groupsMaps": ["^[а-я]+$ jwt_data_admins"],
            }],
        })
        hmac_claims = {
            "iss": issuer_name,
            "sub": subject,
            "aud": "аудитория-1",
            "groups": ["любая"],
            "exp": int(time.time()) + 3600,
        }
        token = jwt.encode(hmac_claims, secret, algorithm="HS256")
        r = testlib.get_succ(self.cluster, "/whoami", auth=None,
                             headers={"Authorization": f"Bearer {token}"}
                             ).json()
        assert r["id"] == subject, f"whoami returned {r['id']!r}"

    @staticmethod
    def create_token(claims, key_id="2011-04-29", alg="RS256"):
        """Create a signed JWT for testing.
        Args:
            claims: Dictionary of JWT claims
            key_id: Key ID to use in JWT header
            alg: Signing algorithm (RS256, ES256, etc)
        Returns:
            Signed JWT string
        """
        # For RSA algorithms (RS* and PS*), use the shared RSA key
        if alg.startswith("RS") or alg.startswith("PS"):
            key_prefix = "rsa"
        else:
            key_prefix = alg.lower()

        # Handle rotated key
        if key_id == "rotated-key":
            key_file = f"mock_{key_prefix}_private_rotated.pem"
        else:
            key_file = f"mock_{key_prefix}_private.pem"

        with open(os.path.join(testlib.get_resources_dir(), "jwt", key_file),
                  "r") as f:
            private_key = f.read()

        headers = {"kid": key_id}
        return jwt.encode(claims, private_key, algorithm=alg, headers=headers)

    def load_hmac_secrets(self):
        """Load HMAC secrets from test resources"""
        secrets_path = os.path.join(
            testlib.get_resources_dir(), "jwt", "mock_hmac_secrets.json"
        )
        with open(secrets_path, "r") as f:
            return json.load(f)

    def hmac_test(self):
        """Test JWT authentication with HMAC algorithms"""
        self.auth_setup()

        # Load HMAC secrets
        secrets = self.load_hmac_secrets()

        # Test each HMAC algorithm
        for alg, config in secrets.items():
            # Configure JWT with HMAC
            issuer_config = {
                "name": f"hmac-issuer-{alg}",
                "audienceHandling": "any",
                "subClaim": "sub",
                "audClaim": "aud",
                "audiences": ["test-audience"],
                "signingAlgorithm": alg,
                "sharedSecret": config["secret"],
                "jitProvisioning": True,
            }

            payload = {
                "enabled": True,
                "jwksUriRefreshIntervalS": 14400,
                "issuers": [issuer_config],
            }

            testlib.put_succ(self.cluster, self.endpoint, json=payload)

            # Create and test a token
            claims = self.base_claims.copy()
            claims["iss"] = f"hmac-issuer-{alg}"
            claims["groups"] = ["jwt_bucket_admins"]

            token = jwt.encode(claims, config["secret"], algorithm=alg)

            headers = {"Authorization": f"Bearer {token}"}
            r = testlib.get(
                self.cluster, "/pools/default/buckets", auth=None,
                headers=headers
            )
            assert r.status_code == 200

            # Test with wrong secret
            wrong_token = jwt.encode(claims, "wrong-secret", algorithm=alg)
            headers = {"Authorization": f"Bearer {wrong_token}"}
            r = testlib.get(
                self.cluster, "/pools/default/buckets", auth=None,
                headers=headers
            )
            assert r.status_code == 401

    def secret_round_trip_test(self):
        """PUTing the masked placeholder for sharedSecret must keep the
        currently stored secret rather than replace it. This lets the UI
        re-PUT a GET response after editing unrelated fields without
        re-prompting the user for secrets.
        """
        self.auth_setup()

        alg = "HS256"
        secret = self.load_hmac_secrets()[alg]["secret"]
        issuer_name = f"hmac-issuer-{alg}"

        def make_token(s):
            claims = self.base_claims.copy()
            claims["iss"] = issuer_name
            claims["groups"] = ["jwt_bucket_admins"]
            return jwt.encode(claims, s, algorithm=alg)

        def auth_status(s):
            headers = {"Authorization": f"Bearer {make_token(s)}"}
            return testlib.get(
                self.cluster, "/pools/default/buckets",
                auth=None, headers=headers,
            ).status_code

        base_issuer = {
            "name": issuer_name,
            "audienceHandling": "any",
            "subClaim": "sub",
            "audClaim": "aud",
            "audiences": ["test-audience"],
            "signingAlgorithm": alg,
            "sharedSecret": secret,
            "jitProvisioning": True,
        }
        testlib.put_succ(self.cluster, self.endpoint, json={
            "enabled": True,
            "jwksUriRefreshIntervalS": 14400,
            "issuers": [base_issuer],
        })
        assert auth_status(secret) == 200

        # GET masks the secret.
        roundtrip = testlib.get_succ(self.cluster, self.endpoint).json()
        assert roundtrip["issuers"][0]["sharedSecret"] == "********"

        # Re-PUT the GET response with an unrelated field changed; the
        # placeholder must resolve back to the stored secret.
        roundtrip["jwksUriRefreshIntervalS"] = 7200
        testlib.put_succ(self.cluster, self.endpoint, json=roundtrip)
        r = testlib.get_succ(self.cluster, self.endpoint).json()
        assert r["jwksUriRefreshIntervalS"] == 7200
        assert auth_status(secret) == 200

        # Explicit rotation: a real new value replaces the secret.
        new_secret = "a" * 64
        rotation = json.loads(json.dumps(roundtrip))
        rotation["issuers"][0]["sharedSecret"] = new_secret
        testlib.put_succ(self.cluster, self.endpoint, json=rotation)
        assert auth_status(secret) == 401
        assert auth_status(new_secret) == 200

        # Placeholder for an issuer without a prior stored secret (here, a
        # brand-new issuer in the same payload) must be rejected.
        bad = json.loads(json.dumps(rotation))
        bad["issuers"][0]["sharedSecret"] = "********"
        bad["issuers"].append({
            **base_issuer,
            "name": "brand-new-issuer",
            "sharedSecret": "********",
        })
        testlib.put_fail(
            self.cluster, self.endpoint, expected_code=400, json=bad,
        )

    def jwks_uri_test(self):
        """Test JWT authentication with JWKS URI"""
        self.auth_setup()

        # Load test keys
        with open(os.path.join(testlib.get_resources_dir(), "jwt",
                               "jwks.json")) as f:
            initial_jwks = json.load(f)

        with open(
            os.path.join(testlib.get_resources_dir(), "jwt",
                         "jwks_rotated.json")
        ) as f:
            rotated_jwks = json.load(f)

        with MockJWKSServer(initial_jwks) as server:
            # Configure JWT to use JWKS URI
            issuer_config = {
                "name": "jwks-uri-issuer",
                "audienceHandling": "any",
                "subClaim": "sub",
                "audClaim": "aud",
                "audiences": ["test-audience"],
                "signingAlgorithm": "RS256",
                "publicKeySource": "jwks_uri",
                "jwksUri": server.url,
                "jitProvisioning": True,
                "jwksUriHttpTimeoutMs": 5000,
            }

            payload = {
                "enabled": True,
                "jwksUriRefreshIntervalS": 14400,
                "issuers": [issuer_config],
            }

            testlib.put_succ(self.cluster, self.endpoint, json=payload)

            # Test successful key fetch and token validation
            claims = self.base_claims.copy()
            claims["iss"] = "jwks-uri-issuer"
            claims["groups"] = ["jwt_bucket_admins"]
            token = self.create_token(claims)

            headers = {"Authorization": f"Bearer {token}"}
            r = testlib.get(
                self.cluster, "/pools/default/buckets", auth=None,
                headers=headers
            )
            assert r.status_code == 200

            # Test server unavailable, settings change forces invalidation
            server.set_unavailable()
            testlib.put_succ(self.cluster, self.endpoint, json=payload)
            r = testlib.get(
                self.cluster, "/pools/default/buckets", auth=None,
                headers=headers
            )
            assert r.status_code == 401

            # Test key rotation, with the default cooldown and refresh interval
            server.set_available()
            testlib.put_succ(self.cluster, self.endpoint, json=payload)
            r = testlib.get(
                self.cluster, "/pools/default/buckets", auth=None,
                headers=headers
            )
            assert r.status_code == 200

            server.rotate_keys(rotated_jwks)

            # Old token is still present in the rotated JWKS
            r = testlib.get(
                self.cluster, "/pools/default/buckets", auth=None,
                headers=headers
            )
            assert r.status_code == 200

            # New token with rotated key is accepted on its first use
            token = self.create_token(claims, key_id="rotated-key")
            headers = {"Authorization": f"Bearer {token}"}
            r = testlib.get(
                self.cluster, "/pools/default/buckets", auth=None,
                headers=headers
            )
            assert r.status_code == 200

            # Test invalid JWKS response, settings change forces refetch
            server.rotate_keys({"keys": []})  # Empty JWKS
            testlib.put_succ(self.cluster, self.endpoint, json=payload)
            r = testlib.get(
                self.cluster, "/pools/default/buckets", auth=None,
                headers=headers
            )
            assert r.status_code == 401

    def jwks_uri_tls_test(self):
        """Test JWKS URI fetch over HTTPS with a custom CA cert.

        Regression test for MB-72547: OTP 28 SSL requires an explicit
        partial_chain callback to treat a self-signed cert present in cacerts
        as a trusted root anchor. Without it the handshake fails with
        selfsigned_peer even when the correct DER cert is in the cacerts list.
        """
        self.auth_setup()

        with MockJWKSServer(self.jwks, tls=True) as server:
            claims = self.base_claims.copy()
            claims["iss"] = "jwks-tls-issuer"
            claims["groups"] = ["jwt_bucket_admins"]
            token = self.create_token(claims)
            headers = {"Authorization": f"Bearer {token}"}

            base_issuer = {
                "name": "jwks-tls-issuer",
                "audienceHandling": "any",
                "subClaim": "sub",
                "audClaim": "aud",
                "audiences": ["test-audience"],
                "signingAlgorithm": "RS256",
                "publicKeySource": "jwks_uri",
                "jwksUri": server.url,
                "jitProvisioning": True,
                "jwksUriHttpTimeoutMs": 5000,
            }

            def configure(extra):
                testlib.put_succ(self.cluster, self.endpoint, json={
                    "enabled": True,
                    "jwksUriRefreshIntervalS": 14400,
                    "issuers": [{**base_issuer, **extra}],
                })

            def auth_status():
                return testlib.get(self.cluster, "/pools/default/buckets",
                                   auth=None, headers=headers).status_code

            # Baseline: verify_peer=false — TLS but no cert check,
            # must succeed.
            configure({"jwksUriTlsVerifyPeer": False})
            testlib.poll_for_condition(
                lambda: auth_status() == 200,
                sleep_time=0.5, timeout=10,
                msg="Expected 200 with TLS peer verification disabled"
            )

            # verify_peer=true without a custom CA — the self-signed cert
            # is not in ns_server's built-in bundle, so must be rejected.
            configure({"jwksUriTlsVerifyPeer": True})
            testlib.poll_for_condition(
                lambda: auth_status() == 401,
                sleep_time=0.5, timeout=10,
                msg="Expected 401 when verifying peer without CA cert"
            )

            # verify_peer=true with the correct custom CA — this is the
            # regression case: partial_chain callback must allow the handshake.
            configure({"jwksUriTlsVerifyPeer": True,
                       "jwksUriTlsCa": server.ca_pem})
            testlib.poll_for_condition(
                lambda: auth_status() == 200,
                sleep_time=0.5, timeout=10,
                msg="Expected 200 with TLS verify and correct custom CA"
            )

    def access_forbidden_test(self):
        """Test that access_forbidden audit events are properly triggered with
        JWT auth.
        """
        self.auth_setup()

        read_only_group = "jwt_readonly_users"
        group_data = {
            "roles": "data_reader[*]",  # Only read permissions, no write
            "description": "JWT test group for read-only users"
        }
        testlib.put_succ(
            self.cluster, f"/settings/rbac/groups/{read_only_group}",
             data=group_data
        )

        # Configure JWT with our read-only group mapping
        self.configure_jwt(
            {
                "jitProvisioning": True,
                "groupsMaps": [
                    "^readonly$ jwt_readonly_users"
                ]
            }
        )

        # Create a token for a user with only read permissions
        claims = self.base_claims.copy()
        claims["groups"] = ["readonly"]
        token = self.create_token(claims)
        headers = {"Authorization": f"Bearer {token}"}

        # First verify the user can read buckets (should succeed)
        r = testlib.get_succ(
            self.cluster, "/pools/default/buckets", auth=None, headers=headers
        )

        # Try to create a bucket (should fail with 403 Forbidden)
        # This should trigger an access_forbidden audit event
        bucket_data = {
            "name": "test_bucket",
            "ramQuotaMB": 100,
            "bucketType": "membase"
        }
        r = testlib.post_fail(
            self.cluster,
            "/pools/default/buckets",
            auth=None,
            headers=headers,
            data=bucket_data,
            expected_code=403  # Expect forbidden
        )

    def oauthbearer_memcached_test(self):
        """Test OAUTHBEARER authentication with memcached using mcstat"""
        # Create a test bucket for mcstat
        test_bucket = "test-jwt-bucket"
        node = self.cluster.connected_nodes[0]

        self.auth_setup()
        self.create_test_groups()
        self.jwks = self.load_jwks()
        self.configure_jwt()

        # Use a consistent username
        username = "testuser"

        # Create a JWT with appropriate claims
        payload = {
            "sub": username,
            "groups": ["jwt_bucket_admins"],
            "exp": int(time.time()) + 3600,
            "aud": "test-audience",
            "iss": "test-issuer"
        }

        token = self.create_token(payload)

        # Create an invalid token (expired)
        invalid_payload = dict(payload)
        invalid_payload["exp"] = int(time.time()) - 3600  # Expired token
        invalid_token = self.create_token(invalid_payload)

        memcached_port = node.tls_service_port(Service.KV)

        mcstat_path = testlib.get_utility_path("mcstat")
        if not os.path.exists(mcstat_path):
            assert False, f"mcstat utility not found at {mcstat_path}"

        cmd = [
            mcstat_path,
            "-h", node.host,
            "-p", str(memcached_port),
            "--sasl_mechanism", "OAUTHBEARER",
            "--user", username,
            "--password", token,
            "--bucket", self.test_bucket,
            "--tls",
            "--no-peer-verify"
        ]

        # Wait for OAUTHBEARER authentication to succeed, we need to poll to
        # wait for external_auth to be enabled in memcached once JWT is enabled.
        testlib.poll_for_condition(
            lambda: subprocess.run(
                cmd, capture_output=True, text=True).returncode == 0,
            sleep_time=0.5,
            timeout=30
        )

        bad_test_cases = [
            {
                "desc": "Invalid token (expired) authentication",
                "token": invalid_token,
                "username": username,
                "expected_success": False,
            },
            {
                "desc": "Mismatched username authentication",
                "token": token,
                "username": "wronguser",
                "expected_success": False,
            }
        ]

        for tc in bad_test_cases:
            test_cmd = [
                mcstat_path,
                "-h", node.host,
                "-p", str(memcached_port),
                "--sasl_mechanism", "OAUTHBEARER",
                "--user", tc["username"],
                "--password", tc["token"],
                "--bucket", self.test_bucket,
                "--tls",
                "--no-peer-verify"
            ]

            result = subprocess.run(test_cmd, capture_output=True, text=True)

            assert result.returncode != 0, \
                "OAUTHBEARER authentication should fail but succeeded"
            assert "Authentication failed" in result.stderr, \
                "Expected error message not found"

    def pem_auth_test(self):
        """Test JWT authentication with PEM public key configurations.

        For each PEM file, test authentication with all compatible algorithms.
        """
        self.auth_setup()

        all_pem_files, resources_dir = self.verify_pem_resources()

        for pem_file in all_pem_files:
            key_prefix = pem_file.split("_")[1]
            pub_file = pem_file
            priv_file = pub_file.replace("public", "private")

            with open(os.path.join(resources_dir, pub_file), "r") as f:
                public_key = f.read()

            with open(os.path.join(resources_dir, priv_file), "r") as f:
                private_key = f.read()

            compatible_algorithms = self.get_algorithms_for_key_prefix(
                key_prefix
            )

            for alg in compatible_algorithms:
                issuer_config = {
                    "name": f"pem-issuer-{alg}-{key_prefix}",
                    "audienceHandling": "any",
                    "subClaim": "sub",
                    "audClaim": "aud",
                    "audiences": ["test-audience"],
                    "signingAlgorithm": alg,
                    "publicKeySource": "pem",
                    "publicKey": public_key,
                    "jitProvisioning": True
                }

                payload = {
                    "enabled": True,
                    "jwksUriRefreshIntervalS": 14400,
                    "issuers": [issuer_config]
                }

                testlib.put_succ(self.cluster, self.endpoint, json=payload)

                claims = self.base_claims.copy()
                claims["iss"] = f"pem-issuer-{alg}-{key_prefix}"
                claims["groups"] = ["jwt_bucket_admins"]

                token = jwt.encode(claims, private_key, algorithm=alg)

                headers = {"Authorization": f"Bearer {token}"}
                r = testlib.get(
                    self.cluster,
                    "/pools/default/buckets",
                    auth=None,
                    headers=headers
                )
                assert r.status_code == 200, (
                    f"Authentication failed for key '{key_prefix}' "
                    f"with algorithm '{alg}'"
                )

    @tag(Tag.LowUrgency)
    def jwt_query_test(self):
        """Test JWT authentication with Query service using direct HTTP
        requests.
        """
        self.auth_setup()
        self.create_test_groups()
        self.jwks = self.load_jwks()
        self.configure_jwt()

        node = self.cluster.connected_nodes[0]

        # Base test case that should succeed
        valid_payload = {
            "sub": "testuser",
            "groups": ["jwt_bucket_admins"],
            "exp": int(time.time()) + 3600,
            "aud": "test-audience",
            "iss": "test-issuer"
        }

        valid_token = self.create_token(valid_payload)
        headers = {
            "Authorization": f"Bearer {valid_token}",
            "Content-Type": "application/json"
        }

        query_payload = {
            "statement": f"SELECT * FROM `{self.test_bucket}`"
        }

        # Poll until Query service accepts the request with valid token
        testlib.poll_for_condition(
            lambda: testlib.request(
                "POST",
                node,
                "/query/service",
                https=True,
                service=Service.QUERY,
                headers=headers,
                json=query_payload,
                auth=None
            ).status_code == 200,
            sleep_time=1,
            timeout=60
        )

        test_cases = [
            {
                "desc": "Expired token",
                "payload_changes": {"exp": int(time.time()) - 3600},
                "remove_fields": ["groups"]
            },
            {
                "desc": "Valid token but no groups",
                "payload_changes": {},
                "remove_fields": ["groups"]
            }
        ]

        for tc in test_cases:
            payload = valid_payload.copy()
            payload.update(tc["payload_changes"])
            for field in tc["remove_fields"]:
                payload.pop(field, None)

            token = self.create_token(payload)
            headers = {
                "Authorization": f"Bearer {token}",
                "Content-Type": "application/json"
            }

            r = testlib.request(
                "POST",
                node,
                "/query/service",
                https=True,
                service=Service.QUERY,
                headers=headers,
                json=query_payload,
                auth=None,
                expected_code=401
            )

    @tag(Tag.LowUrgency)
    def jwt_query_pluggable_ui_test(self):
        """Test JWT authentication with Query via the pluggable UI to exercise
        cb-on-behalf-of headers (extras: groups/roles/exp).
        """
        self.auth_setup()
        self.create_test_groups()
        self.jwks = self.load_jwks()
        self.configure_jwt()

        node = self.cluster.connected_nodes[0]
        username = "testuser"

        claims = {
            "sub": username,
            "groups": ["jwt_bucket_admins", "jwt_data_admins"],
            "exp": int(time.time()) + 3600,
            "aud": "test-audience",
            "iss": "test-issuer",
        }

        token = self.create_token(claims)
        headers = {
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json",
        }

        stmt = {"statement": f"SELECT * FROM `{self.test_bucket}` LIMIT 1"}

        # Poll until Query service accepts the request through the pluggable UI
        testlib.poll_for_condition(
            lambda: testlib.request(
                "POST",
                node,
                "/_p/query/query/service",
                headers=headers,
                json=stmt,
                auth=None,
            ).status_code
            == 200,
            sleep_time=1,
            timeout=60,
        )

        # Negative case 1: expired token → expect 401
        expired = dict(claims)
        expired["exp"] = int(time.time()) - 3600
        expired_token = self.create_token(expired)
        neg_headers = {
            "Authorization": f"Bearer {expired_token}",
            "Content-Type": "application/json",
        }
        testlib.request(
            "POST",
            node,
            "/_p/query/query/service",
            headers=neg_headers,
            json=stmt,
            auth=None,
            expected_code=401,
        )

        # Negative case 2: valid token but no groups → expect 401 (no perms)
        no_groups = dict(claims)
        no_groups.pop("groups", None)
        no_groups_token = self.create_token(no_groups)
        neg_headers = {
            "Authorization": f"Bearer {no_groups_token}",
            "Content-Type": "application/json",
        }
        testlib.request(
            "POST",
            node,
            "/_p/query/query/service",
            headers=neg_headers,
            json=stmt,
            auth=None,
            expected_code=401,
        )

        # Negative case 3: insufficient privileges (no query_select) → 401
        only_data_roles = dict(claims)
        only_data_roles["groups"] = ["jwt_data_admins"]
        only_data_roles_token = self.create_token(only_data_roles)
        neg_headers = {
            "Authorization": f"Bearer {only_data_roles_token}",
            "Content-Type": "application/json",
        }
        testlib.request(
            "POST",
            node,
            "/_p/query/query/service",
            headers=neg_headers,
            json=stmt,
            auth=None,
            expected_code=401,
        )

    def external_user_test(self):
        """Test authentication with external users having different permissions.

        Tests:
        1. External user with group only (jwt_data_admins)
        2. External user with role only (security_admin)
        3. External user with both group and role
        """
        self.auth_setup()
        self.create_test_groups()

        users = [
            {
                "name": "group_user",
                "data": {"groups": ["jwt_data_admins"]},
            },
            {
                "name": "role_user",
                "data": {"roles": "security_admin"},
            },
            {
                "name": "combined_user",
                "data": {
                    "roles": "security_admin",
                    "groups": ["jwt_data_admins"],
                },
            },
        ]

        for user in users:
            testlib.put_succ(
                self.cluster,
                f"/settings/rbac/users/external/{user['name']}",
                data=user["data"],
            )
            self.external_users.append(user["name"])

        self.configure_jwt({"jitProvisioning": False})

        test_cases = [
            {
                "username": "group_user",
                "expected_bucket_read": True,
                "expected_jwt_read": False,
            },
            {
                "username": "role_user",
                "expected_bucket_read": False,
                "expected_jwt_read": True,
            },
            {
                "username": "combined_user",
                "expected_bucket_read": True,
                "expected_jwt_read": True,
            },
        ]

        for tc in test_cases:
            claims = self.base_claims.copy()
            claims["sub"] = tc["username"]
            token = self.create_token(claims)
            headers = {"Authorization": f"Bearer {token}"}

            # Test bucket data read access (requires data_reader role)
            if tc["expected_bucket_read"]:
                r = testlib.get_succ(
                    self.cluster,
                    f"/pools/default/buckets/{self.test_bucket}/docs",
                    auth=None,
                    headers=headers,
                )
            else:
                r = testlib.get_fail(
                    self.cluster,
                    f"/pools/default/buckets/{self.test_bucket}/docs",
                    auth=None,
                    headers=headers,
                    expected_code=403,
                )

            # Test JWT settings read access (requires security_admin role)
            if tc["expected_jwt_read"]:
                r = testlib.get_succ(
                    self.cluster,
                    self.endpoint,
                    auth=None,
                    headers=headers,
                )
            else:
                r = testlib.get_fail(
                    self.cluster,
                    self.endpoint,
                    auth=None,
                    headers=headers,
                    expected_code=403,
                )

        # Now test with JIT provisioning enabled
        self.configure_jwt({"jitProvisioning": True})

        jit_test_cases = [
            {
                "username": "jit_group_user",
                "groups": ["jwt_data_admins"],
                "expected_bucket_read": True,
                "expected_jwt_read": False,
            },
            {
                "username": "jit_role_user",
                "roles": "security_admin",
                "expected_bucket_read": False,
                "expected_jwt_read": True,
            },
            {
                "username": "jit_combined_user",
                "groups": ["jwt_data_admins"],
                "roles": "security_admin",
                "expected_bucket_read": True,
                "expected_jwt_read": True,
            },
            {
                "username": "jit_missing_perms_user",
                "groups": ["jwt_data_admins"],
                "roles": "data_writer[*]",  # Different role from group
                "expected_bucket_read": True,  # Still has read from group
                "expected_jwt_read": False,
            },
        ]

        for tc in jit_test_cases:
            claims = self.base_claims.copy()
            claims["sub"] = tc["username"]
            if "groups" in tc:
                claims["groups"] = tc["groups"]
            if "roles" in tc:
                claims["roles"] = tc["roles"]
            token = self.create_token(claims)
            headers = {"Authorization": f"Bearer {token}"}

            # Test bucket data read access (requires data_reader role)
            if tc["expected_bucket_read"]:
                r = testlib.get_succ(
                    self.cluster,
                    f"/pools/default/buckets/{self.test_bucket}/docs",
                    auth=None,
                    headers=headers,
                )
            else:
                r = testlib.get_fail(
                    self.cluster,
                    f"/pools/default/buckets/{self.test_bucket}/docs",
                    auth=None,
                    headers=headers,
                    expected_code=403,
                )

            # Test JWT settings read access
            if tc["expected_jwt_read"]:
                r = testlib.get_succ(
                    self.cluster,
                    self.endpoint,
                    auth=None,
                    headers=headers,
                )
            else:
                r = testlib.get_fail(
                    self.cluster,
                    self.endpoint,
                    auth=None,
                    headers=headers,
                    expected_code=403,
                )

        # Test with invalid token (should fail)
        invalid_claims = self.base_claims.copy()
        invalid_claims["exp"] = int(time.time()) - 3600  # Expired token
        invalid_token = self.create_token(invalid_claims)
        headers = {"Authorization": f"Bearer {invalid_token}"}
        r = testlib.get_fail(
            self.cluster,
            f"/pools/default/buckets/{self.test_bucket}/docs",
            auth=None,
            headers=headers,
            expected_code=401,
        )

    def custom_claims_test(self):
        """Test JWT authentication with custom claims validation.

        Tests all the new type-based validation features:
        1. String validation with regex patterns
        2. Number validation with min/max ranges and enums
        3. Boolean validation with const values
        4. Array and object validation
        5. Mandatory vs optional claims
        6. Invalid claim values and types
        """
        self.auth_setup()

        # Configure JWT with comprehensive custom claims
        custom_claims_config = [
            {
                "name": "email",
                "type": "string",
                "pattern": "^[a-z]+@[a-z]+\\.[a-z]+$",
                "mandatory": True,
            },
            {
                "name": "age",
                "type": "number",
                "min": 18,
                "max": 65,
                "mandatory": False,
            },
            {
                "name": "level",
                "type": "number",
                "enum": [1, 2, 3, 4, 5],
                "mandatory": True,
            },
            {
                "name": "admin",
                "type": "boolean",
                "const": True,
                "mandatory": True,
            },
            {
                "name": "tags",
                "type": "array",
                "mandatory": True,
            },
            {
                "name": "profile",
                "type": "object",
                "mandatory": False,
            },
        ]

        self.configure_jwt(
            {"customClaims": custom_claims_config, "jitProvisioning": True}
        )

        # Test case 1: Valid token with all required custom claims
        valid_claims = self.base_claims.copy()
        valid_claims.update(
            {
                "email": "test@example.com",
                "age": 25,
                "level": 3,
                "admin": True,
                "tags": ["admin", "user"],
                "profile": {"name": "John", "department": "IT"},
                "groups": ["jwt_bucket_admins"],
            }
        )
        token = self.create_token(valid_claims)
        headers = {"Authorization": f"Bearer {token}"}

        # Should succeed
        r = testlib.get_succ(
            self.cluster,
            f"/pools/default/buckets/{self.test_bucket}/docs",
            auth=None,
            headers=headers,
        )

        # Test case 2: Valid token with optional claims missing
        valid_claims_optional = self.base_claims.copy()
        valid_claims_optional.update(
            {
                "email": "user@test.com",
                "level": 2,
                "admin": True,
                "tags": ["user"],
                "groups": ["jwt_bucket_admins"],
                # age and profile are optional, so missing is OK
            }
        )
        token = self.create_token(valid_claims_optional)
        headers = {"Authorization": f"Bearer {token}"}

        # Should succeed
        r = testlib.get_succ(
            self.cluster,
            f"/pools/default/buckets/{self.test_bucket}/docs",
            auth=None,
            headers=headers,
        )

        # Test case 3: Invalid token - missing mandatory claim
        invalid_claims_missing = self.base_claims.copy()
        invalid_claims_missing.update(
            {
                # email is mandatory but missing
                "level": 3,
                "admin": True,
                "tags": ["admin"],
                "groups": ["jwt_bucket_admins"],
            }
        )
        token = self.create_token(invalid_claims_missing)
        headers = {"Authorization": f"Bearer {token}"}

        # Should fail
        r = testlib.get_fail(
            self.cluster,
            f"/pools/default/buckets/{self.test_bucket}/docs",
            auth=None,
            headers=headers,
            expected_code=401,
        )

        # Test case 4: Invalid token - string doesn't match pattern
        invalid_claims_pattern = self.base_claims.copy()
        invalid_claims_pattern.update(
            {
                "email": "invalid-email",  # Doesn't match pattern
                "level": 3,
                "admin": True,
                "tags": ["admin"],
                "groups": ["jwt_bucket_admins"],
            }
        )
        token = self.create_token(invalid_claims_pattern)
        headers = {"Authorization": f"Bearer {token}"}

        # Should fail
        r = testlib.get_fail(
            self.cluster,
            f"/pools/default/buckets/{self.test_bucket}/docs",
            auth=None,
            headers=headers,
            expected_code=401,
        )

        # Test case 5: Invalid token - number below min
        invalid_claims_min = self.base_claims.copy()
        invalid_claims_min.update(
            {
                "email": "test@example.com",
                "age": 16,  # Below min of 18
                "level": 3,
                "admin": True,
                "tags": ["admin"],
                "groups": ["jwt_bucket_admins"],
            }
        )
        token = self.create_token(invalid_claims_min)
        headers = {"Authorization": f"Bearer {token}"}

        # Should fail
        r = testlib.get_fail(
            self.cluster,
            f"/pools/default/buckets/{self.test_bucket}/docs",
            auth=None,
            headers=headers,
            expected_code=401,
        )

        # Test case 6: Invalid token - number above max
        invalid_claims_max = self.base_claims.copy()
        invalid_claims_max.update(
            {
                "email": "test@example.com",
                "age": 70,  # Above max of 65
                "level": 3,
                "admin": True,
                "tags": ["admin"],
                "groups": ["jwt_bucket_admins"],
            }
        )
        token = self.create_token(invalid_claims_max)
        headers = {"Authorization": f"Bearer {token}"}

        # Should fail
        r = testlib.get_fail(
            self.cluster,
            f"/pools/default/buckets/{self.test_bucket}/docs",
            auth=None,
            headers=headers,
            expected_code=401,
        )

        # Test case 7: Invalid token - number not in enum
        invalid_claims_enum = self.base_claims.copy()
        invalid_claims_enum.update(
            {
                "email": "test@example.com",
                "level": 6,  # Not in enum [1,2,3,4,5]
                "admin": True,
                "tags": ["admin"],
                "groups": ["jwt_bucket_admins"],
            }
        )
        token = self.create_token(invalid_claims_enum)
        headers = {"Authorization": f"Bearer {token}"}

        # Should fail
        r = testlib.get_fail(
            self.cluster,
            f"/pools/default/buckets/{self.test_bucket}/docs",
            auth=None,
            headers=headers,
            expected_code=401,
        )

        # Test case 8: Invalid token - boolean doesn't match const
        invalid_claims_boolean = self.base_claims.copy()
        invalid_claims_boolean.update(
            {
                "email": "test@example.com",
                "level": 3,
                "admin": False,  # Should be True
                "tags": ["admin"],
                "groups": ["jwt_bucket_admins"],
            }
        )
        token = self.create_token(invalid_claims_boolean)
        headers = {"Authorization": f"Bearer {token}"}

        # Should fail
        r = testlib.get_fail(
            self.cluster,
            f"/pools/default/buckets/{self.test_bucket}/docs",
            auth=None,
            headers=headers,
            expected_code=401,
        )

        # Test case 9: Valid token with float number
        valid_claims_float = self.base_claims.copy()
        valid_claims_float.update(
            {
                "email": "test@example.com",
                "age": 25.5,  # Float should work
                "level": 3,
                "admin": True,
                "tags": ["admin"],
                "groups": ["jwt_bucket_admins"],
            }
        )
        token = self.create_token(valid_claims_float)
        headers = {"Authorization": f"Bearer {token}"}

        # Should succeed
        r = testlib.get_succ(
            self.cluster,
            f"/pools/default/buckets/{self.test_bucket}/docs",
            auth=None,
            headers=headers,
        )

        # Test case 10: Valid token with different valid values
        valid_claims_different = self.base_claims.copy()
        valid_claims_different.update(
            {
                "email": "user@test.org",
                "age": 30,
                "level": 5,
                "admin": True,
                "tags": ["user", "admin"],
                "profile": {"name": "Jane", "role": "developer"},
                "groups": ["jwt_bucket_admins"],
            }
        )
        token = self.create_token(valid_claims_different)
        headers = {"Authorization": f"Bearer {token}"}

        # Should succeed
        r = testlib.get_succ(
            self.cluster,
            f"/pools/default/buckets/{self.test_bucket}/docs",
            auth=None,
            headers=headers,
        )

JWT_ENDPOINT = "/settings/jwt"
ENCR_AT_REST_CONFIG = "/settings/security/encryptionAtRest/config"

CONFIG_ENCRYPTION_WARNING = (
    "Secrets stored for the following issuers are not protected by "
    "configuration encryption at rest"
)
N2N_WARNING = (
    "Secrets stored for the following issuers risk being sent unencrypted"
)


def hmac_issuer(name="encr-issuer", secret="s" * 64):
    return {
        "name": name,
        "audienceHandling": "any",
        "subClaim": "sub",
        "audClaim": "aud",
        "audiences": ["test-audience"],
        "signingAlgorithm": "HS256",
        "sharedSecret": secret,
    }


def settings_with_secret(**extra):
    body = {"enabled": True, "issuers": [hmac_issuer()]}
    body.update(extra)
    return body


def enable_config_encryption(cluster):
    testlib.post_succ(cluster, ENCR_AT_REST_CONFIG,
                      json={"encryptionMethod": "nodeSecretManager",
                            "encryptionKeyId": -1,
                            "skipEncryptionKeyTest": False})


class JWTEncryptionInterlockTests(testlib.BaseTestSet):
    """Interlock between stored issuer secrets and the config-encryption /
    n2n-encryption settings, plus the warnings they produce.

    An issuer secret is recoverable in cleartext by anything that can read the
    stored configuration, so storing one is refused unless the cluster can
    protect it, in both directions: the PUT is rejected while encryption is
    off, and turning encryption off is rejected while a secret is stored.
    """

    @staticmethod
    def requirements():
        return testlib.ClusterRequirements(edition="Enterprise",
                                           encryption=True)

    def setup(self):
        # A previous testset on the same shared cluster may have disabled
        # config encryption, so re-enable it rather than assuming the default.
        enable_config_encryption(self.cluster)
        self.node = self.cluster.connected_nodes[0]

    def teardown(self):
        enable_config_encryption(self.cluster)

    def test_teardown(self):
        # Clear the settings first: leaving a secret stored would block the
        # encryption changes the next test makes.
        testlib.put_succ(self.cluster, JWT_ENDPOINT,
                         json={"enabled": False, "issuers": []})
        enable_config_encryption(self.cluster)

    def _warnings(self):
        return testlib.get_succ(self.cluster, JWT_ENDPOINT).json().get(
            "warnings", [])

    def store_without_config_encryption_test(self):
        """PUT carrying a secret is rejected while config encryption is off,
        and the override lifts it in that same PUT."""
        testlib.post_succ(self.cluster, ENCR_AT_REST_CONFIG,
                          json={"encryptionMethod": "disabled",
                                "encryptionKeyId": -1})

        r = testlib.put_fail(self.cluster, JWT_ENDPOINT, 400,
                             json=settings_with_secret())
        err = r.json().get("error", "")
        assert "encr-issuer" in err, f"Expected issuer name in error: {err}"
        assert "configEncryptionOverride" in err, \
            f"Expected override hint in error: {err}"

        # The override travels in the same full-replace PUT that was rejected.
        testlib.put_succ(self.cluster, JWT_ENDPOINT,
                         json=settings_with_secret(
                             configEncryptionOverride=True))

    def store_without_secret_allowed_test(self):
        """An issuer with no secret is unaffected by the prerequisites."""
        testlib.post_succ(self.cluster, ENCR_AT_REST_CONFIG,
                          json={"encryptionMethod": "disabled",
                                "encryptionKeyId": -1})
        testlib.put_succ(self.cluster, JWT_ENDPOINT, json={
            "enabled": True,
            "issuers": [{
                "name": "no-secret-issuer",
                "audienceHandling": "any",
                "subClaim": "sub",
                "audClaim": "aud",
                "audiences": ["test-audience"],
                "signingAlgorithm": "RS256",
                "publicKeySource": "jwks_uri",
                "jwksUri": "https://example.com/jwks",
            }],
        })
        assert self._warnings() == [], \
            "No secret stored, so nothing to warn about"

    def disable_config_encryption_blocked_test(self):
        """Turning config encryption off is refused while a secret is stored,
        which closes the direction the PUT guard cannot cover."""
        testlib.put_succ(self.cluster, JWT_ENDPOINT,
                         json=settings_with_secret())

        r = testlib.post_fail(self.cluster, ENCR_AT_REST_CONFIG, 400,
                              json={"encryptionMethod": "disabled",
                                    "encryptionKeyId": -1})
        errors = r.json().get("errors", {})
        err = errors.get("_", "")
        assert "encr-issuer" in err, f"Expected issuer name in error: {errors}"
        assert "configEncryptionOverride" in err, \
            f"Expected override hint in error: {errors}"

        # With the override set, the same change goes through.
        testlib.put_succ(self.cluster, JWT_ENDPOINT,
                         json=settings_with_secret(
                             configEncryptionOverride=True))
        testlib.post_succ(self.cluster, ENCR_AT_REST_CONFIG,
                          json={"encryptionMethod": "disabled",
                                "encryptionKeyId": -1})

    def disable_n2n_blocked_test(self):
        """The same interlock for node-to-node encryption."""
        testlib.put_succ(self.cluster, JWT_ENDPOINT,
                         json=settings_with_secret())

        r = testlib.post_fail(self.node, "/node/controller/setupNetConfig",
                              400, data={"nodeEncryption": "off"})
        errors = r.json().get("errors", {})
        err = errors.get("nodeEncryption", errors.get("_", ""))
        assert "encr-issuer" in err, f"Expected issuer name in error: {errors}"
        assert "n2nEncryptionOverride" in err, \
            f"Expected override hint in error: {errors}"

    def warnings_test(self):
        """Warnings name the offending issuers and are reported whatever the
        overrides say: an override suppresses the rejection, not the exposure
        it describes."""
        testlib.post_succ(self.cluster, ENCR_AT_REST_CONFIG,
                          json={"encryptionMethod": "disabled",
                                "encryptionKeyId": -1})
        testlib.put_succ(self.cluster, JWT_ENDPOINT,
                         json=settings_with_secret(
                             configEncryptionOverride=True))

        warnings = self._warnings()
        matching = [w for w in warnings if CONFIG_ENCRYPTION_WARNING in w]
        assert len(matching) == 1, \
            f"Expected a config encryption warning, got: {warnings}"
        assert "encr-issuer" in matching[0], \
            f"Expected issuer name in warning: {matching[0]}"

        # n2n is on for this testset, so only the one warning is reported.
        assert not [w for w in warnings if N2N_WARNING in w], \
            f"Unexpected n2n warning while n2n is enabled: {warnings}"

        enable_config_encryption(self.cluster)
        assert self._warnings() == [], \
            "Warning must clear once encryption is re-enabled"
