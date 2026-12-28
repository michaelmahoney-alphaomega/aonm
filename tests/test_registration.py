import hashlib
import hmac
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from network_monitor.cluster.registration import (
    EnrollmentResult,
    IssuedCertificate,
    RegistrationError,
    RegistrationHTTPSService,
    RegistrationManager,
    RegistrationRejected,
    SQLiteRegistrationStore,
    install_membership_result,
    request_enrollment,
    verify_membership_manifest,
)
from network_monitor.models import MemberInfo, ZoneMembership
from network_monitor.storage.local_store import LocalStore


class TestManifestKey:
    def sign(self, payload):
        return hashlib.sha256(b"test key" + payload).digest()

    def verify(self, payload, signature):
        return hmac.compare_digest(self.sign(payload), signature)


class FakeIssuer:
    def __init__(self):
        self.requests = []
        self.fail = False

    def issue(self, *, zone_id, member, csr_pem):
        self.requests.append((zone_id, member, csr_pem))
        if self.fail:
            raise RuntimeError("issuer unavailable")
        return IssuedCertificate(
            f"certificate for {member.node_id}".encode(),
            f"serial-{member.node_id}",
        )


class RegistrationTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.path = str(Path(self.temp.name, "registrar.sqlite"))
        self.clock_value = 1000.0
        self.clock = lambda: self.clock_value
        self.initial = ZoneMembership(
            "zone-a",
            3,
            (MemberInfo("controller", "10.0.0.1", 8500, True, True),),
        )
        self.store = SQLiteRegistrationStore(
            self.path, self.initial, clock=self.clock
        )
        self.store.open()
        self.issuer = FakeIssuer()
        self.signer = TestManifestKey()
        self.manager = RegistrationManager(self.store, self.issuer, self.signer)

    def tearDown(self):
        self.store.close()
        self.temp.cleanup()

    def approved_member(self):
        return MemberInfo("node-b", "10.0.0.2", 8500, True, False, 7)

    def test_enrollment_uses_approved_metadata_and_persists_signed_membership(self):
        member = self.approved_member()
        token = self.manager.create_enrollment_token(member)

        result = self.manager.enroll(token, b"-----BEGIN CERTIFICATE REQUEST-----\ncsr")

        self.assertEqual(result.node_id, member.node_id)
        self.assertEqual(result.certificate_pem, b"certificate for node-b")
        self.assertEqual(self.issuer.requests, [("zone-a", member, b"-----BEGIN CERTIFICATE REQUEST-----\ncsr")])
        membership = verify_membership_manifest(
            result.manifest_payload, result.manifest_signature, self.signer
        )
        self.assertEqual(membership.version, 4)
        self.assertEqual(membership.members[-1], member)
        self.assertEqual(self.store.load_membership(), membership)
        with self.assertRaises(RegistrationRejected):
            self.manager.enroll(token, b"another csr")

    def test_enrollment_result_installs_only_after_signature_verification(self):
        member = self.approved_member()
        token = self.manager.create_enrollment_token(member)
        result = self.manager.enroll(token, b"csr")
        local = LocalStore(":memory:")
        local.open()
        try:
            installed = install_membership_result(
                result, self.signer, local, expected_node_id=member.node_id
            )
            self.assertEqual(local.load_membership(), installed)
            tampered = EnrollmentResult(
                result.node_id,
                result.certificate_pem,
                result.manifest_payload + b" ",
                result.manifest_signature,
            )
            with self.assertRaises(RegistrationError):
                install_membership_result(
                    tampered, self.signer, local, expected_node_id=member.node_id
                )
        finally:
            local.close()

    def test_token_is_hashed_and_single_use(self):
        token = self.manager.create_enrollment_token(self.approved_member())
        rows = self.store._db().execute(
            "SELECT token_hash FROM enrollment_tokens"
        ).fetchall()
        self.assertEqual(len(rows), 1)
        self.assertNotEqual(rows[0][0], token)
        result = self.manager.enroll(token, b"csr")
        self.assertEqual(self.manager.enroll(token, b"csr"), result)
        with self.assertRaises(RegistrationRejected):
            self.manager.enroll(token, b"different csr")

    def test_expired_token_is_rejected(self):
        token = self.manager.create_enrollment_token(
            self.approved_member(), ttl_seconds=1
        )
        self.clock_value += 1
        with self.assertRaises(RegistrationRejected):
            self.manager.enroll(token, b"csr")
        self.assertEqual(self.issuer.requests, [])

    def test_unapproved_or_duplicate_node_cannot_be_enrolled(self):
        with self.assertRaises(RegistrationError):
            self.manager.create_enrollment_token(
                MemberInfo("controller", "10.0.0.1", 8500, True, True)
            )
        self.manager.create_enrollment_token(self.approved_member())
        with self.assertRaises(RegistrationError):
            self.manager.create_enrollment_token(self.approved_member())

    def test_failed_issuer_burns_token_and_does_not_change_membership(self):
        token = self.manager.create_enrollment_token(self.approved_member())
        self.issuer.fail = True
        with self.assertRaises(RuntimeError):
            self.manager.enroll(token, b"csr")
        self.assertEqual(self.store.load_membership(), self.initial)
        self.issuer.fail = False
        with self.assertRaises(RegistrationRejected):
            self.manager.enroll(token, b"csr")
        self.clock_value += 601
        replacement = self.manager.create_enrollment_token(self.approved_member())
        self.assertEqual(self.manager.enroll(replacement, b"csr").node_id, "node-b")

    def test_reopening_registrar_preserves_state(self):
        token = self.manager.create_enrollment_token(self.approved_member())
        self.store.close()
        self.store.open()
        self.assertEqual(self.manager.enroll(token, b"csr").node_id, "node-b")
        self.store.close()
        self.store.open()
        self.assertEqual(self.store.load_membership().version, 4)


@unittest.skipUnless(shutil.which("openssl"), "openssl required for HTTPS registrar test")
class RegistrationHTTPSTests(unittest.TestCase):
    def test_node_uses_outbound_https_enrollment(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            directory = Path(temp_dir)
            subprocess.run(
                [
                    "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                    "-keyout", str(directory / "registrar.key"),
                    "-out", str(directory / "registrar.crt"),
                    "-days", "1", "-subj", "/CN=localhost",
                    "-addext", "subjectAltName=DNS:localhost",
                ],
                check=True,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            membership = ZoneMembership(
                "zone-a", 1, (MemberInfo("seed", "127.0.0.1", 8500, True, True),)
            )
            store = SQLiteRegistrationStore(
                str(directory / "registration.sqlite"), membership
            )
            store.open()
            manager = RegistrationManager(store, FakeIssuer(), TestManifestKey())
            token = manager.create_enrollment_token(
                MemberInfo("node-c", "127.0.0.3", 8500, True, False)
            )
            service = RegistrationHTTPSService(
                "127.0.0.1",
                0,
                manager,
                certificate_file=str(directory / "registrar.crt"),
                private_key_file=str(directory / "registrar.key"),
            )
            try:
                service.start()
                _, port = service.address
                result = request_enrollment(
                    f"https://localhost:{port}",
                    token,
                    b"csr bytes",
                    registrar_ca_file=str(directory / "registrar.crt"),
                )
                self.assertEqual(result.node_id, "node-c")
                self.assertEqual(result.certificate_pem, b"certificate for node-c")
            finally:
                service.stop()
                store.close()


if __name__ == "__main__":
    unittest.main()
