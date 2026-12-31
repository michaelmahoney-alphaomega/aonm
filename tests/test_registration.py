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
    install_signed_membership,
    install_membership_result,
    request_enrollment,
    request_certificate_renewal,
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
        self.fail_revoke = False
        self.revocations = []
        self.renewals = []

    def issue(self, *, zone_id, member, csr_pem):
        self.requests.append((zone_id, member, csr_pem))
        if self.fail:
            raise RuntimeError("issuer unavailable")
        return IssuedCertificate(
            f"certificate for {member.node_id}".encode(),
            f"serial-{member.node_id}"
            + (f"-{len(self.requests)}" if len(self.requests) > 1 else ""),
        )

    def renew(self, *, zone_id, member, current_serial, csr_pem):
        self.renewals.append((zone_id, member, current_serial, csr_pem))
        if self.fail:
            raise RuntimeError("issuer unavailable")
        # A production adapter must revoke the old serial as part of rotation.
        self.revocations.append((zone_id, member.node_id, current_serial))
        return IssuedCertificate(
            f"renewed certificate for {member.node_id}".encode(),
            f"renewed-{current_serial}",
        )

    def revoke(self, *, zone_id, node_id, serial_number):
        self.revocations.append((zone_id, node_id, serial_number))
        if self.fail_revoke:
            raise RuntimeError("CA unavailable")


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
        self.manager = RegistrationManager(
            self.store,
            self.issuer,
            self.signer,
            authorize_revocation=lambda _node_id: True,
        )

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

    def enroll_node(self):
        member = self.approved_member()
        token = self.manager.create_enrollment_token(member)
        self.manager.enroll(token, b"initial csr")
        return member

    def test_renewal_requires_current_mtls_identity_and_rotates_serial(self):
        member = self.enroll_node()
        active = self.store.get_active_certificate(member.node_id)

        with self.assertRaises(RegistrationRejected):
            self.manager.renew_certificate(member.node_id, "stale-serial", b"renew csr")

        renewed = self.manager.renew_certificate(member.node_id, active[0], b"renew csr")

        self.assertEqual(renewed.certificate_pem, b"renewed certificate for node-b")
        self.assertEqual(self.store.get_active_certificate(member.node_id)[0], "renewed-serial-node-b")
        self.assertEqual(self.store.get_certificate_history_status(active[0]), "superseded")
        self.assertEqual(self.store.get_certificate_history_status("renewed-serial-node-b"), "active")
        self.assertEqual(self.store.load_membership().version, 4)
        self.assertEqual(
            self.issuer.revocations[-1],
            ("zone-a", member.node_id, active[0]),
        )

    def test_revocation_removes_membership_and_records_ca_status(self):
        member = self.enroll_node()
        active = self.store.get_active_certificate(member.node_id)

        result = self.manager.revoke_node(member.node_id)

        self.assertTrue(result.ca_revoked)
        self.assertEqual(result.serial_number, active[0])
        self.assertEqual(self.store.load_membership().version, 5)
        self.assertNotIn(
            member.node_id,
            {item.node_id for item in self.store.load_membership().members},
        )
        self.assertIsNone(self.store.get_active_certificate(member.node_id))
        self.assertEqual(self.store.get_certificate_history_status(active[0]), "revoked")
        local = LocalStore(":memory:")
        local.open()
        try:
            installed = install_signed_membership(
                result.manifest_payload, result.manifest_signature, self.signer, local
            )
            self.assertNotIn(member.node_id, {item.node_id for item in installed.members})
            self.assertEqual(local.load_membership(), installed)
        finally:
            local.close()

    def test_revocation_is_denied_without_operator_authorizer(self):
        member = self.enroll_node()
        manager = RegistrationManager(self.store, self.issuer, self.signer)

        with self.assertRaises(RegistrationRejected):
            manager.revoke_node(member.node_id)

        self.assertIn(
            member.node_id,
            {item.node_id for item in self.store.load_membership().members},
        )

    def test_revocation_cannot_remove_last_controller_candidate(self):
        self.store.close()
        self.path = str(Path(self.temp.name, "last-candidate.sqlite"))
        self.initial = ZoneMembership(
            "zone-a",
            1,
            (MemberInfo("seed", "10.0.0.1", 8500, True, False),),
        )
        self.store = SQLiteRegistrationStore(
            self.path, self.initial, clock=self.clock
        )
        self.store.open()
        self.manager = RegistrationManager(
            self.store,
            self.issuer,
            self.signer,
            authorize_revocation=lambda _node_id: True,
        )
        candidate = MemberInfo("node-b", "10.0.0.2", 8500, True, True)
        token = self.manager.create_enrollment_token(candidate)
        self.manager.enroll(token, b"csr")

        with self.assertRaises(RegistrationError):
            self.manager.revoke_node("node-b")

        self.assertIn(
            "node-b",
            {item.node_id for item in self.store.load_membership().members},
        )

    def test_failed_ca_revocation_stays_pending_and_can_be_retried(self):
        member = self.enroll_node()
        self.issuer.fail_revoke = True

        result = self.manager.revoke_node(member.node_id)

        self.assertFalse(result.ca_revoked)
        self.assertIn("CA unavailable", result.ca_error)
        self.assertEqual(self.store.pending_revocations(), [(member.node_id, result.serial_number)])
        self.assertNotIn(
            member.node_id,
            {item.node_id for item in self.store.load_membership().members},
        )

        self.issuer.fail_revoke = False
        retried = self.manager.retry_pending_revocations()
        self.assertEqual(len(retried), 1)
        self.assertTrue(retried[0].ca_revoked)
        self.assertEqual(self.store.pending_revocations(), [])
        self.assertEqual(
            self.store.get_certificate_history_status(result.serial_number), "revoked"
        )

    def test_reenrollment_after_revocation_uses_new_certificate_history(self):
        member = self.enroll_node()
        self.manager.revoke_node(member.node_id)

        token = self.manager.create_enrollment_token(member)
        self.manager.enroll(token, b"new node key csr")

        self.assertEqual(self.store.load_membership().version, 6)
        self.assertEqual(
            self.store.get_certificate_history_status("serial-node-b"), "revoked"
        )
        self.assertEqual(
            self.store.get_certificate_history_status("serial-node-b-2"), "active"
        )


@unittest.skipUnless(shutil.which("openssl"), "openssl required for HTTPS registrar test")
class RegistrationHTTPSTests(unittest.TestCase):
    def create_registrar_cert(self, directory):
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

    def test_node_uses_outbound_https_enrollment(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            directory = Path(temp_dir)
            self.create_registrar_cert(directory)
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

    def test_certificate_renewal_uses_mutual_tls(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            directory = Path(temp_dir)
            self.create_registrar_cert(directory)
            subprocess.run(
                [
                    "openssl", "req", "-newkey", "rsa:2048", "-nodes",
                    "-keyout", str(directory / "node.key"),
                    "-out", str(directory / "node.csr"),
                    "-subj", "/CN=node-b",
                ],
                check=True,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            (directory / "node.ext").write_text(
                "[extensions]\nsubjectAltName=DNS:node-b\n"
                "extendedKeyUsage=clientAuth\nkeyUsage=digitalSignature\n"
            )
            subprocess.run(
                [
                    "openssl", "x509", "-req", "-in", str(directory / "node.csr"),
                    "-CA", str(directory / "registrar.crt"),
                    "-CAkey", str(directory / "registrar.key"),
                    "-CAcreateserial", "-out", str(directory / "node.crt"),
                    "-days", "1", "-extfile", str(directory / "node.ext"),
                    "-extensions", "extensions",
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
            issuer = FakeIssuer()
            manager = RegistrationManager(store, issuer, TestManifestKey())
            token = manager.create_enrollment_token(
                MemberInfo("node-b", "127.0.0.2", 8500, True, False)
            )
            manager.enroll(token, b"initial csr")
            service = RegistrationHTTPSService(
                "127.0.0.1",
                0,
                manager,
                certificate_file=str(directory / "registrar.crt"),
                private_key_file=str(directory / "registrar.key"),
                client_ca_file=str(directory / "registrar.crt"),
                resolve_client_certificate=lambda certificate_der: (
                    "node-b",
                    "serial-node-b",
                )
                if certificate_der
                else ("", ""),
            )
            try:
                service.start()
                _, port = service.address
                result = request_certificate_renewal(
                    f"https://localhost:{port}",
                    b"renewal csr",
                    registrar_ca_file=str(directory / "registrar.crt"),
                    node_certificate_file=str(directory / "node.crt"),
                    node_private_key_file=str(directory / "node.key"),
                )
                self.assertEqual(result.node_id, "node-b")
                self.assertEqual(
                    result.certificate_pem, b"renewed certificate for node-b"
                )
            finally:
                service.stop()
                store.close()


if __name__ == "__main__":
    unittest.main()
