"""PostgreSQL connections authenticated with server-verified mutual TLS."""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class PostgresTLSConfig:
    root_certificate: str
    client_certificate: str
    client_key: str

    def __post_init__(self) -> None:
        for field_name, value in (
            ("root_certificate", self.root_certificate),
            ("client_certificate", self.client_certificate),
            ("client_key", self.client_key),
        ):
            if not value or not Path(value).expanduser().is_file():
                raise ValueError(f"{field_name} must name an existing file")


class PostgresConnectionFactory:
    """Create DB-API connections that verify the server and present a node cert.

    PostgreSQL must also be configured with ``hostssl`` certificate
    authentication (or ``clientcert=verify-full``) and least-privilege roles;
    client-side TLS alone does not make the server authenticate node identity.
    """

    def __init__(
        self,
        dsn: str,
        tls: PostgresTLSConfig,
        *,
        connect_timeout: int = 5,
    ) -> None:
        if not dsn:
            raise ValueError("dsn must be non-empty")
        if type(connect_timeout) is not int or connect_timeout < 1:
            raise ValueError("connect_timeout must be a positive integer")
        self.dsn = dsn
        self.tls = tls
        self.connect_timeout = connect_timeout

    def __call__(self) -> object:
        options = {
            "connect_timeout": self.connect_timeout,
            "sslmode": "verify-full",
            "sslrootcert": str(Path(self.tls.root_certificate).expanduser()),
            "sslcert": str(Path(self.tls.client_certificate).expanduser()),
            "sslkey": str(Path(self.tls.client_key).expanduser()),
        }
        try:
            import psycopg

            return psycopg.connect(self.dsn, **options)
        except ImportError:
            try:
                import psycopg2
            except ImportError as exc:
                raise RuntimeError(
                    "Install psycopg (recommended) or psycopg2 for PostgreSQL access"
                ) from exc
            return psycopg2.connect(self.dsn, **options)
