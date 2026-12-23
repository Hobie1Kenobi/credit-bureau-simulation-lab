from contextvars import ContextVar
from uuid import uuid4

request_id_var: ContextVar[str] = ContextVar("request_id", default="")
client_ip_var: ContextVar[str] = ContextVar("client_ip", default="unknown")
endpoint_var: ContextVar[str] = ContextVar("endpoint", default="")
actor_var: ContextVar[str | None] = ContextVar("actor", default=None)
role_var: ContextVar[str | None] = ContextVar("role", default=None)


def new_request_id() -> str:
    return uuid4().hex


def bind_request(*, request_id: str, client_ip: str, endpoint: str) -> None:
    request_id_var.set(request_id)
    client_ip_var.set(client_ip)
    endpoint_var.set(endpoint)
    actor_var.set(None)
    role_var.set(None)


def bind_actor(username: str | None, role: str | None) -> None:
    actor_var.set(username)
    role_var.set(role)
