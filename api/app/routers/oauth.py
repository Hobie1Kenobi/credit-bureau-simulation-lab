from fastapi import APIRouter, HTTPException, Request, status

from app.keys import jwks_document
from app.oauth import authenticate_client, issue_client_token

router = APIRouter(tags=["oauth"])


@router.get("/.well-known/jwks.json")
@router.get("/api/v1/auth/jwks.json")
def jwks() -> dict:
    return jwks_document()


async def _token_form(request: Request) -> dict[str, str]:
    content_type = request.headers.get("content-type", "")
    if "application/json" in content_type:
        payload = await request.json()
        if not isinstance(payload, dict):
            raise HTTPException(status_code=400, detail="JSON object required")
        return {str(key): "" if value is None else str(value) for key, value in payload.items()}
    form = await request.form()
    return {str(key): str(value) for key, value in form.items()}


@router.post("/api/v1/oauth/token")
async def oauth_token(request: Request) -> dict:
    payload = await _token_form(request)
    grant_type = payload.get("grant_type", "")
    if grant_type != "client_credentials":
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="grant_type must be client_credentials",
        )
    client_id = payload.get("client_id", "")
    client_secret = payload.get("client_secret", "")
    authenticate_client(client_id, client_secret)
    return issue_client_token(client_id, payload.get("scope"))
