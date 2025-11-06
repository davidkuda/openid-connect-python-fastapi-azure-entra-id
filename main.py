import os
import secrets

from authlib.integrations.starlette_client import OAuth
from fastapi import FastAPI, Request, Depends, HTTPException, status
from fastapi.responses import RedirectResponse, HTMLResponse
from fastapi.templating import Jinja2Templates
from starlette.middleware.sessions import SessionMiddleware


OIDC_ISSUER = os.environ["OIDC_ISSUER"]
CLIENT_ID = os.environ["OIDC_CLIENT_ID"]
CLIENT_SECRET = os.environ["OIDC_CLIENT_SECRET"]
REDIRECT_URI = os.environ["OIDC_REDIRECT_URI"]


oauth = OAuth()
oauth.register(
    name="oidc",
    client_id=CLIENT_ID,
    client_secret=CLIENT_SECRET,
    server_metadata_url=f"{OIDC_ISSUER}/.well-known/openid-configuration",
    client_kwargs={
        "scope": "openid profile email",
        # this line enables PKCE; Authlib will stash the code_verifier in the session
        "code_challenge_method": "S256",
    },
)


app = FastAPI()

app.add_middleware(
    SessionMiddleware,
    secret_key=os.environ["SESSION_SECRET"],
    https_only=False,  # TODO: how to handle this behind a reverse proxy?
)

templates = Jinja2Templates(directory="templates")


def get_current_user(request: Request):
    user = request.session.get("user")
    if not user:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED)
    return user


@app.get("/", response_class=HTMLResponse)
async def index(request: Request):
    user = None
    if request.session:
        user = request.session.get("user")
    return templates.TemplateResponse(
        "index.html",
        {
            "request": request,
            "user": user,
        },
    )


@app.get("/login")
async def login(request: Request):
    # PKCE + nonce
    request.session["nonce"] = secrets.token_urlsafe(16)
    redirect_uri = REDIRECT_URI
    return await oauth.oidc.authorize_redirect(
        request,
        redirect_uri=redirect_uri,
        code_challenge_method="S256",
        nonce=request.session["nonce"],
    )


@app.get("/auth/callback")
async def auth_callback(request: Request):
    token = await oauth.oidc.authorize_access_token(request)
    claims = token.get("userinfo")

    if not claims:
        claims = await oauth.oidc.userinfo(token=token)
        raise HTTPException(status_code=500, detail="server error")

    # TODO: what is happening here? document!
    id_token = token.get("id_token_claims") or token.get("id_token")
    if "nonce" in id_token and id_token["nonce"] != request.session.get("nonce"):
        raise HTTPException(status_code=400, detail="Invalid nonce")

    request.session.pop("nonce", None)
    request.session["user"] = {
        "sub": claims.get("sub"),
        "email": claims.get("email"),
    }

    return RedirectResponse(url="/")


@app.get("/me")
async def me(user=Depends(get_current_user)):
    return {
        "sub": user["sub"],
        "email": user["email"],
    }


@app.get("/logout")
async def logout(request: Request):
    request.session.clear()
    return RedirectResponse("/")
