@echo off
setlocal
cd /d "%~dp0"
if not exist .venv (
  py -3 -m venv .venv
)
call .venv\Scripts\activate
python -m pip install --upgrade pip
pip install -r requirements.txt
if not exist data mkdir data

rem Tokens are generated once and kept in data\ (git-ignored). Delete the file to rotate a token.
if not exist data\admin_token.txt python -c "import secrets;print(secrets.token_urlsafe(32))" > data\admin_token.txt
if not exist data\agent_token.txt python -c "import secrets;print(secrets.token_urlsafe(32))" > data\agent_token.txt
if not defined PURPLELAB_ADMIN_TOKEN set /p PURPLELAB_ADMIN_TOKEN=<data\admin_token.txt
if not defined PURPLELAB_AGENT_TOKEN set /p PURPLELAB_AGENT_TOKEN=<data\agent_token.txt

echo.
echo Starting PURPLELAB v0.3 at http://127.0.0.1:8050
echo Admin token (the UI asks for it): stored in data\admin_token.txt
echo Dashboard/API are bound to localhost for safety.
python -m uvicorn app.main:app --host 127.0.0.1 --port 8050
pause
