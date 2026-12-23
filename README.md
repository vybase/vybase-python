<p align="center">
  <a href="https://vybase.in/"><img src="https://raw.githubusercontent.com/vybase/.github/main/vybase-icon.png" width="80" height="80" alt="Vybase"></a>
</p>
<p align="center">
  <a href="https://vybase.in/">Website</a> · <a href="https://docs.vybase.in/">Documentation</a> · <a href="https://console.vybase.in/">Console</a> · <a href="https://status.vybase.in/">Status</a>
</p>

# Vybase for Python

Verify access tokens and manage users from your backend. Keep secret keys on the server.

```bash
pip install "vybase @ git+https://github.com/vybase/vybase-python.git"
```

```python
import os
from vybase import Vybase, VybaseError

zyv = Vybase("https://api.vybase.in", secret_key=os.environ["VYBASE_SECRET_KEY"], project_id="prj_…")

# In a FastAPI / Flask route:
claims = zyv.verify_token(request.headers["authorization"].removeprefix("Bearer "))
print(claims.user_id, claims.email)

zyv.admin.list_users(q="gmail.com")
zyv.admin.ban_user(user_id)
```

Errors raise `VybaseError` with a stable `.code` (`invalid_token`, `email_taken`, `user_not_found`, …).
Tokens are verified offline against the cached JWKS (ES256); pass `project_id` so the audience is checked.

Tests: `VYBASE_TEST_URL=http://localhost:8787 VYBASE_TEST_ADMIN=dev pytest`.

[Documentation](https://docs.vybase.in/) · [AI reference](https://vybase.in/llms.txt) · [MIT license](LICENSE)
