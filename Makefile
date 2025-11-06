gen-secret-py:
	python3 -c "import secrets; print(secrets.token_urlsafe(64))"

gen-secret-openssl:
	openssl rand -base64 64

