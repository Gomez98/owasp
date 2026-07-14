#!/usr/bin/env bash
set -euo pipefail
BASE_URL="${BASE_URL:-http://localhost:9100}"

printf '\n== Health and headers ==\n'
curl -i "$BASE_URL/actuator/health"

printf '\n== Register valid user ==\n'
curl -sS -X POST "$BASE_URL/api/v1/auth/register" \
  -H 'Content-Type: application/json' \
  -d '{"name":"Security Test","email":"security-test@example.com","password":"Password123!","role":"CUSTOMER"}'

printf '\n\n== XSS attempt (expect 400) ==\n'
curl -i -X POST "$BASE_URL/api/v1/auth/register" \
  -H 'Content-Type: application/json' \
  -d '{"name":"<script>alert(1)</script>","email":"xss@example.com","password":"Password123!","role":"CUSTOMER"}'

printf '\n== SQL injection attempt (expect 400) ==\n'
curl -i -X POST "$BASE_URL/api/v1/auth/login" \
  -H 'Content-Type: application/json' \
  -d '{"email":"admin'"'"'--","password":"anything123"}'

printf '\n== Failed-login burst: observe 401, account lockout and/or rate limit ==\n'
for i in $(seq 1 22); do
  code=$(curl -s -o /dev/null -w '%{http_code}' -X POST "$BASE_URL/api/v1/auth/login" \
    -H 'Content-Type: application/json' \
    -d '{"email":"security-test@example.com","password":"wrongpassword"}')
  echo "attempt=$i status=$code"
done

printf '\n== Security metrics ==\n'
curl -s "$BASE_URL/actuator/prometheus" | grep -E 'auth_login_failure|security_account_lockout|security_rate_limit|security_xss|security_sql_injection' || true
