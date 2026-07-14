$BaseUrl = if ($env:BASE_URL) { $env:BASE_URL } else { "http://localhost:9100" }
Write-Host "== Health =="
Invoke-WebRequest "$BaseUrl/actuator/health" | Select-Object StatusCode, Headers, Content

$valid = @{ name="Security Test"; email="security-test@example.com"; password="Password123!"; role="CUSTOMER" } | ConvertTo-Json
Invoke-RestMethod -Method Post -Uri "$BaseUrl/api/v1/auth/register" -ContentType "application/json" -Body $valid

Write-Host "== Failed login burst =="
1..22 | ForEach-Object {
  try {
    Invoke-WebRequest -Method Post -Uri "$BaseUrl/api/v1/auth/login" -ContentType "application/json" `
      -Body (@{email="security-test@example.com";password="wrongpassword"} | ConvertTo-Json) | Out-Null
    Write-Host "attempt=$_ status=200"
  } catch {
    Write-Host "attempt=$_ status=$([int]$_.Exception.Response.StatusCode)"
  }
}
