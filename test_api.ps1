# Test ThreatLens API

Write-Host "Testing ThreatLens API..." -ForegroundColor Green

# Test 1: Health Check
Write-Host "`n1. Testing Health Check..." -ForegroundColor Yellow
$response = Invoke-RestMethod -Uri "http://localhost:8000/" -Method Get
Write-Host "Response: $($response | ConvertTo-Json)" -ForegroundColor Cyan

# Test 2: Query - SSH Brute Force
Write-Host "`n2. Testing Query: SSH Brute Force..." -ForegroundColor Yellow
$body = @{
    question = "When did SSH brute force happen?"
} | ConvertTo-Json

$response = Invoke-RestMethod -Uri "http://localhost:8000/query" -Method Post -Body $body -ContentType "application/json"
Write-Host "SPL Query: $($response.spl_query)" -ForegroundColor Cyan
Write-Host "Results Count: $($response.results.Count)" -ForegroundColor Cyan
Write-Host "Explanation: $($response.explanation)" -ForegroundColor Cyan

# Test 3: Query - 404 Errors
Write-Host "`n3. Testing Query: 404 Errors..." -ForegroundColor Yellow
$body = @{
    question = "Show me 404 errors"
} | ConvertTo-Json

$response = Invoke-RestMethod -Uri "http://localhost:8000/query" -Method Post -Body $body -ContentType "application/json"
Write-Host "SPL Query: $($response.spl_query)" -ForegroundColor Cyan
Write-Host "Results Count: $($response.results.Count)" -ForegroundColor Cyan
Write-Host "Explanation: $($response.explanation)" -ForegroundColor Cyan

Write-Host "`n✅ All tests completed!" -ForegroundColor Green

