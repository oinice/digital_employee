# Health Check Procedures

Standard health checks for services and infrastructure.

## HTTP Health Check
- Send a GET request to the health endpoint
- Verify status code is 200
- Check response time against threshold
- Optionally verify response body matches a regex pattern
- If any check fails, mark the service as unhealthy

## TCP Port Check
- Attempt to establish a TCP connection to the endpoint
- If connection succeeds within timeout, port is healthy
- If connection fails or times out, port is unhealthy

## SSL Certificate Check
- Connect to the server and retrieve the certificate
- Check the certificate expiry date
- If remaining days < warn_days: trigger a P1 alert
- If remaining days < critical_days: trigger a P0 alert

## System Resource Check
- Disk usage: `df -h` — alert if usage > threshold_pct
- Memory usage: `free -m` — alert if usage > threshold_pct
- CPU usage: `top -bn1` — alert if usage > threshold_pct
- Any resource exceeding threshold triggers a P1 alert
- Any resource exceeding critical threshold triggers a P0 alert

## Docker Container Check
- `docker ps --filter name=<container> --format "{{.Status}}"`
- If container is not running, attempt auto-restart
- If restart fails, trigger a P1 alert

## Response
- Healthy: log the check result, continue monitoring
- Warning (P2): log and flag for review
- Degraded (P1): create a ticket, attempt auto-recovery if configured
- Critical (P0): page on-call immediately, attempt auto-recovery
