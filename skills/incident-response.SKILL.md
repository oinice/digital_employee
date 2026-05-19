# Incident Response Procedure

Standard incident response SLA and procedures.

## Severity Definitions

### P0 — Critical
- Service is completely down
- Data loss or corruption
- Security breach in progress
- **Response SLA**: 5 minutes
- **Resolution SLA**: 1 hour

### P1 — High
- Service is degraded but functional
- Non-critical feature is down
- Performance severely impacted
- **Response SLA**: 30 minutes
- **Resolution SLA**: 4 hours

### P2 — Medium
- Minor issue, workaround exists
- Cosmetic or non-blocking issue
- Performance slightly degraded
- **Response SLA**: 4 hours
- **Resolution SLA**: 24 hours

## Triage Phase
1. **Acknowledge**: Confirm the alert is received
2. **Assess**: Determine the scope and impact
3. **Classify**: Assign severity (P0/P1/P2)
4. **Assign**: Designate an owner
5. **Communicate**: Notify stakeholders

## Diagnosis Phase
1. Review recent changes (deployments, config changes)
2. Check monitoring dashboards for correlated anomalies
3. Examine application and system logs
4. Reproduce the issue in a safe environment if possible
5. Identify the root cause

## Resolution Phase
1. Develop a fix or workaround
2. Test the fix in a staging environment
3. Apply the fix to production
4. Verify the fix resolves the issue
5. Monitor for 15 minutes post-fix

## Post-Incident
1. Write a post-mortem within 48 hours
2. Document the root cause and timeline
3. Identify preventive measures
4. Create action items with owners
5. Update runbooks and monitoring rules
