# Deploy Python Project

Standard procedure for deploying a Python project to a target environment.

## Pre-flight
1. Verify the target environment is reachable
2. Confirm the branch to deploy
3. Check that no ongoing incidents block deployment

## Pipeline Steps

### 1. Pull
- `git fetch origin && git checkout <branch> && git pull origin <branch>`
- Verify the working tree is clean
- Check for uncommitted changes

### 2. Test
- Run unit tests: `python -m pytest tests/ -v`
- Run linting: `python -m ruff check .` (if configured)
- Check type hints: `python -m mypy .` (if configured)
- Fail if any test or check fails

### 3. Build
- Install dependencies: `pip install -r requirements.txt`
- Verify installation: `python -c "import digital_employee; print(digital_employee.__version__)"`
- Build package if needed: `python -m build` (if configured)

### 4. Deploy
- Stop the running service
- Copy new artifacts to the deployment directory
- Apply any database migrations
- Start the new service
- Wait for the health check to pass

### 5. Verify
- `curl http://localhost:8000/api/v1/health`
- Confirm the response status is 200
- Check the deployed version matches expectation
- Monitor logs for 2 minutes for unexpected errors

## Rollback (Automatic on Failure)
1. Stop the failed deployment
2. Restore the previous version
3. Restart the service
4. Verify health check passes
5. Log the rollback reason

## Post-Deploy
- Tag the release commit: `git tag v<version>`
- Update the deployment log
- Notify the team
