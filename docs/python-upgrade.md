# Upgrading the Python version

The Dev Container builds from the production [Dockerfile](../Dockerfile), so the `FROM python:X.Y-slim` line sets the Python version for both development and production. Change that one line to upgrade both.

## 1. Record a baseline on the current version

Do this in the current Dev Container before changing anything.

- Save the exact package versions that work now. `prometheus-client` isn't pinned, so this is the only record:

  ```bash
  pip freeze > /tmp/baseline.txt
  ```

- Start the app and run the manual checks in [tests/README](../tests/README). Note each status code:

  | Check | Expected |
  | --- | --- |
  | `GET /healthz` | 200 |
  | Firing alert | 202 |
  | OK (clearing) alert | 202 |
  | Bad JSON | 400 |
  | Missing label | 406 |
  | `POST /watchdog` | 202 |

  The repo has no automated tests, so this table is the known good result. The firing, OK and watchdog checks need a test AlertAPI endpoint and token. Don't use production credentials or commit credentials.

## 2. Change the version on a branch

1. Create a branch.
2. Edit the `FROM` line in the [Dockerfile](../Dockerfile), for example `FROM python:3.13-slim`.
3. In VS Code, run **Dev Containers: Rebuild Container**.

## 3. Fix what breaks, in this order

1. **Image build:** if `pip install` fails, check that the pinned versions in [requirements.txt](../requirements.txt) support the new Python, and bump them if not.
2. **Startup:** start the app with deprecation warnings treated as errors:

   ```bash
   export ALERTAPI_URL=https://example.invalid ALERTAPI_TOKEN=local-only ALERT_ORGANIZATION=local
   python -W error::DeprecationWarning -m hypercorn asgi:am2alertapi:server --bind 127.0.0.1:3080  --workers 2
   ```

   If a dependency, rather than `am2alertapi.py`, raises the warning, upgrading that dependency usually fixes it.
3. **Behaviour:** rerun the step 1 checks and compare against the baseline table.

## 4. Update related files

- Update the "Python 3.1x+" requirement in the [README](../README.md).
- Check the host Python on systemd hosts. [Standalone-deploy](../Standalone-deploy), [systemd-deployment/](../systemd-deployment/) and [run_locally](../run_locally) use the host's Python, not the container's.

## Rolling back

If the rebuild fails badly:

1. Run **Dev Containers: Reopen Folder Locally**.
2. Revert the `FROM` line.
3. Reopen in the container and rebuild.
