# The runner for scripts/conformance-oidf.sh: Python with the two packages
# that the suite's scripts/run-test-plan.py imports (scripts/requirements.txt
# at the pinned suite tag). The suite's scripts are mounted at /suite.
FROM python:3.13.18-slim-bookworm@sha256:e7eb637a371cde6969075753238611dfda78dc9eeea4b5790708ebf4f1addee7
COPY requirements.txt /requirements.txt
RUN pip install --no-cache-dir --require-hashes -r /requirements.txt
