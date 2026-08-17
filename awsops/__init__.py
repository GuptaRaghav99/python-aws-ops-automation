"""Guard-railed auto-remediation for AWS workloads.

The engine, guards and playbook loader depend only on the standard library.
boto3 lives behind ``awsops.aws`` and is imported lazily, so the decision logic
is fully testable offline.
"""

__version__ = "1.0.0"
