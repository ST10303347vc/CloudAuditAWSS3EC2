# Automated Cloud Compliance Auditor

## Project Overview
A Python-based security tool that uses the Boto3 SDK to automatically scan AWS environments for common misconfigurations.

## Features
* **EC2 Scanner:** Identifies instances with Security Groups allowing unrestricted SSH access (0.0.0.0/0).
* **S3 Scanner:** Flags buckets that lack "Block Public Access" configurations.
* **Automated Reporting:** specific formatting for [CRITICAL] vs [OK] statuses.

## Technologies
* Python 3
* AWS SDK (Boto3)
* AWS IAM & Security Groups

## How to Run
1. Configure AWS Credentials: `aws configure`
2. Install dependencies: `pip install -r requirements.txt`
3. Run the auditor: `python auditor.py`