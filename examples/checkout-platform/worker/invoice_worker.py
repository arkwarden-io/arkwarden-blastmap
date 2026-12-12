"""Deliberately vulnerable sample worker for blastmap. Do not deploy."""
import json
import os

import boto3
import requests
import yaml

sqs = boto3.client("sqs")
s3 = boto3.client("s3")
QUEUE_URL = os.environ["JOBS_QUEUE_URL"]


def render_invoice(order_id):
    template = yaml.load(open("templates/invoice.yaml"), Loader=yaml.Loader)
    return template["body"].format(order_id=order_id).encode()


def handle(message):
    job = json.loads(message["Body"])
    pdf = render_invoice(job["orderId"])
    s3.put_object(Bucket="checkout-invoices", Key=f"{job['orderId']}.pdf", Body=pdf)
    requests.post(job["callbackUrl"], json={"orderId": job["orderId"]})


def main():
    while True:
        resp = sqs.receive_message(QueueUrl=QUEUE_URL, WaitTimeSeconds=20)
        for message in resp.get("Messages", []):
            handle(message)


if __name__ == "__main__":
    main()
