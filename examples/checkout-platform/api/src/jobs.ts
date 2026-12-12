import type { Request, Response } from "express";
import { SQSClient, SendMessageCommand } from "@aws-sdk/client-sqs";

const sqs = new SQSClient({});

export async function requestInvoice(req: Request, res: Response) {
  const job = { orderId: req.body.orderId, callbackUrl: req.body.callbackUrl };
  await sqs.send(new SendMessageCommand({ QueueUrl: process.env.JOBS_QUEUE_URL, MessageBody: JSON.stringify(job) }));
  res.status(202).end();
}
