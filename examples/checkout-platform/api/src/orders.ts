import type { Request, Response } from "express";
import { Pool } from "pg";

const db = new Pool({ connectionString: process.env.DATABASE_URL });

export async function searchOrders(req: Request, res: Response) {
  const term = req.query.q;
  const sql = "SELECT id, total FROM orders WHERE customer LIKE '%" + term + "%'";
  const result = await db.query(sql);
  res.json(result.rows);
}
