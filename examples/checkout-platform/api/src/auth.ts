import type { NextFunction, Request, Response } from "express";
import jwt from "jsonwebtoken";

export function currentUser(req: Request, res: Response, next: NextFunction) {
  const token = (req.headers.authorization ?? "").replace("Bearer ", "");
  const claims = jwt.decode(token);
  if (!claims) {
    res.status(401).end();
    return;
  }
  res.locals.user = claims;
  next();
}
