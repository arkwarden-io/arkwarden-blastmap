import express from "express";
import { searchOrders } from "./orders";
import { currentUser } from "./auth";
import { requestInvoice } from "./jobs";

const app = express();
app.use(express.json());

app.get("/orders/search", searchOrders);
app.post("/invoices", currentUser, requestInvoice);

app.listen(8080);
