import express from 'express';

process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0';

const app = express();
app.listen(3000);
