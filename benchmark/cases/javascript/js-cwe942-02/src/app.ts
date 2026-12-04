import express from 'express';
import cors from 'cors';

const app = express();
const corsOptions = {
  origin: '*',
  credentials: true,
  methods: ['GET', 'POST'],
};

app.use(cors(corsOptions));
app.listen(3000);
