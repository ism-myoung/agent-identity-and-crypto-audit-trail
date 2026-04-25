import * as dotenv from 'dotenv';
dotenv.config();

import express from 'express';
import path from 'path';
import { runPipeline } from './pipeline';
import { SSEEvent } from './types';

const app = express();
const PORT = parseInt(process.env.PORT ?? '3000', 10);

app.use(express.static(path.join(__dirname, '..', 'public')));

// SSE endpoint — runs the pipeline and streams events to the browser
app.get('/run', (req, res) => {
  const tamper = req.query['tamper'] === 'true';

  res.setHeader('Content-Type', 'text/event-stream');
  res.setHeader('Cache-Control', 'no-cache');
  res.setHeader('Connection', 'keep-alive');
  res.flushHeaders();

  const emit = (event: SSEEvent) => {
    res.write(`data: ${JSON.stringify(event)}\n\n`);
  };

  runPipeline(tamper, emit)
    .catch((err: unknown) => {
      emit({
        type: 'pipeline_error',
        data: { stage: 'uncaught', error: err instanceof Error ? err.message : String(err) },
      });
    })
    .finally(() => {
      res.write('data: {"type":"stream_end"}\n\n');
      res.end();
    });
});

app.listen(PORT, () => {
  console.log(`\nAgent Identity Audit Demo`);
  console.log(`─────────────────────────`);
  console.log(`Open: http://localhost:${PORT}/?lang=ja`);
  console.log(`\nPress Ctrl+C to stop.\n`);
});
