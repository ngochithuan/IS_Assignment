'use strict';

const { createApp, loadConfig } = require('./app');

const cfg = loadConfig();
const app = createApp(cfg);
const port = Number(process.env.PORT || 5000);

const server = app.listen(port, () => {
  console.log(`Server running on http://localhost:${port}`);
});

let isShuttingDown = false;

function shutdown(signal) {
  if (isShuttingDown) {
    return;
  }
  isShuttingDown = true;
  console.log(`Received ${signal}. Shutting down gracefully...`);

  server.close(async (err) => {
    let exitCode = 0;
    if (err) {
      console.error('Error while closing HTTP server:', err.message);
      exitCode = 1;
    }
    try {
      if (typeof app.close === 'function') {
        await app.close();
      }
    } catch (poolErr) {
      console.error('Error while closing database pool:', poolErr.message);
      exitCode = 1;
    }
    process.exit(exitCode);
  });
}

process.on('SIGINT', () => shutdown('SIGINT'));
process.on('SIGTERM', () => shutdown('SIGTERM'));
