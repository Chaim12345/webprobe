// Keeps a practice app running through errors its own code does not catch, and
// says why it would have ended. Loaded with NODE_OPTIONS=--require.
process.on('uncaughtException', e => console.error('KEPT', new Date().toISOString(), String(e && e.stack || e).slice(0, 700)));
process.on('unhandledRejection', e => console.error('KEPT-REJ', String(e && e.stack || e).slice(0, 300)));
const exit = process.exit.bind(process);
process.exit = c => { console.error('EXIT', c, new Error().stack.slice(0, 900)); };
process.on('SIGTERM', () => exit(0));
