// Emulates one program, so that the page stays responsive. The page ends the emulation by ending the worker.
import { emulate } from "./speakeasy.js";

const LOG_INTERVAL = 50;

onmessage = ({ data: { module, program, options } }) => {
  let messages = [];
  let sent = performance.now();
  const flush = () => {
    if (messages.length) {
      postMessage({ log: messages });
    }
    messages = [];
    sent = performance.now();
  };
  const start = performance.now();
  const outcome = emulate(module, program, options, (message) => {
    messages.push(message);
    if (performance.now() - sent > LOG_INTERVAL) {
      flush();
    }
  });
  flush();
  postMessage({ outcome, milliseconds: performance.now() - start });
};
