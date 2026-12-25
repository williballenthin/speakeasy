const PAGE_SIZE = 1000;
const LIVE_ROWS = 300;

const $ = (id) => document.getElementById(id);

/** Make an element. Strings become text, so data of the guest is never markup. */
function make(tag, className, ...children) {
  const element = document.createElement(tag);
  if (className) {
    element.className = className;
  }
  element.append(...children);
  return element;
}

let module;
let worker;
let current;
let report;
let shown = PAGE_SIZE;

function showBadges(...badges) {
  $("badges").replaceChildren(...badges.map(([text, status]) => make("span", `badge ${status ?? ""}`, text)));
}

function showErrors(errors) {
  $("errors").replaceChildren(
    ...errors.map(([title, text]) =>
      make("div", "callout danger", make("div", "callout-title", title), make("pre", "", text)),
    ),
  );
}

async function loadModule() {
  const response = await fetch("./speakeasy.wasm");
  if (!response.ok) {
    throw new Error(`cannot load speakeasy.wasm: status ${response.status}`);
  }
  const chunks = [];
  let size = 0;
  for (const reader = response.body.getReader(); ; ) {
    const { done, value } = await reader.read();
    if (done) {
      break;
    }
    chunks.push(value);
    size += value.length;
    showBadges([`${(size / 1e6).toFixed(1)} mb`, "status-warn"]);
  }
  showBadges(["compiling", "status-warn"]);
  return WebAssembly.compile(await new Blob(chunks).arrayBuffer());
}

function makeTable() {
  const head = make("tr", "", make("th", "pc", "address"), make("th", "", "call"), make("th", "ret", "result"));
  const body = make("tbody");
  return { table: make("table", "trace", make("thead", "", head), body), body };
}

const formatArg = (arg) => (typeof arg === "object" && arg !== null ? (arg.display ?? arg.value) : arg);

function makeApiRow(event) {
  const [, dll, name] = /^(?:(.*)\.)?([^.]*)$/s.exec(event.api_name);
  const call = make("td", "", make("span", "module", dll ? `${dll}.` : ""), make("span", "api", name), "(");
  event.args.forEach((arg, index) => {
    if (index) {
      call.append(", ");
    }
    if (arg?.name) {
      call.append(make("span", "arg", `${arg.name}: `));
    }
    call.append(make("span", "value", String(formatArg(arg))));
  });
  call.append(")");
  if (event.calls > 1) {
    call.append(make("span", "count", ` × ${event.calls}`));
  }
  return make("tr", "", make("td", "pc", event.pos.pc ?? ""), call, make("td", "ret", event.return_value ?? ""));
}

const HIDDEN_FIELDS = new Set(["pos", "event", "registers", "stack", "data_ref", "buffer"]);

function makeEventRow(event) {
  const cell = make("td", "", make("span", "kind", event.event));
  cell.colSpan = 2;
  let separator = "";
  for (const [name, value] of Object.entries(event)) {
    if (HIDDEN_FIELDS.has(name) || value === null) {
      continue;
    }
    const text = typeof value === "object" ? JSON.stringify(value) : String(value);
    cell.append(separator, make("span", "arg", `${name}: `), make("span", "value", text));
    separator = ", ";
  }
  return make("tr", "event", make("td", "pc", event.pos.pc ?? ""), cell);
}

const getText = (event) => JSON.stringify([event.event, event.api_name, event.args, event.return_value, event.path,
  event.server, event.query, event.value_name, event.command_line, event.pos.pc]).toLowerCase();

function showRuns() {
  const terms = $("filter").value.toLowerCase().split(/\s+/).filter(Boolean);
  let left = shown;
  let total = 0;
  const sections = [];
  const links = [];
  report.runs.forEach((run, index) => {
    const events = run.events ?? [];
    const matches = terms.length
      ? events.filter((event) => terms.every((term) => getText(event).includes(term)))
      : events;
    total += matches.length;
    if (terms.length && !matches.length) {
      return;
    }
    const id = `run-${index}`;
    const process = report.processes.find((process) => process.pid === run.pid);
    const { table, body } = makeTable();
    const rows = matches.slice(0, left);
    left -= rows.length;
    body.append(...rows.map((event) => (event.event === "api" ? makeApiRow(event) : makeEventRow(event))));
    const facts = [run.start_address, `pid ${run.pid}`, `${run.instruction_count.toLocaleString("en")} instructions`];
    if (process && report.processes.length > 1) {
      facts.push(process.path);
    }
    const section = make(
      "section",
      "section",
      make("div", "section-head", make("span", "section-label", run.type), make("span", "section-meta", facts.join(" · "))),
    );
    section.id = id;
    if (rows.length) {
      section.append(table);
    } else {
      section.append(make("p", "muted", matches.length ? "more events below the limit" : "no events"));
    }
    if (run.error) {
      const { type, context_summary: summary, instruction, pc } = run.error;
      const text = [summary, pc && `at ${pc}${instruction ? `: ${instruction}` : ""}`].filter(Boolean).join("\n");
      section.append(make("div", "callout warn block", make("div", "callout-title", type), make("pre", "", text)));
    }
    sections.push(section);
    const link = make("a", run.error ? "has-error" : "", make("span", "toc-label", run.type), make("span", "toc-meta", String(events.length)));
    link.href = `#${id}`;
    links.push(make("li", "", link));
  });
  if (!sections.length) {
    sections.push(make("p", "muted", terms.length ? "no event matches the filter" : "the program did not run"));
  }
  $("runs").replaceChildren(...sections);
  $("toc").replaceChildren(...links);
  $("more").hidden = total <= shown;
  $("more").textContent = `show more (${shown.toLocaleString("en")} of ${total.toLocaleString("en")} events)`;
}

function showFacts() {
  const facts = [
    ["sha256", report.sha256],
    ["type", `${report.file_type}, ${report.arch}, ${report.size.toLocaleString("en")} bytes`],
    ["processes", report.processes.map((process) => `${process.pid} ${process.command_line ?? process.path}`).join("\n")],
  ];
  $("facts").replaceChildren(
    ...facts.filter(([, value]) => value).map(([name, value]) => {
      const cell = make("td", "mono", value);
      cell.style.whiteSpace = "pre-line";
      return make("tr", "", make("th", "", name), cell);
    }),
  );
  $("facts").hidden = false;
}

function showFiles() {
  const dropped = report.runs.flatMap((run) => run.dropped_files ?? []);
  const files = [...new Map(dropped.map((file) => [`${file.path} ${file.sha256}`, file])).values()];
  if (!files.length) {
    $("files").replaceChildren(make("p", "muted", "the program wrote no files"));
    return;
  }
  const rows = files.map((file) =>
    make("tr", "", make("td", "mono", file.path), make("td", "num", file.size.toLocaleString("en")), make("td", "mono", file.sha256)));
  const head = make("tr", "", make("th", "", "path"), make("th", "num", "bytes"), make("th", "", "sha256"));
  $("files").replaceChildren(make("div", "scroll", make("table", "", make("thead", "", head), make("tbody", "", ...rows))));
}

function showOutcome({ report: result, errors }, milliseconds) {
  report = result;
  shown = PAGE_SIZE;
  showErrors(errors.map((error) => ["error", error]));
  if (!report) {
    showBadges(["error", "status-error"]);
    $("runs").replaceChildren();
    return;
  }
  const events = report.runs.flatMap((run) => run.events ?? []);
  const calls = report.runs.reduce((sum, run) => sum + run.api_call_count, 0);
  const instructions = report.runs.reduce((sum, run) => sum + run.instruction_count, 0);
  const hasError = errors.length || report.runs.some((run) => run.error);
  showBadges(
    hasError ? ["finished with errors", "status-warn"] : ["finished", "status-pass"],
    [`${calls.toLocaleString("en")} api calls`],
    [`${(events.length - events.filter((event) => event.event === "api").length).toLocaleString("en")} other events`],
    [`${instructions.toLocaleString("en")} instructions`],
    [`${(milliseconds / 1000).toFixed(2)} s`],
  );
  showFacts();
  showRuns();
  showFiles();
  $("details").hidden = false;
}

/** Show the API calls of the log while the emulation runs. The report replaces them. */
function makeLiveTrace() {
  const { table, body } = makeTable();
  let count = 0;
  $("runs").replaceChildren(make("section", "section", table));
  return (messages) => {
    for (const message of messages) {
      const match = /^(0x[0-9a-f]+|\?): ['"](.*)['"] -> (\S+)$/s.exec(message);
      if (match) {
        count += 1;
        body.append(make("tr", "", make("td", "pc", match[1]), make("td", "", match[2]), make("td", "ret", match[3])));
      }
    }
    while (body.childElementCount > LIVE_ROWS) {
      body.firstChild.remove();
    }
    showBadges(["running", "status-warn"], [`${count.toLocaleString("en")} api calls`]);
  };
}

function finish() {
  worker?.terminate();
  worker = undefined;
  $("stop").hidden = true;
  $("run").disabled = false;
}

function run() {
  finish();
  report = undefined;
  $("title").textContent = current.name;
  $("facts").hidden = true;
  $("details").hidden = true;
  $("more").hidden = true;
  $("toc").replaceChildren();
  $("log").textContent = "";
  $("stop").hidden = false;
  showErrors([]);
  showBadges(["running", "status-warn"]);
  const showLive = makeLiveTrace();
  worker = new Worker(new URL("./worker.js", import.meta.url), { type: "module" });
  worker.onerror = (event) => {
    finish();
    showOutcome({ report: null, errors: [event.message || "cannot start the worker"] });
  };
  worker.onmessage = ({ data }) => {
    if (data.log) {
      $("log").append(`${data.log.join("\n")}\n`);
      showLive(data.log);
      return;
    }
    finish();
    showOutcome(data.outcome, data.milliseconds);
  };
  const options = { filename: current.name, argv: $("argv").value, arch: $("arch").value || null };
  worker.postMessage({ module, program: current.program, options });
}

function select(name, program, button) {
  current = { name, program };
  document.querySelectorAll("button.item").forEach((item) => item.classList.toggle("current", item === button));
  run();
}

async function openFile(file) {
  if (file && module) {
    select(file.name, new Uint8Array(await file.arrayBuffer()));
  }
}

async function openExample(example, button) {
  const response = await fetch(`./samples/${example.file}`);
  if (!response.ok) {
    showErrors([["error", `cannot load the example: status ${response.status}`]]);
    return;
  }
  $("arch").value = "";
  select(example.name, new Uint8Array(await response.arrayBuffer()), button);
}

/** Show the examples, and open the first one. A copy of the page can be without examples. */
async function showExamples() {
  const response = await fetch("./samples/samples.json").catch(() => undefined);
  const examples = response?.ok ? await response.json() : [];
  $("examples").parentElement.hidden = !examples.length;
  if (!examples.length) {
    $("title").textContent = "drop a windows program to emulate it";
    showBadges(["ready", "status-pass"]);
    return;
  }
  const buttons = examples.map((example) => {
    const label = make("span", "item-label", example.label);
    const button = make("button", "item", label, make("span", "item-sub", example.about));
    button.type = "button";
    button.onclick = () => openExample(example, button);
    $("examples").append(make("li", "", button));
    return button;
  });
  await openExample(examples[0], buttons[0]);
}

$("file").onchange = ({ target }) => {
  openFile(target.files[0]);
  target.value = "";
};
$("run").onclick = run;
$("argv").onkeydown = ({ key }) => key === "Enter" && current && run();
$("stop").onclick = () => {
  finish();
  showBadges(["stopped", "status-warn"]);
};
$("filter").oninput = () => {
  shown = PAGE_SIZE;
  if (report) {
    showRuns();
  }
};
$("more").onclick = () => {
  shown += PAGE_SIZE;
  showRuns();
};
$("copy").onclick = async () => {
  let label = "copied";
  try {
    await navigator.clipboard.writeText(JSON.stringify(report, null, 2));
  } catch {
    label = "the browser refused the copy";
  }
  $("copy").textContent = label;
  setTimeout(() => ($("copy").textContent = "copy report json"), 2000);
};
addEventListener("dragover", (event) => {
  event.preventDefault();
  document.body.classList.add("dragging");
});
addEventListener("dragleave", (event) => event.relatedTarget ?? document.body.classList.remove("dragging"));
addEventListener("drop", (event) => {
  event.preventDefault();
  document.body.classList.remove("dragging");
  openFile(event.dataTransfer.files[0]);
});

try {
  module = await loadModule();
  await showExamples();
} catch (error) {
  $("title").textContent = "the emulator did not load";
  showBadges(["error", "status-error"]);
  showErrors([["error", String(error)]]);
}
