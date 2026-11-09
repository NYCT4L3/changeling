// Every /api/* call carries X-Requested-With (the server's CSRF guard), so
// downloads go through fetch + Blob instead of plain links.

const HEADERS = { "X-Requested-With": "dashboard" };

export class ApiError extends Error {
  constructor(status, message) { super(message); this.status = status; }
}

async function parse(res) {
  let data = null;
  try { data = await res.json(); } catch { /* not JSON */ }
  if (!res.ok) throw new ApiError(res.status, (data && data.error) || `HTTP ${res.status}`);
  return data;
}

export async function getJSON(path) {
  return parse(await fetch(path, { headers: HEADERS }));
}

export async function postJSON(path, body = null) {
  return parse(await fetch(path, { method: "POST", headers: HEADERS, body }));
}

export async function download(path, fallbackName) {
  return saveResponse(await fetch(path, { headers: HEADERS }), fallbackName);
}

// POST a JSON body and save the response as a file (the filtered-CSV export).
export async function downloadPost(path, body, fallbackName) {
  const res = await fetch(path, { method: "POST", headers: { ...HEADERS, "Content-Type": "application/json" },
                                  body: JSON.stringify(body) });
  return saveResponse(res, fallbackName);
}

async function saveResponse(res, fallbackName) {
  if (!res.ok) await parse(res);
  const disposition = res.headers.get("Content-Disposition") || "";
  const match = /filename="([^"]+)"/.exec(disposition);
  const url = URL.createObjectURL(await res.blob());
  const a = document.createElement("a");
  a.setAttribute("href", url);
  a.setAttribute("download", match ? match[1] : fallbackName);
  document.body.append(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
  return res.headers;
}

// Poll a background job until it is done; onStage(job) after every poll.
export async function pollJob(jobId, onStage, intervalMs = 500) {
  for (;;) {
    const job = await getJSON(`/api/jobs/${jobId}`);
    if (onStage) onStage(job);
    if (job.done) {
      if (job.error) throw new ApiError(500, job.error);
      return job;
    }
    await new Promise((resolve) => setTimeout(resolve, intervalMs));
  }
}
