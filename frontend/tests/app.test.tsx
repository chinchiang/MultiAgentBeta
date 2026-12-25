/** The app shell's action(kind) confirm/prompt flows: a model-case approval and a worker-cleanup attestation. */
import { fireEvent, renderHook, render, screen, waitFor, within } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import sample from '../../docs/sample-report.json';
import { useRunProgress } from '../src/useRunProgress';
import App from '../src/App';
import { api, endSession, streamEvents } from '../src/api';
import { setLang } from '../src/i18n';
import type { Run } from '../src/types';

// SessionEnded, endSession and onSessionEnded stay real, so an ended session reaches the shell as it would in use.
vi.mock('../src/api', async (importActual) => ({
  ...(await importActual<typeof import('../src/api')>()),
  api: vi.fn(),
  setCSRF: vi.fn(),
  forgetStartupToken: vi.fn(),
  streamEvents: vi.fn(() => new Promise<void>(() => {})),
}));
vi.mock('../src/messages', () => ({
  loadMessages: vi.fn(async () => {}),
  say: (text: unknown) => String(text),
  zh: () => undefined,
}));

const serve = vi.mocked(api);
const base = sample as unknown as Run;

function serveWith(run: Run, record: { path: string; body: unknown }[]) {
  serve.mockImplementation(async (path: string, body?: unknown) => {
    if (path === '/session') return { csrf_token: 'tok', mode: 'demo', limitations: [] };
    if (path === '/capabilities') return {};
    if (path === '/runs') return { runs: [{ id: run.id, name: run.name, status: run.status, mode: run.mode, created_at: run.created_at }] };
    if (path === `/runs/${run.id}`) return run;
    if (path.startsWith(`/runs/${run.id}/`)) { record.push({ path, body }); return { ...run, status: 'running' }; }
    throw new Error(`unexpected ${path}`);
  });
}

beforeEach(() => setLang('zh-Hant'));
afterEach(() => { vi.clearAllMocks(); setLang('zh-Hant'); });

describe('App action confirm/prompt', () => {
  it('sends approve-cases only after the confirm is accepted', async () => {
    const run = { ...base, status: 'awaiting_approval' } as Run;
    const calls: { path: string; body: unknown }[] = [];
    serveWith(run, calls);
    const confirm = vi.fn(() => true);
    render(<App confirm={confirm} prompt={() => null} />);
    fireEvent.click(await screen.findByRole('button', { name: /核准案例並執行/ }));
    await waitFor(() => expect(calls.some(c => c.path.endsWith('/approve-cases'))).toBe(true));
    expect(confirm).toHaveBeenCalledOnce();
    expect(calls.find(c => c.path.endsWith('/approve-cases'))?.body).toEqual({ receipt: run.gate_receipts!.cases, oracle_checked: [] });
  });

  it('sends the model-designed cases whose oracle the operator checked with the approval', async () => {
    const [first, second, third] = base.cases;
    const cases = [{ ...first, designed_by: 'model' }, { ...second, designed_by: 'model' }, third];
    const run = { ...base, status: 'awaiting_approval', cases } as Run;
    const calls: { path: string; body: unknown }[] = [];
    serveWith(run, calls);
    const confirm = vi.fn(() => true);
    render(<App confirm={confirm} prompt={() => null} />);
    fireEvent.click(await screen.findByRole('tab', { name: /威脅與測試/ }));
    // The operator sees what the oracle forbids before vouching for it; only model-designed cases ask.
    expect(screen.getAllByText(/B-PRIVATE-CANARY/).length).toBeGreaterThan(0);
    const boxes = screen.getAllByRole('checkbox', { name: /已檢查這個 oracle/ });
    expect(boxes).toHaveLength(2);
    fireEvent.click(boxes[0]);
    fireEvent.click(screen.getByRole('button', { name: /核准案例並執行/ }));
    await waitFor(() => expect(calls.some(c => c.path.endsWith('/approve-cases'))).toBe(true));
    expect(String((confirm.mock.calls[0] as unknown[])[0])).toMatch(/1 個.*確認了 oracle/);
    expect(calls.find(c => c.path.endsWith('/approve-cases'))?.body).toEqual({ receipt: run.gate_receipts!.cases, oracle_checked: [first.id] });
  });

  it('does not send approve-cases when the confirm is declined', async () => {
    const run = { ...base, status: 'awaiting_approval' } as Run;
    const calls: { path: string; body: unknown }[] = [];
    serveWith(run, calls);
    const confirm = vi.fn(() => false);
    render(<App confirm={confirm} prompt={() => null} />);
    fireEvent.click(await screen.findByRole('button', { name: /核准案例並執行/ }));
    await Promise.resolve();
    expect(confirm).toHaveBeenCalledOnce();
    expect(calls.some(c => c.path.endsWith('/approve-cases'))).toBe(false);
  });

  it('sends reconcile with the trimmed attestation the prompt returns', async () => {
    const run = { ...base, status: 'cancelling', workers_pending_cleanup: true } as Run;
    const calls: { path: string; body: unknown }[] = [];
    serveWith(run, calls);
    const prompt = vi.fn(() => '  cleaned the staging env  ');
    render(<App confirm={() => true} prompt={prompt} />);
    fireEvent.click(await screen.findByRole('button', { name: /確認已清理/ }));
    await waitFor(() => expect(calls.some(c => c.path.endsWith('/reconcile'))).toBe(true));
    expect(prompt).toHaveBeenCalledOnce();
    expect(calls.find(c => c.path.endsWith('/reconcile'))?.body).toEqual({ attestation: 'cleaned the staging env' });
  });

  it('does not send reconcile when the prompt is cancelled', async () => {
    const run = { ...base, status: 'cancelling', workers_pending_cleanup: true } as Run;
    const calls: { path: string; body: unknown }[] = [];
    serveWith(run, calls);
    const prompt = vi.fn(() => null);
    render(<App confirm={() => true} prompt={prompt} />);
    fireEvent.click(await screen.findByRole('button', { name: /確認已清理/ }));
    await Promise.resolve();
    expect(prompt).toHaveBeenCalledOnce();
    expect(calls.some(c => c.path.endsWith('/reconcile'))).toBe(false);
  });

  it('deletes the run only after the confirm is accepted, then shows no run', async () => {
    const run = { ...base, status: 'completed' } as Run;
    const calls: { path: string; body: unknown }[] = [];
    serveWith(run, calls);
    const confirm = vi.fn(() => true);
    render(<App confirm={confirm} prompt={() => null} />);
    fireEvent.click(await screen.findByRole('button', { name: '刪除' }));
    await waitFor(() => expect(calls.some(c => c.path.endsWith('/delete'))).toBe(true));
    expect(confirm).toHaveBeenCalledOnce();
    await waitFor(() => expect(screen.queryByRole('button', { name: '刪除' })).toBeNull());
  });

  it('does not delete when the confirm is declined', async () => {
    const run = { ...base, status: 'completed' } as Run;
    const calls: { path: string; body: unknown }[] = [];
    serveWith(run, calls);
    const confirm = vi.fn(() => false);
    render(<App confirm={confirm} prompt={() => null} />);
    fireEvent.click(await screen.findByRole('button', { name: '刪除' }));
    await Promise.resolve();
    expect(confirm).toHaveBeenCalledOnce();
    expect(calls.some(c => c.path.endsWith('/delete'))).toBe(false);
  });

  it('offers no delete while the run is running', async () => {
    const run = { ...base, status: 'running' } as Run;
    serveWith(run, []);
    render(<App confirm={() => true} prompt={() => null} />);
    await screen.findByRole('button', { name: /停止/ });
    expect(screen.queryByRole('button', { name: '刪除' })).toBeNull();
  });
});

describe('App progress tracking', () => {
  it('follows a created run started in another tab through completion', async () => {
    const run = { ...base, status: 'created' } as Run;
    serveWith(run, []);
    render(<App confirm={() => true} prompt={() => null} />);
    await waitFor(() => expect(streamEvents).toHaveBeenCalledWith(
      `/runs/${run.id}/events`, expect.any(Function), expect.any(AbortSignal),
    ));
    const [, notify, firstSignal] = vi.mocked(streamEvents).mock.calls[0]!;
    serveWith({ ...run, status: 'running' }, []);
    notify('progress');
    expect(await screen.findByRole('button', { name: /停止/ })).toBeTruthy();
    await waitFor(() => expect(firstSignal.aborted).toBe(true));
    const [, finish, runningSignal] = vi.mocked(streamEvents).mock.calls.at(-1)!;
    serveWith({ ...run, status: 'completed' }, []);
    finish('done');
    expect(await screen.findByRole('button', { name: '刪除' })).toBeTruthy();
    expect(runningSignal.aborted).toBe(true);
    expect(streamEvents).toHaveBeenCalledTimes(2);
  });
});

describe('App when the service ends the session', () => {
  const ended = '本機 session 已結束（閒置逾時、超過使用期限或已登出）。請用服務啟動時印出的網址重新開啟。';

  it('goes back to the startup-URL card when a request is answered 401', async () => {
    const run = { ...base, status: 'completed' } as Run;
    serveWith(run, []);
    const served = serve.getMockImplementation()!;
    serve.mockImplementation(async (path: string, body?: unknown) => {
      if (path.endsWith('/delete')) throw endSession();
      return served(path, body);
    });
    render(<App confirm={() => true} prompt={() => null} />);
    fireEvent.click(await screen.findByRole('button', { name: '刪除' }));
    expect(await screen.findByRole('heading', { name: '等待本地服務' })).toBeTruthy();
    expect(screen.getByRole('alert').textContent).toContain(ended);
    expect(screen.queryByRole('button', { name: '登出' })).toBeNull();
    expect(screen.queryByText(run.name)).toBeNull();
  });

  it('goes back to the startup-URL card when the event stream says the session expired, without refreshing', async () => {
    const run = { ...base, status: 'running' } as Run;
    serveWith(run, []);
    vi.mocked(streamEvents).mockImplementationOnce(async (_path, onEvent) => { onEvent('expired'); });
    render(<App confirm={() => true} prompt={() => null} />);
    expect(await screen.findByRole('heading', { name: '等待本地服務' })).toBeTruthy();
    expect(screen.getByRole('alert').textContent).toContain(ended);
    // The session load fetched the run once; the expired event did not fetch it again with a dead session.
    expect(serve.mock.calls.filter(([path]) => path === `/runs/${run.id}`)).toHaveLength(1);
  });
});

// Each run's record resolves when the test says so, so a reply can arrive after the operator has moved on.
function serveRuns(runs: Run[]) {
  const pending = new Map<string, (() => void)[]>();
  const held = new Set<string>();
  serve.mockImplementation(async (path: string) => {
    if (path === '/session') return { csrf_token: 'tok', mode: 'demo', limitations: [] };
    if (path === '/capabilities') return {};
    if (path === '/runs') return { runs: runs.map(r => ({ id: r.id, name: r.name, status: r.status, mode: r.mode, created_at: r.created_at })) };
    for (const run of runs) {
      if (path === `/runs/${run.id}` || path.startsWith(`/runs/${run.id}/`)) {
        if (held.has(path)) await new Promise<void>(go => pending.set(path, [...(pending.get(path) ?? []), go]));
        return path.endsWith('/start') ? { ...run, status: 'running' } : run;
      }
    }
    throw new Error(`unexpected ${path}`);
  });
  return {
    hold: (path: string) => held.add(path),
    release: (path: string) => { held.delete(path); for (const go of pending.get(path) ?? []) go(); pending.delete(path); },
  };
}
const named = (id: string, name: string, status = 'completed') => ({ ...base, id, name, status }) as Run;

describe('App when the operator switches runs before a reply arrives', () => {
  it('stays on the run chosen last when an earlier choice is answered late', async () => {
    const [c, a, b] = [named('run-c', 'Run C'), named('run-a', 'Run A'), named('run-b', 'Run B')];
    const server = serveRuns([c, a, b]);
    render(<App confirm={() => true} prompt={() => null} />);
    await screen.findByRole('heading', { level: 1, name: 'Run C' });
    server.hold('/runs/run-a');
    fireEvent.click(screen.getByRole('button', { name: /Run A/ }));
    fireEvent.click(screen.getByRole('button', { name: /Run B/ }));
    await screen.findByRole('heading', { level: 1, name: 'Run B' });
    server.release('/runs/run-a');
    await new Promise(r => setTimeout(r, 20));
    expect(screen.getByRole('heading', { level: 1 }).textContent).toBe('Run B');
  });

  it('stays on the run switched to when an action on the previous run is answered, updating only the sidebar', async () => {
    const [a, b] = [named('run-a', 'Run A', 'created'), named('run-b', 'Run B')];
    const server = serveRuns([a, b]);
    render(<App confirm={() => true} prompt={() => null} />);
    await screen.findByRole('heading', { level: 1, name: 'Run A' });
    server.hold('/runs/run-a/start');
    fireEvent.click(screen.getByRole('button', { name: '啟動' }));
    fireEvent.click(screen.getByRole('button', { name: /Run B/ }));
    await screen.findByRole('heading', { level: 1, name: 'Run B' });
    server.release('/runs/run-a/start');
    await waitFor(() => expect(screen.getByRole('button', { name: /Run A/ }).textContent).toContain('執行中'));
    expect(screen.getByRole('heading', { level: 1 }).textContent).toBe('Run B');
  });
  it('stays on the run switched to when an evidence decision on the previous run is answered', async () => {
    const [a, b] = [named('run-a', 'Run A'), named('run-b', 'Run B')];
    const server = serveRuns([a, b]);
    render(<App confirm={() => true} prompt={() => null} />);
    await screen.findByRole('heading', { level: 1, name: 'Run A' });
    fireEvent.click(screen.getByRole('tab', { name: /發現/ }));
    const hypothesis = a.findings.find(f => f.state === 'hypothesis' && f.threat_ids.length === 0)!;
    const card = screen.getAllByRole('article').find(article => article.textContent!.includes(hypothesis.id))!;
    fireEvent.click(within(card).getByText('證據裁決'));
    fireEvent.change(within(card).getByLabelText('裁決理由（會存入證據紀錄）'), { target: { value: '觀測足夠' } });
    const t002 = within(card).getAllByRole('checkbox').find(box => (box.parentElement as HTMLElement).textContent!.includes('T-002'))!;
    fireEvent.click(t002);
    fireEvent.click(within(card).getAllByRole('checkbox').find(box => (box.parentElement as HTMLElement).textContent!.includes('C-003'))!);
    const decision = `/runs/run-a/findings/${hypothesis.id}/decision`;
    server.hold(decision);
    fireEvent.click(within(card).getByRole('button', { name: '記錄證據裁決' }));
    fireEvent.click(screen.getByRole('button', { name: /Run B/ }));
    await screen.findByRole('heading', { level: 1, name: 'Run B' });
    server.release(decision);
    await waitFor(() => expect(serve.mock.calls.some(([path]) => path === decision)).toBe(true));
    await new Promise(r => setTimeout(r, 20));
    expect(screen.getByRole('heading', { level: 1 }).textContent).toBe('Run B');
  });

  it('does not carry a failed report export over to the run switched to', async () => {
    const [a, b] = [named('run-a', 'Run A'), named('run-b', 'Run B')];
    serveRuns([a, b]);
    vi.stubGlobal('fetch', vi.fn(async () => new Response(JSON.stringify({ detail: 'report unavailable' }), { status: 500 })));
    try {
      render(<App confirm={() => true} prompt={() => null} />);
      await screen.findByRole('heading', { level: 1, name: 'Run A' });
      fireEvent.click(screen.getByText('匯出報告'));
      fireEvent.click(screen.getByRole('button', { name: /SARIF/ }));
      await screen.findByText(/匯出失敗/);
      fireEvent.click(screen.getByRole('button', { name: /Run B/ }));
      await screen.findByRole('heading', { level: 1, name: 'Run B' });
      expect(screen.queryByText(/匯出失敗/)).toBeNull();
    } finally {
      vi.unstubAllGlobals();
    }
  });
});

describe('App progress lifetime', () => {
  it('coalesces events during a read and fetches the terminal state immediately', async () => {
    const run = { ...base, status: 'running' } as Run;
    serveWith(run, []);
    render(<App confirm={() => true} prompt={() => null} />);
    await waitFor(() => expect(streamEvents).toHaveBeenCalled());
    const [, notify] = vi.mocked(streamEvents).mock.calls.at(-1)!;
    let finish!: (run: Run) => void;
    serve.mockImplementationOnce(() => new Promise<Run>(resolve => { finish = resolve; }));
    const initial = serve.mock.calls.length;
    notify('progress');
    notify('progress');
    notify('done');
    expect(serve.mock.calls.length).toBe(initial + 1);
    serveWith({ ...run, status: 'completed' }, []);
    finish(run);
    expect(await screen.findByRole('button', { name: '刪除' })).toBeTruthy();
    expect(serve.mock.calls.length).toBe(initial + 2);
  });

  it('aborts pending progress reads and ignores obsolete stream callbacks on unmount', async () => {
    serveWith({ ...base, status: 'running' }, []);
    const view = render(<App confirm={() => true} prompt={() => null} />);
    await waitFor(() => expect(streamEvents).toHaveBeenCalled());
    const [, notify] = vi.mocked(streamEvents).mock.calls.at(-1)!;
    serve.mockImplementationOnce(() => new Promise(() => {}));
    notify('progress');
    const signal = serve.mock.calls.at(-1)!.at(3) as unknown as AbortSignal;
    view.unmount();
    expect(signal.aborted).toBe(true);
    const count = serve.mock.calls.length;
    notify('progress');
    expect(serve.mock.calls.length).toBe(count);
  });
});

it('bounds reads during a burst, backs off through outages and polls for a simulated day', async () => {
  vi.useFakeTimers();
  const update = vi.fn();
  const report = vi.fn();
  serve.mockClear().mockRejectedValue(new Error('offline'));
  const view = renderHook(() => useRunProgress('day', 'running', update, report));
  try {
    const [, notify, signal] = vi.mocked(streamEvents).mock.calls.at(-1)!;
    for (let i = 0; i < 50000; i++) notify('progress');
    expect(serve).toHaveBeenCalledTimes(1);
    await vi.advanceTimersByTimeAsync(0);
    notify('progress');
    for (const delay of [5000, 10000, 20000, 30000, 30000]) {
      const before = serve.mock.calls.length;
      await vi.advanceTimersByTimeAsync(delay - 1);
      expect(serve).toHaveBeenCalledTimes(before);
      await vi.advanceTimersByTimeAsync(1);
      expect(serve).toHaveBeenCalledTimes(before + 1);
    }
    expect(report).toHaveBeenCalledOnce();
    serve.mockResolvedValue(base);
    await vi.advanceTimersByTimeAsync(30000);
    expect(update).toHaveBeenCalledOnce();
    await vi.advanceTimersByTimeAsync(86400000);
    expect(update).toHaveBeenCalledTimes(34561);
    expect(vi.getTimerCount()).toBe(1);
    view.unmount();
    expect(signal.aborted).toBe(true);
    expect(vi.getTimerCount()).toBe(0);
  } finally {
    vi.useRealTimers();
  }
}, 15000);

it('opens the supply-chain dashboard in the authenticated console and when offline', async () => {
  serveWith(base as unknown as Run, []);
  const { unmount } = render(<App />);
  fireEvent.click(await screen.findByRole('button', {name: '供應鏈治理'}));
  expect(await screen.findByRole('heading', {name: '供應鏈風險'})).toBeTruthy();
  unmount();
  serve.mockRejectedValue(new Error('offline'));
  render(<App />);
  fireEvent.click(await screen.findByRole('button', {name: '供應鏈治理'}));
  expect(await screen.findByRole('heading', {name: '供應鏈風險'})).toBeTruthy();
});

it('expands sidebar beyond 8 assessments and catches render errors in ErrorBoundary', async () => {
  const many = Array.from({ length: 10 }, (_, i) => named(`run-${i}`, `Run ${i}`));
  serveRuns(many);
  const { unmount } = render(<App />);
  expect(await screen.findByRole('button', { name: '顯示全部 (10)' })).toBeTruthy();
  expect(screen.queryByRole('button', { name: /Run 9/ })).toBeNull();
  fireEvent.click(screen.getByRole('button', { name: '顯示全部 (10)' }));
  expect(screen.getByRole('button', { name: /Run 9/ })).toBeTruthy();
  unmount();

  const { ErrorBoundary } = await import('../src/ui');
  const errSpy = vi.spyOn(console, 'error').mockImplementation(() => {});
  function Boom(): never {
    throw new Error('boom');
  }
  try {
    render(
      <ErrorBoundary>
        <Boom />
      </ErrorBoundary>,
    );
    expect(screen.getByRole('alert').textContent).toContain('介面發生非預期錯誤');
  } finally {
    errSpy.mockRestore();
  }
});
