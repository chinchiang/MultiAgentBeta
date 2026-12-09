/** The app shell's action(kind) confirm/prompt flows: a model-case approval and a worker-cleanup attestation. */
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import sample from '../../docs/sample-report.json';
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
    expect(calls.find(c => c.path.endsWith('/approve-cases'))?.body).toEqual({ receipt: run.gate_receipts!.cases });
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
