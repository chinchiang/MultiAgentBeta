/** extensions.tsx: the run defaults, the execution-settings editor, and the retest modal. */
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import sample from '../../docs/sample-report.json';
import { api } from '../src/api';
import { ExecutionSettings, RetestControl, ROLE_LABELS, defaultExtensions } from '../src/extensions';
import { setLang } from '../src/i18n';
import type { Run, RunExtensions } from '../src/types';

vi.mock('../src/api', () => ({ api: vi.fn() }));
vi.mock('../src/messages', () => ({ say: (text: unknown) => String(text), zh: () => undefined, loadMessages: vi.fn() }));

const serve = vi.mocked(api);
beforeEach(() => setLang('zh-Hant'));
afterEach(() => { vi.clearAllMocks(); setLang('zh-Hant'); });

describe('defaults', () => {
  it('defaultExtensions has the three static tools and no requirements', () => {
    expect(defaultExtensions()).toEqual({ requirements: [], runtime_profile: 'default', fixture_profile: null, static_tools: ['semgrep', 'osv', 'gitleaks'], deployment_header: null });
  });
  it('ROLE_LABELS names each model role in the active language', () => {
    expect(ROLE_LABELS.commander).toBe('指揮官');
    expect(ROLE_LABELS.reviewer).toBe('獨立審查員');
  });
});

describe('ExecutionSettings', () => {
  beforeEach(() => serve.mockResolvedValue({ entries: [], manifest: { collections: [] } }));
  const mount = (value: RunExtensions) => { const onChange = vi.fn(); render(<ExecutionSettings value={value} onChange={onChange} disabled={false} />); return onChange; };

  it('toggles a static tool off', () => {
    const onChange = mount(defaultExtensions());
    fireEvent.click(screen.getByLabelText('osv'));
    expect(onChange).toHaveBeenCalledWith(expect.objectContaining({ static_tools: ['semgrep', 'gitleaks'] }));
  });

  it('adds a security requirement', () => {
    const onChange = mount(defaultExtensions());
    fireEvent.click(screen.getByRole('button', { name: '新增安全需求' }));
    expect(onChange).toHaveBeenCalledWith(expect.objectContaining({ requirements: [expect.objectContaining({ id: 'REQ-USER-1' })] }));
  });

  it('removes an existing security requirement', () => {
    const value = { ...defaultExtensions(), requirements: [{ id: 'REQ-USER-1', statement: '', threat_ids: [], source_kind: 'operator', source: 'x', standard_ids: [] }] } as RunExtensions;
    const onChange = mount(value);
    fireEvent.click(screen.getByRole('button', { name: '移除需求' }));
    expect(onChange).toHaveBeenCalledWith(expect.objectContaining({ requirements: [] }));
  });
});

describe('RetestControl', () => {
  const base = sample as unknown as Run;

  it('opens the modal and creates a retest with the chosen deployment', async () => {
    const run = { ...base, status: 'incomplete' } as Run;
    serve.mockResolvedValue({ ...run, id: 'retest-1' });
    const onCreated = vi.fn();
    render(<RetestControl run={run} onCreated={onCreated} />);
    fireEvent.click(screen.getByRole('button', { name: '建立修補複測' }));
    const create = screen.getByRole('button', { name: /建立複測/ }) as HTMLButtonElement;
    expect(create.disabled).toBe(true);
    fireEvent.change(screen.getByPlaceholderText(/staging-fixed-2/), { target: { value: 'staging-2' } });
    expect(create.disabled).toBe(false);
    fireEvent.click(create);
    await waitFor(() => expect(serve).toHaveBeenCalledWith(expect.stringContaining('/retest'), expect.objectContaining({ deployment_id: 'staging-2' })));
    await waitFor(() => expect(onCreated).toHaveBeenCalled());
  });

  it('renders nothing when the run has no findings', () => {
    const run = { ...base, status: 'incomplete', findings: [] } as Run;
    const { container } = render(<RetestControl run={run} />);
    expect(container.innerHTML).toBe('');
  });
});
