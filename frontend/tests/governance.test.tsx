import { fireEvent, render, screen } from '@testing-library/react';
import { afterEach, expect, it } from 'vitest';
import { Governance, readGovernance } from '../src/governance';
import baseline from '../src/governance-baseline.json';
import { setLang } from '../src/i18n';

afterEach(() => setLang('zh-Hant'));

it('shows a bilingual, filterable baseline and keeps it on a malformed file', async () => {
  setLang('en');
  render(<Governance />);
  expect(screen.getByText('40 / 40')).toBeTruthy();
  expect(document.body.textContent).not.toContain('38 → 37');
  fireEvent.change(screen.getByRole('combobox', {name: 'Disposition'}), {target:{value:'in_triage'}});
  expect(screen.getByRole('status').textContent).toBe('37 / 40');
  fireEvent.change(screen.getByRole('searchbox'), {target:{value:'xz'}});
  expect(screen.getByRole('status').textContent).toBe('0 / 40');
  const input=screen.getByLabelText(/Load governance/);
  fireEvent.change(input, {target:{files:[new File(['{}'], 'invalid.json')]}});
  expect(await screen.findByRole('alert')).toBeTruthy();
  fireEvent.change(input, {target:{files:[new File([JSON.stringify(baseline)], 'governance.json')]}});
  fireEvent.click(await screen.findByText('Restore baseline'));
  expect(screen.getByText('40 / 40')).toBeTruthy();
});

it('accepts CRITICAL and HIGH severities in imported governance reports', async () => {
  setLang('en');
  const item = baseline.items[0];
  const highReport = {
    ...baseline,
    items: [
      { ...item, advisory: 'CVE-2099-0001', severity: 'CRITICAL' },
      { ...item, advisory: 'CVE-2099-0002', severity: 'HIGH' },
    ],
  };
  expect(readGovernance(JSON.stringify(highReport)).items).toHaveLength(2);
  render(<Governance />);
  const input = screen.getByLabelText(/Load governance/);
  fireEvent.change(input, { target: { files: [new File([JSON.stringify(highReport)], 'high.json')] } });
  expect((await screen.findByText('CVE-2099-0001', { exact: false }))).toBeTruthy();
  expect(screen.getByRole('status').textContent).toBe('2 / 2');
  expect(screen.getAllByText('Critical').length).toBeGreaterThan(0);
  expect(screen.getAllByText('High').length).toBeGreaterThan(0);
});

it('rejects duplicate identities, malformed dates, unsupported states and targets', () => {
 const item=baseline.items[0];
 for(const change of [{review_due:'2027-02-31'},{owner:'other'},{targets:{'zap/amd64':'clean'}},{targets:{'unknown/amd64':'resolved'}}]){
  expect(()=>readGovernance(JSON.stringify({...baseline,items:[{...item,...change}]}))).toThrow();
 }
 expect(()=>readGovernance(JSON.stringify({...baseline,items:[item,item]}))).toThrow();
});
