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
  fireEvent.change(screen.getByRole('combobox', {name: 'Disposition'}), {target:{value:'in_triage'}});
  expect(screen.getByText('37 / 40')).toBeTruthy();
  fireEvent.change(screen.getByRole('searchbox'), {target:{value:'xz'}});
  expect(screen.getByText('0 / 40')).toBeTruthy();
  const input=screen.getByLabelText(/Load governance/);
  fireEvent.change(input, {target:{files:[new File(['{}'], 'invalid.json')]}});
  expect(await screen.findByRole('alert')).toBeTruthy();
  fireEvent.change(input, {target:{files:[new File([JSON.stringify(baseline)], 'governance.json')]}});
  fireEvent.click(await screen.findByText('Restore baseline'));
  expect(screen.getByText('40 / 40')).toBeTruthy();
});

it('rejects duplicate identities, malformed dates, unsupported states and targets', () => {
 const item=baseline.items[0];
 for(const change of [{review_due:'2027-02-31'},{owner:'other'},{targets:{'zap/amd64':'clean'}},{targets:{'unknown/amd64':'resolved'}}]){
  expect(()=>readGovernance(JSON.stringify({...baseline,items:[{...item,...change}]}))).toThrow();
 }
 expect(()=>readGovernance(JSON.stringify({...baseline,items:[item,item]}))).toThrow();
});
