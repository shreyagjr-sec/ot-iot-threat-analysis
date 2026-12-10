'use strict';
let rows = [];
const byId = id => document.getElementById(id);
function element(tag, text, className) {
  const node = document.createElement(tag);
  node.textContent = text;
  if (className) node.className = className;
  return node;
}
function renderFindings() {
  const target = byId('findings');
  target.replaceChildren();
  const selected = byId('verdict').value;
  const shown = rows.filter(row => selected === 'all' || row.finding.verdict === selected);
  if (!shown.length) target.append(element('p', 'No saved findings match this view. Run an ingestion check or choose another filter.'));
  for (const row of shown) {
    const card = element('article', '', 'finding');
    card.append(element('h2', row.finding.verdict.replaceAll('_', ' ')));
    card.append(element('p', row.explanation));
    card.append(element('p', `Event: ${row.event_id}`, 'metadata'));
    card.append(element('p', `Evidence: ${row.evidence_kind} · Response: ${row.response_status}`, 'metadata'));
    const detail = element('details', '');
    detail.append(element('summary', 'Recorded evidence and policy hash'));
    detail.append(element('pre', JSON.stringify(row, null, 2)));
    card.append(detail);
    target.append(card);
  }
}
async function refresh() {
  byId('refresh').disabled = true;
  byId('status').textContent = 'Loading saved findings…';
  try {
    const responses = await Promise.all(['/summary', '/dashboard/findings?limit=100'].map(path => fetch(path, {cache: 'no-store'})));
    if (responses.some(response => !response.ok)) throw new Error('Request failed');
    const [summary, findings] = await Promise.all(responses.map(response => response.json()));
    rows = findings.items;
    byId('summary').replaceChildren();
    for (const [label, value] of [['Saved findings', summary.total], ['Policy violations', summary.verdicts.policy_violation || 0], ['Unassessed', summary.verdicts.unassessed || 0], ['No observed reply', summary.responses.not_observed || 0]]) {
      const card = element('div', '', 'count');
      card.append(element('strong', String(value)), element('span', label));
      byId('summary').append(card);
    }
    renderFindings();
    byId('status').textContent = `Updated ${new Date().toLocaleTimeString()}. Displaying ${rows.length} latest findings. Summary and page are separate reads and may differ during ingestion.`;
  } catch (error) {
    rows = [];
    byId('summary').replaceChildren();
    byId('findings').replaceChildren();
    byId('status').textContent = 'Could not load findings. Check that the local API is running, then refresh.';
  } finally {
    byId('refresh').disabled = false;
  }
}
byId('refresh').addEventListener('click', refresh);
byId('verdict').addEventListener('change', renderFindings);
refresh();
