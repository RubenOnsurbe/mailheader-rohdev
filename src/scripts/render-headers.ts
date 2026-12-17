/** Pestaña Todas las cabeceras: tabla filtrable y vista en bruto. Todo con textContent. */
import type { Analysis } from '../lib/analyze';
import type { Header } from '../lib/parse';
import { byId, debounce } from './dom';
import { h, replace } from './render';

let rows: { header: Header; tr: HTMLTableRowElement; haystack: string }[] = [];

function row(header: Header): HTMLTableRowElement {
	const tr = h('tr');
	tr.append(h('td', 'text-white/60', String(header.index + 1)));
	const th = h('th', 'font-mono align-top', header.name);
	th.setAttribute('scope', 'row');
	tr.append(th);
	const td = h('td', 'whitespace-normal break-all align-top min-w-[20rem]');
	td.append(h('span', null, header.decoded || '—'));
	if (header.wasEncoded) {
		td.append(h('span', 'mt-1 block text-xs text-white/60', `Original: ${header.value}`));
	}
	tr.append(td);
	return tr;
}

function applyFilter(): void {
	const q = (byId<HTMLInputElement>('headers-filter')?.value ?? '').trim().toLowerCase();
	let shown = 0;
	for (const r of rows) {
		const visible = !q || r.haystack.includes(q);
		r.tr.hidden = !visible;
		if (visible) shown++;
	}
	const count = byId('headers-count');
	if (count) count.textContent = q ? `MOSTRANDO ${shown} DE ${rows.length} CABECERAS` : `${rows.length} CABECERAS`;
}

export function renderHeaders(analysis: Analysis): void {
	const { parsed } = analysis;
	rows = parsed.headers.map((header) => ({ header, tr: row(header), haystack: `${header.name}\n${header.decoded}\n${header.value}`.toLowerCase() }));
	replace(byId('headers-body'), ...rows.map((r) => r.tr));
	const raw = byId('headers-raw');
	if (raw) raw.textContent = parsed.headerText;
	document.querySelectorAll<HTMLButtonElement>('button[data-copy="headers-raw"]').forEach((b) => (b.disabled = !parsed.headerText));

	const malformed = byId('headers-malformed');
	if (malformed) malformed.hidden = parsed.malformed.length === 0;
	replace(
		byId('headers-malformed-list'),
		...parsed.malformed.map((m) =>
			h(
				'li',
				'rounded-lg border border-amber-400/40 bg-amber-400/10 p-3',
				h('p', 'text-sm text-white/80', `Línea ${m.line}: ${m.reason}`),
				h('pre', 'mt-1 whitespace-pre-wrap break-all font-mono text-xs text-white', m.text),
			),
		),
	);
	applyFilter();
}

byId('headers-filter')?.addEventListener('input', debounce(applyFilter, 120));

byId('headers-raw-toggle')?.addEventListener('click', (event) => {
	const button = event.currentTarget as HTMLButtonElement;
	const raw = button.getAttribute('aria-pressed') !== 'true';
	button.setAttribute('aria-pressed', String(raw));
	byId('headers-raw')?.toggleAttribute('hidden', !raw);
	byId('headers-table-wrap')?.toggleAttribute('hidden', raw);
});

document.addEventListener('mail:reset', () => {
	rows = [];
	replace(byId('headers-body'));
	const filter = byId<HTMLInputElement>('headers-filter');
	if (filter) filter.value = '';
	const raw = byId('headers-raw');
	if (raw) raw.textContent = '';
});
