/** Pestañas Resumen y Alertas. Todo con textContent. */
import type { Level } from '../lib/alerts';
import type { Analysis } from '../lib/analyze';
import { formatDelay, formatLocal, formatUtc } from '../lib/dates';
import { byId, setValue } from './dom';
import { h, replace, statusTag, type StatusTone } from './render';
import { resultTag } from './render-auth';

const LEVEL_TONE: Record<Level, StatusTone> = { info: 'info', aviso: 'warn', alerta: 'fail' };
const LEVEL_LABEL: Record<Level, string> = { info: 'INFO', aviso: 'AVISO', alerta: 'ALERTA' };
const LEVEL_BORDER: Record<Level, string> = { info: 'border-cyan-400/50', aviso: 'border-amber-400/60', alerta: 'border-red-400/70' };

export function levelTag(level: Level): HTMLSpanElement {
	return statusTag(LEVEL_LABEL[level], LEVEL_TONE[level]);
}

export function renderSummary(analysis: Analysis): void {
	const { summary, auth, trace, verdict, alerts } = analysis;

	const tone: StatusTone = verdict.level === 'sin-indicios' ? 'pass' : verdict.level === 'revisar' ? 'warn' : 'fail';
	const tag = statusTag(verdict.label, tone);
	tag.classList.add('px-3', 'py-1.5', 'text-base');
	replace(byId('verdict-label'), tag);
	const text = byId('verdict-text');
	if (text) text.textContent = verdict.text;
	const counts = byId('verdict-counts');
	if (counts) {
		const n = (l: Level) => alerts.filter((a) => a.level === l).length;
		counts.textContent = `${n('alerta')} ALERTAS · ${n('aviso')} AVISOS · ${n('info')} INFO`;
	}

	for (const m of ['spf', 'dkim', 'dmarc', 'arc'] as const) replace(byId(`summary-${m}`), resultTag(auth[m].result));

	setValue('summary-hops', String(trace.hops.length));
	setValue('summary-delay', trace.totalDelayMs === null ? null : formatDelay(trace.totalDelayMs).replace(/^\+/, ''));
	setValue('summary-from', summary.fromRaw);
	setValue('summary-to', summary.to);
	setValue('summary-replyto', summary.replyToRaw);
	setValue('summary-returnpath', summary.returnPath);
	setValue('summary-subject', summary.subject);
	setValue('summary-date', summary.date ? formatLocal(summary.date) : summary.dateRaw);
	setValue('summary-date-utc', summary.date ? formatUtc(summary.date) : null);
	setValue('summary-messageid', summary.messageId);
}

export function renderAlerts(analysis: Analysis): void {
	const { alerts, vendor } = analysis;
	const count = byId('alerts-count');
	if (count) count.textContent = alerts.length ? `${alerts.length} ${alerts.length === 1 ? 'COMPROBACIÓN' : 'COMPROBACIONES'} CON RESULTADO` : 'SIN ALERTAS';

	const list = byId('alerts-list');
	if (!alerts.length) {
		replace(list, h('li', 'text-white/80', 'Ninguna comprobación ha saltado. Recuerda que es una ayuda: si el correo te pide algo inusual, confírmalo por otra vía.'));
	} else {
		replace(
			list,
			...alerts.map((a) => {
				const li = h('li', `rounded-xl border border-white/10 border-l-2 ${LEVEL_BORDER[a.level]} bg-black/20 p-4`);
				li.append(h('div', 'flex flex-wrap items-center gap-3', levelTag(a.level), h('h4', 'font-medium text-white', a.title)));
				li.append(h('p', 'mt-2 text-white/80', a.detail));
				if (a.evidence.length) {
					const ul = h('ul', 'mt-2 space-y-0.5 break-all font-mono text-xs text-white/60');
					for (const e of a.evidence) ul.append(h('li', null, e));
					li.append(ul);
				}
				return li;
			}),
		);
	}

	const body = byId('vendor-body');
	byId('vendor-empty')?.toggleAttribute('hidden', vendor.length > 0);
	byId('vendor-wrap')?.toggleAttribute('hidden', vendor.length === 0);
	replace(
		body,
		...vendor.map((v) => {
			const tr = h('tr');
			const th = h('th', null, v.field ?? v.header.replace(/^X-MS-Exchange-Organization-/, ''));
			th.setAttribute('scope', 'row');
			const level = h('td');
			level.append(levelTag(v.level));
			tr.append(th, h('td', 'max-w-[16rem] truncate', v.value), level, h('td', 'whitespace-normal font-sans min-w-[18rem]', v.meaning), h('td', 'text-white/60', `${v.vendor} · ${v.header}`));
			tr.cells[1].title = v.value;
			return tr;
		}),
	);
}
