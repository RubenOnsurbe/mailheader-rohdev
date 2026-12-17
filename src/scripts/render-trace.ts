/** Pestaña Recorrido: la traza HUD (una lista ordenada, legible también con lector de pantalla). */
import type { Analysis } from '../lib/analyze';
import { formatDelay, formatLocal, formatUtc } from '../lib/dates';
import { BIG_DELAY_MS, type HopWarning, type TraceHop } from '../lib/received';
import { byId } from './dom';
import { h, kv, replace } from './render';

const WARNING_TEXT: Record<HopWarning, string> = {
	unencrypted: 'Salto sin cifrar: el protocolo no indica TLS, así que el mensaje pudo viajar en claro.',
	disordered: 'Fecha anterior a la del salto previo: los relojes de los servidores no coinciden o la cabecera es falsa.',
	future: 'Fecha en el futuro respecto a tu reloj.',
	bigDelay: `Retraso de más de ${BIG_DELAY_MS / 60_000} minutos respecto al salto anterior.`,
	unparsed: 'No hemos podido interpretar este salto: lo mostramos en bruto.',
	noDate: 'Sin fecha reconocible: no se puede calcular el retraso.',
};

const pad2 = (n: number) => String(n).padStart(2, '0');

function hopItem(hop: TraceHop, total: number): HTMLLIElement {
	const warn = hop.warnings.filter((w) => w !== 'noDate' || hop.ok);
	const li = h('li', `trace-hop${warn.length ? ' has-warning' : ''}`);
	li.append(h('span', 'trace-node'));
	li.firstElementChild?.setAttribute('aria-hidden', 'true');

	const head = h('div', 'flex flex-wrap items-center gap-2');
	head.append(h('span', 'signal mr-1', `SALTO ${pad2(hop.step)} / ${pad2(total)}`));
	if (hop.delayMs !== null) {
		const isWarn = hop.warnings.includes('bigDelay') || hop.warnings.includes('disordered');
		const tag = h('span', `delay-tag${isWarn ? ' is-warn' : ''}`, formatDelay(hop.delayMs));
		tag.title = 'Retraso respecto al salto anterior';
		head.append(tag);
	} else if (hop.step === 1) {
		head.append(h('span', 'delay-tag', 'ORIGEN'));
	}
	if (hop.protocol) head.append(h('span', 'chip', hop.protocol));
	if (hop.tls) head.append(h('span', 'chip', hop.tls));
	if (hop.encrypted === false && hop.warnings.includes('unencrypted')) head.append(h('span', 'status-tag status-warn', 'SIN CIFRAR'));
	li.append(head);

	if (hop.ok) {
		const dl = h('dl', 'kv');
		const from = [hop.from ?? '—'];
		if (hop.fromRdns && hop.fromRdns !== hop.from?.toLowerCase()) from.push(` · rDNS ${hop.fromRdns}`);
		kv(dl, 'Envía (from)', from.join(''));
		if (hop.ip) {
			kv(dl, 'IP', [hop.ip.address, ' ', h('span', 'chip ml-1 align-middle', hop.ip.kindName)]);
		}
		kv(dl, 'Recibe (by)', hop.by);
		if (hop.date) {
			const zone = hop.dateHasZone ? '' : ' (sin zona horaria: se asume UTC)';
			kv(dl, 'Fecha', [formatLocal(hop.date), h('br'), h('span', 'text-white/60', formatUtc(hop.date) + zone)]);
		} else {
			kv(dl, 'Fecha', hop.dateRaw ?? '—');
		}
		if (hop.id) kv(dl, 'ID', hop.id);
		if (hop.for) kv(dl, 'Para (for)', hop.for);
		li.append(dl);
	}

	if (warn.length) {
		const ul = h('ul', 'mt-3 space-y-1 text-sm text-amber-400');
		for (const w of warn) ul.append(h('li', null, '▲ ' + WARNING_TEXT[w]));
		li.append(ul);
	}
	if (!hop.ok) li.append(h('pre', 'raw-block', hop.raw));
	return li;
}

export function renderTrace(analysis: Analysis): void {
	const { trace } = analysis;
	const total = trace.hops.length;
	const stats = byId('trace-stats');
	if (stats) {
		const parts = [`${total} ${total === 1 ? 'SALTO' : 'SALTOS'}`];
		if (trace.totalDelayMs !== null) parts.push(`TOTAL ${formatDelay(trace.totalDelayMs)}`);
		stats.textContent = parts.join(' · ');
	}
	const list = byId('trace-list');
	if (!total) {
		replace(list);
		byId('trace-empty-hops')?.removeAttribute('hidden');
		return;
	}
	byId('trace-empty-hops')?.setAttribute('hidden', '');
	replace(list, ...trace.hops.map((hop) => hopItem(hop, total)));
}
