/** Pestaña Autenticación. Todo con textContent. */
import type { AlignmentCheck } from '../lib/alignment';
import { ALIGNMENT_LABEL } from '../lib/labels';
import type { Analysis } from '../lib/analyze';
import type { MechanismStatus } from '../lib/auth';
import { byId } from './dom';
import { h, kv, replace, statusTag, toneForResult, type StatusTone } from './render';

const NAMES = { spf: 'SPF', dkim: 'DKIM', dmarc: 'DMARC', arc: 'ARC' } as const;

/** Etiqueta del resultado: «SIN DATOS» si no hay ninguno. */
export function resultTag(result: string): HTMLSpanElement {
	return result === 'absent' ? statusTag('Sin datos', 'muted') : statusTag(result, toneForResult(result));
}

function mechanismCard(m: MechanismStatus): HTMLElement {
	const card = h('section', 'rounded-2xl border border-white/10 bg-white/5 p-6');
	const head = h('div', 'flex flex-wrap items-center justify-between gap-3');
	head.append(h('h3', 'font-mono text-lg font-medium tracking-[0.06em]', NAMES[m.mechanism]), resultTag(m.result));
	card.append(head, h('p', 'mt-3 text-white/80', m.explanation));
	const dl = h('dl', 'kv');
	if (m.domain) kv(dl, 'Dominio', m.domain);
	if (m.policy) kv(dl, 'Política (p=)', m.policy.toUpperCase());
	if (m.source) kv(dl, 'Fuente', m.source);
	if (m.comment) kv(dl, 'Comentario', h('span', 'text-white/60', m.comment));
	if (dl.childElementCount) card.append(dl);
	return card;
}

function alignRow(label: string, domain: string | null, result: HTMLElement | string, check: AlignmentCheck | null): HTMLTableRowElement {
	const tr = h('tr');
	tr.append(h('th', null, label));
	tr.lastElementChild?.setAttribute('scope', 'row');
	tr.append(h('td', null, domain ?? '—'));
	const tdResult = h('td');
	tdResult.append(typeof result === 'string' ? document.createTextNode(result) : result);
	tr.append(tdResult);
	const tdAlign = h('td');
	if (check?.alignment) {
		const tone: StatusTone = check.alignment === 'none' ? 'fail' : 'pass';
		tdAlign.append(statusTag(ALIGNMENT_LABEL[check.alignment], tone));
	} else tdAlign.textContent = check ? '—' : '';
	tr.append(tdAlign);
	return tr;
}

export function renderAuth(analysis: Analysis): void {
	const { auth, alignment, parsed } = analysis;

	// Qué Authentication-Results se usa y por qué.
	const source = byId('auth-source');
	if (source) {
		const parts: (string | HTMLElement)[] = [];
		if (auth.trusted) {
			const header = parsed.headers[auth.trusted.headerIndex];
			parts.push(
				'Usamos el ',
				h('span', 'font-mono', 'Authentication-Results'),
				` de más arriba (línea ${header?.line ?? '?'}${auth.trusted.authservId ? `, escrito por ` : ''}`,
			);
			if (auth.trusted.authservId) parts.push(h('span', 'font-mono', auth.trusted.authservId));
			parts.push('). Solo es fiable el que añadió el servidor del destinatario, que normalmente es el de más arriba.');
			if (auth.headers.length > 1) {
				parts.push(
					h('strong', 'font-medium text-amber-400', ` Hay ${auth.headers.length} cabeceras Authentication-Results: las de más abajo las pudo escribir cualquiera, incluido quien envió el correo. No te fíes de ellas.`),
				);
			}
		} else {
			parts.push('No hay ninguna cabecera ', h('span', 'font-mono', 'Authentication-Results'), '. Mostramos lo que se puede deducir de ', h('span', 'font-mono', 'Received-SPF'), ', ', h('span', 'font-mono', 'DKIM-Signature'), ' y ', h('span', 'font-mono', 'ARC-Seal'), ', si aparecen.');
		}
		replace(source, ...parts);
	}

	replace(byId('auth-mechanisms'), mechanismCard(auth.spf), mechanismCard(auth.dkim), mechanismCard(auth.dmarc), mechanismCard(auth.arc));

	// Alineación
	replace(
		byId('align-body'),
		alignRow('From (remitente)', alignment.fromDomain, '—', null),
		alignRow('SPF (smtp.mailfrom)', alignment.spf.domain, resultTag(auth.spf.result), alignment.spf),
		alignRow('DKIM (d=)', alignment.dkim.domain, resultTag(auth.dkim.result), alignment.dkim),
	);
	const verdict = byId('align-verdict');
	if (verdict) {
		if (!alignment.fromDomain) verdict.textContent = 'No hay dirección en el From: no se puede comprobar la alineación.';
		else if (alignment.wouldPass) verdict.textContent = 'Al menos uno de los dos pasa y está alineado con el remitente: cumple lo que pide DMARC.';
		else verdict.textContent = 'Ni SPF ni DKIM pasan alineados con el remitente: con una política DMARC estricta, este correo se rechazaría o iría a cuarentena.';
	}

	// Detalle: todas las firmas, sellos, otros resultados y cabeceras no fiables.
	const detail = h('div', 'space-y-6');
	if (auth.dkimResults.length > 1) {
		const ul = h('ul', 'mt-2 space-y-2');
		for (const d of auth.dkimResults) ul.append(h('li', 'flex flex-wrap items-center gap-2', resultTag(d.result), h('span', 'font-mono text-sm', d.domain ?? '—')));
		detail.append(h('div', null, h('h4', 'signal', 'Resultados DKIM'), ul));
	}
	if (auth.dkimSignatures.length) {
		const ul = h('ul', 'mt-2 space-y-1 font-mono text-sm text-white/80');
		for (const s of auth.dkimSignatures) ul.append(h('li', null, `d=${s.domain ?? '—'} · s=${s.selector ?? '—'} · a=${s.algorithm ?? '—'}`));
		detail.append(h('div', null, h('h4', 'signal', 'Firmas DKIM-Signature'), ul));
	}
	if (auth.arcSeals.length) {
		const ul = h('ul', 'mt-2 space-y-1 font-mono text-sm text-white/80');
		for (const s of auth.arcSeals) ul.append(h('li', null, `i=${s.instance ?? '?'} · cv=${s.cv ?? '—'} · d=${s.domain ?? '—'}`));
		detail.append(h('div', null, h('h4', 'signal', 'Sellos ARC-Seal'), ul));
	}
	if (auth.others.length) {
		const ul = h('ul', 'mt-2 space-y-2');
		for (const o of auth.others) {
			const extra = [o.reason ? `reason=${o.reason}` : '', o.comment ?? ''].filter(Boolean).join(' · ');
			ul.append(h('li', 'flex flex-wrap items-center gap-2', h('span', 'font-mono text-sm', o.method), statusTag(o.result, toneForResult(o.result)), extra ? h('span', 'font-mono text-xs text-white/60', extra) : null));
		}
		detail.append(h('div', null, h('h4', 'signal', 'Otros resultados'), ul));
	}
	if (auth.trusted) {
		detail.append(h('div', null, h('h4', 'signal', 'Authentication-Results usado'), h('pre', 'raw-block', auth.trusted.raw)));
	}
	for (const other of auth.headers.slice(1)) {
		const line = parsed.headers[other.headerIndex]?.line ?? '?';
		detail.append(
			h('div', null, h('h4', 'flex flex-wrap items-center gap-2', h('span', 'signal', `Authentication-Results · línea ${line}`), statusTag('No fiable', 'warn')), h('pre', 'raw-block', other.raw)),
		);
	}
	for (const arc of auth.arcHeaders) {
		detail.append(h('div', null, h('h4', 'signal', `ARC-Authentication-Results i=${arc.arcInstance ?? '?'}`), h('pre', 'raw-block', arc.raw)));
	}
	if (!detail.childElementCount) detail.append(h('p', 'text-white/60', 'No hay más datos de autenticación.'));
	replace(byId('auth-detail'), detail);
}
