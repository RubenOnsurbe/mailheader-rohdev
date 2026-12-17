/**
 * Alertas de phishing y suplantación, y veredicto general.
 *
 * Cada comprobación tiene su nivel (INFO, AVISO, ALERTA) y una explicación.
 * Los dominios de las alertas se muestran «desactivados» (example[.]com).
 * El veredicto es una ayuda: nunca afirma que un correo sea seguro.
 */
import { BRANDS, FREE_MAIL_DOMAINS, type Brand } from '../data/brands';
import { orgDomain, sameOrg, type DmarcAlignment } from './alignment';
import { explain, type AuthSummary, type MechanismStatus } from './auth';
import { formatDelay } from './dates';
import { domainOf, type Mailbox } from './parse';
import type { Trace } from './received';
import type { Level, VendorIndicator } from './vendors/types';

export type { Level };

export interface Alert {
	id: string;
	level: Level;
	title: string;
	detail: string;
	/** Datos concretos (dominios ya desactivados, valores…), para mostrar en monoespaciada. */
	evidence: string[];
}

/** «example.com» → «example[.]com»: que no se pueda pulsar ni copiar como enlace sin querer. */
export const defang = (domain: string | null | undefined) => (domain ? domain.replace(/\./g, '[.]') : '—');

/** Desactiva los dominios dentro de un texto libre (direcciones, nombres visibles…). */
export const defangText = (text: string | null | undefined) =>
	text ? text.replace(/([A-Za-z0-9-]{1,63})\.(?=[A-Za-z0-9-]{1,63}(?:[^A-Za-z0-9-]|$))/g, '$1[.]') : '—';

/** Explicación del mecanismo con el dominio desactivado. */
const explainSafe = (m: MechanismStatus) => explain(m.mechanism, m.result, m.domain ? defang(m.domain) : null);

// ---------- Homógrafos y dominios parecidos ----------

/** Decodifica una etiqueta punycode (RFC 3492). null si no es válida. */
export function punycodeDecode(label: string): string | null {
	if (!/^xn--/i.test(label)) return label;
	const input = label.slice(4).toLowerCase();
	const base = 36, tMin = 1, tMax = 26, skew = 38, damp = 700;
	let n = 128, i = 0, bias = 72;
	const basicEnd = input.lastIndexOf('-');
	const output: number[] = [];
	for (let j = 0; j < Math.max(basicEnd, 0); j++) output.push(input.charCodeAt(j));
	const digit = (c: number) => (c >= 48 && c <= 57 ? c - 22 : c >= 97 && c <= 122 ? c - 97 : base);
	const adapt = (delta: number, numPoints: number, first: boolean) => {
		delta = first ? Math.floor(delta / damp) : delta >> 1;
		delta += Math.floor(delta / numPoints);
		let k = 0;
		while (delta > ((base - tMin) * tMax) >> 1) {
			delta = Math.floor(delta / (base - tMin));
			k += base;
		}
		return k + Math.floor(((base - tMin + 1) * delta) / (delta + skew));
	};
	for (let pos = basicEnd > 0 ? basicEnd + 1 : 0; pos < input.length; ) {
		const oldi = i;
		let w = 1;
		for (let k = base; ; k += base) {
			if (pos >= input.length) return null;
			const d = digit(input.charCodeAt(pos++));
			if (d >= base) return null;
			i += d * w;
			const t = k <= bias ? tMin : k >= bias + tMax ? tMax : k - bias;
			if (d < t) break;
			w *= base - t;
			if (w > 1e9) return null;
		}
		bias = adapt(i - oldi, output.length + 1, oldi === 0);
		n += Math.floor(i / (output.length + 1));
		i %= output.length + 1;
		if (n > 0x10ffff) return null;
		output.splice(i, 0, n);
		i++;
	}
	return String.fromCodePoint(...output);
}

/** Dominio con las etiquetas punycode decodificadas (para mostrar cómo se ve). */
export const toUnicode = (domain: string) => domain.split('.').map((l) => punycodeDecode(l) ?? l).join('.');

type Script = 'latino' | 'cirílico' | 'griego';

function scriptOf(ch: string): Script | null {
	const c = ch.codePointAt(0) ?? 0;
	if ((c >= 0x61 && c <= 0x7a) || (c >= 0x41 && c <= 0x5a) || (c >= 0xc0 && c <= 0x24f)) return 'latino';
	if (c >= 0x400 && c <= 0x52f) return 'cirílico';
	if (c >= 0x370 && c <= 0x3ff) return 'griego';
	return null;
}

/** Alfabetos mezclados dentro de una misma etiqueta (раypal con «р» y «а» cirílicas). */
export function mixedScripts(domain: string): Script[] | null {
	for (const label of toUnicode(domain).split('.')) {
		const scripts = new Set<Script>();
		for (const ch of label) {
			const s = scriptOf(ch);
			if (s) scripts.add(s);
		}
		if (scripts.size > 1) return [...scripts];
	}
	return null;
}

const hasPunycode = (domain: string) => domain.split('.').some((l) => /^xn--/i.test(l));

/** Distancia de edición, con tope para no gastar tiempo en cadenas largas. */
export function editDistance(a: string, b: string, max = 3): number {
	if (Math.abs(a.length - b.length) > max) return max + 1;
	if (a.length > 64 || b.length > 64) return max + 1;
	let prev = Array.from({ length: b.length + 1 }, (_, j) => j);
	for (let i = 1; i <= a.length; i++) {
		const cur = [i];
		let rowMin = i;
		for (let j = 1; j <= b.length; j++) {
			cur[j] = Math.min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (a[i - 1] === b[j - 1] ? 0 : 1));
			rowMin = Math.min(rowMin, cur[j]);
		}
		if (rowMin > max) return max + 1;
		prev = cur;
	}
	return prev[b.length];
}

/** Sustituciones típicas para imitar letras: 0→o, 1→l, rn→m… */
const normalizeLookalike = (s: string) =>
	s
		.toLowerCase()
		.replace(/rn/g, 'm')
		.replace(/vv/g, 'w')
		.replace(/[0]/g, 'o')
		.replace(/[1|!]/g, 'l')
		.replace(/3/g, 'e')
		.replace(/4/g, 'a')
		.replace(/5/g, 's')
		.replace(/7/g, 't')
		.replace(/8/g, 'b');

/** Palabras habituales en dominios legítimos que se parecen a una marca. */
const COMMON_WORDS = new Set(['correo', 'correu', 'email', 'emails', 'mailer', 'goggle', 'goggles']);

const isOfficial = (domain: string, brand: Brand) => brand.domains.some((d) => domain === d || domain.endsWith('.' + d));

export interface BrandHit {
	brand: Brand;
	token: string;
	/** exact: usa la marca tal cual; lookalike: la imita (micros0ft, paypai). */
	kind: 'exact' | 'lookalike';
}

/** Busca marcas suplantadas en las etiquetas de un dominio que no es de la marca. */
export function brandInDomain(domain: string): BrandHit | null {
	const d = domain.toLowerCase();
	const labels = toUnicode(d).split('.');
	labels.pop(); // el TLD no cuenta
	const tokens = labels.flatMap((l) => l.split(/[-_]/)).filter((t) => t.length >= 3);
	for (const brand of BRANDS) {
		if (isOfficial(d, brand)) continue;
		for (const token of tokens) {
			const norm = normalizeLookalike(token);
			for (const kw of brand.keywords) {
				if (token === kw) return { brand, token, kind: 'exact' };
				if (norm === kw) return { brand, token, kind: 'lookalike' };
				// Parecidos por distancia de edición solo con palabras largas, para no confundir «correo» con «correos».
				const max = kw.length >= 9 ? 2 : kw.length >= 6 ? 1 : 0;
				if (max && norm.length >= 5 && !COMMON_WORDS.has(norm) && editDistance(norm, kw, max) <= max) return { brand, token, kind: 'lookalike' };
			}
		}
	}
	return null;
}

/** Marca mencionada como palabra en un nombre visible. */
export function brandInText(text: string): Brand | null {
	const t = text.toLowerCase().normalize('NFD').replace(/[̀-ͯ]/g, '');
	for (const brand of BRANDS) {
		const names = [brand.name.toLowerCase(), ...brand.keywords];
		if (names.some((n) => n.length >= 3 && new RegExp(`(^|[^a-z0-9])${n}([^a-z0-9]|$)`).test(t))) return brand;
	}
	return null;
}

// ---------- Comprobaciones ----------

export interface AlertContext {
	from: Mailbox;
	replyTo: Mailbox | null;
	returnPath: string | null;
	messageId: string | null;
	messageIdDomain: string | null;
	date: Date | null;
	hasDateHeader: boolean;
	trace: Trace;
	auth: AuthSummary;
	alignment: DmarcAlignment;
	vendor: VendorIndicator[];
}

const DAY = 24 * 3_600_000;
const ADDRESS_IN_TEXT = /[^\s<>"(),;:@]{1,64}@([A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,63})/;

export function buildAlerts(ctx: AlertContext): Alert[] {
	const alerts: Alert[] = [];
	const add = (a: Alert) => alerts.push(a);
	const from = ctx.from.domain;
	const dmarcPass = ctx.auth.dmarc.result === 'pass';

	// Remitente
	if (!ctx.from.address) {
		add({ id: 'from-missing', level: 'alerta', title: 'Sin dirección de remitente', detail: 'El From no tiene una dirección de correo reconocible. Ningún servidor legítimo envía correos así.', evidence: [] });
	}

	// Nombre visible que suplanta otra dirección o una marca.
	const display = ctx.from.display ?? '';
	if (display && from) {
		const inner = ADDRESS_IN_TEXT.exec(display);
		const innerDomain = inner ? domainOf(inner[1]) : null;
		if (innerDomain && !sameOrg(innerDomain, from)) {
			add({
				id: 'display-spoof',
				level: 'alerta',
				title: 'El nombre visible suplanta otra dirección',
				detail: `El nombre que ves contiene una dirección de ${defang(innerDomain)}, pero el correo viene de ${defang(from)}. Es un truco habitual: muchos programas solo enseñan el nombre.`,
				evidence: [`Nombre visible: ${defangText(display)}`, `Dirección real: ${defangText(ctx.from.address)}`],
			});
		} else {
			const brand = brandInText(display);
			if (brand && !isOfficial(from, brand)) {
				add({
					id: 'display-brand',
					level: 'aviso',
					title: `El nombre visible menciona a ${brand.name}`,
					detail: `El nombre dice «${defangText(display)}», pero el dominio ${defang(from)} no es de ${brand.name}. Puede ser un proveedor que trabaja para ellos o una suplantación.`,
					evidence: [`Dominio del remitente: ${defang(from)}`],
				});
			}
		}
	}

	// Dominios parecidos y homógrafos (From, Reply-To, Return-Path).
	const checked = new Set<string>();
	const domains: [string, string | null][] = [
		['From', from],
		['Reply-To', ctx.replyTo?.domain ?? null],
		['Return-Path', domainOf(ctx.returnPath)],
	];
	for (const [label, d] of domains) {
		if (!d || checked.has(d)) continue;
		checked.add(d);
		if (hasPunycode(d)) {
			add({
				id: `punycode-${label}`,
				level: 'alerta',
				title: `Dominio con caracteres internacionales en ${label}`,
				detail: `El dominio ${defang(d)} está en punycode (xn--). Se ve como ${defang(toUnicode(d))}, que puede imitar a otro dominio con letras de otro alfabeto.`,
				evidence: [`${label}: ${defang(d)}`, `Se ve como: ${defang(toUnicode(d))}`],
			});
		}
		const mixed = mixedScripts(d);
		if (mixed) {
			add({
				id: `mixed-${label}`,
				level: 'alerta',
				title: `Alfabetos mezclados en ${label}`,
				detail: `El dominio ${defang(toUnicode(d))} mezcla letras de los alfabetos ${mixed.join(' y ')}. Es la técnica de los dominios homógrafos.`,
				evidence: [`${label}: ${defang(d)}`],
			});
		}
		const hit = brandInDomain(d);
		if (hit) {
			add({
				id: `brand-${label}`,
				level: hit.kind === 'lookalike' ? 'alerta' : 'aviso',
				title: hit.kind === 'lookalike' ? `Dominio parecido a ${hit.brand.name} en ${label}` : `Dominio que usa la marca ${hit.brand.name} en ${label}`,
				detail:
					hit.kind === 'lookalike'
						? `«${hit.token}» imita a ${hit.brand.name}, pero ${defang(d)} no es uno de sus dominios.`
						: `${defang(d)} contiene «${hit.token}», pero no es uno de los dominios de ${hit.brand.name}.`,
				evidence: [`${label}: ${defang(d)}`, `Dominios oficiales: ${hit.brand.domains.slice(0, 3).map(defang).join(', ')}`],
			});
		}
	}

	// Return-Path distinto.
	const rp = domainOf(ctx.returnPath);
	if (from && rp && !sameOrg(from, rp)) {
		add({
			id: 'returnpath-mismatch',
			level: dmarcPass ? 'info' : 'aviso',
			title: 'Return-Path de otro dominio',
			detail: `Los rebotes van a ${defang(rp)}, no a ${defang(from)}. Es normal en boletines y servicios de envío, pero también en suplantaciones.`,
			evidence: [`From: ${defang(from)}`, `Return-Path: ${defang(rp)}`],
		});
	}

	// Reply-To distinto o a un correo gratuito.
	const rt = ctx.replyTo?.domain ?? null;
	if (from && rt && !sameOrg(from, rt)) {
		const free = FREE_MAIL_DOMAINS.has(orgDomain(rt) ?? rt) && !FREE_MAIL_DOMAINS.has(orgDomain(from) ?? from);
		add({
			id: free ? 'replyto-freemail' : 'replyto-mismatch',
			level: free ? 'alerta' : 'aviso',
			title: free ? 'Las respuestas van a un correo gratuito' : 'Las respuestas van a otro dominio',
			detail: free
				? `El correo dice venir de ${defang(from)}, pero si respondes, la respuesta va a una cuenta de ${defang(rt)}. Las empresas no hacen eso; los estafadores, sí.`
				: `Si respondes, la respuesta va a ${defang(rt)}, no a ${defang(from)}. Comprueba que tenga sentido.`,
			evidence: [`Reply-To: ${defangText(ctx.replyTo?.address)}`],
		});
	}

	// DKIM firmado por otro dominio.
	const passingDkim = ctx.auth.dkimResults.filter((d) => d.result === 'pass' && d.domain);
	if (from && passingDkim.length && !passingDkim.some((d) => sameOrg(from, d.domain))) {
		add({
			id: 'dkim-mismatch',
			level: dmarcPass ? 'info' : 'aviso',
			title: 'Firmado por otro dominio',
			detail: `La firma DKIM válida es de ${passingDkim.map((d) => defang(d.domain)).join(', ')}, no de ${defang(from)}. Es habitual con servicios de envío, pero no prueba que el remitente sea quien dice.`,
			evidence: passingDkim.map((d) => `DKIM d=${defang(d.domain)}`),
		});
	}

	// Autenticación.
	const { spf, dkim, dmarc } = ctx.auth;
	if (!ctx.auth.trusted && !ctx.auth.receivedSpf) {
		add({ id: 'auth-missing', level: 'aviso', title: 'Sin resultados de autenticación', detail: 'No hay Authentication-Results ni Received-SPF: no sabemos si SPF, DKIM o DMARC se comprobaron. Puede que las cabeceras estén incompletas.', evidence: [] });
	}
	if (spf.result === 'fail' || spf.result === 'permerror') {
		add({ id: 'spf-fail', level: spf.result === 'fail' ? 'alerta' : 'aviso', title: `SPF: ${spf.result.toUpperCase()}`, detail: explainSafe(spf), evidence: spf.domain ? [`Dominio: ${defang(spf.domain)}`] : [] });
	} else if (spf.result === 'softfail') {
		add({ id: 'spf-softfail', level: 'aviso', title: 'SPF: SOFTFAIL', detail: explainSafe(spf), evidence: spf.domain ? [`Dominio: ${defang(spf.domain)}`] : [] });
	} else if (ctx.auth.trusted && (spf.result === 'absent' || spf.result === 'none')) {
		add({ id: 'spf-none', level: dmarcPass ? 'info' : 'aviso', title: 'Sin SPF', detail: explainSafe(spf), evidence: [] });
	}
	if (dkim.result === 'fail' || dkim.result === 'permerror') {
		add({ id: 'dkim-fail', level: 'aviso', title: `DKIM: ${dkim.result.toUpperCase()}`, detail: explainSafe(dkim), evidence: dkim.domain ? [`Dominio: ${defang(dkim.domain)}`] : [] });
	} else if (ctx.auth.trusted && (dkim.result === 'none' || dkim.result === 'absent')) {
		add({ id: 'dkim-none', level: dmarcPass ? 'info' : 'aviso', title: 'Sin firma DKIM', detail: 'El mensaje no lleva firma DKIM, así que no se puede comprobar que no se haya modificado ni quién lo firmó.', evidence: [] });
	}
	if (dmarc.result === 'fail') {
		const policy = dmarc.policy ? ` La política publicada es p=${dmarc.policy.toUpperCase()}.` : '';
		add({ id: 'dmarc-fail', level: 'alerta', title: 'DMARC: FAIL', detail: explainSafe(dmarc) + policy, evidence: dmarc.domain ? [`Dominio: ${defang(dmarc.domain)}`] : [] });
	} else if (ctx.auth.trusted && dmarc.result === 'absent') {
		add({ id: 'dmarc-missing', level: 'aviso', title: 'Sin resultado DMARC', detail: 'El servidor receptor no anotó ningún resultado DMARC.', evidence: [] });
	} else if (dmarc.result === 'none') {
		add({ id: 'dmarc-none', level: 'info', title: 'El dominio no publica DMARC', detail: explainSafe(dmarc) + ' Cualquiera podría suplantarlo con más facilidad.', evidence: [] });
	}
	if (ctx.auth.headers.length > 1) {
		add({
			id: 'auth-duplicated',
			level: 'aviso',
			title: 'Varios Authentication-Results',
			detail: `Hay ${ctx.auth.headers.length}. Solo es fiable el de más arriba: los demás los pudo escribir cualquiera, también quien envió el correo para aparentar que todo es correcto.`,
			evidence: [],
		});
	}
	const compauth = ctx.auth.others.find((o) => o.method === 'compauth');
	if (compauth && compauth.result === 'fail') {
		add({ id: 'compauth-fail', level: 'aviso', title: 'Microsoft 365: compauth=fail', detail: 'La autenticación compuesta de Microsoft considera que el remitente puede estar suplantado.', evidence: [`reason=${compauth.reason ?? '—'}`] });
	}

	// Message-ID.
	if (!ctx.messageId) {
		add({ id: 'messageid-missing', level: 'aviso', title: 'Sin Message-ID', detail: 'Casi todos los servidores añaden un Message-ID. Que falte es raro.', evidence: [] });
	} else if (from && ctx.messageIdDomain && !sameOrg(from, ctx.messageIdDomain)) {
		add({
			id: 'messageid-mismatch',
			level: 'info',
			title: 'Message-ID de otro dominio',
			detail: `El Message-ID lo generó ${defang(ctx.messageIdDomain)}, no ${defang(from)}. Pasa con servicios de envío y con Outlook; por sí solo no es grave.`,
			evidence: [`Message-ID: …@${defang(ctx.messageIdDomain)}`],
		});
	}

	// Fecha.
	const received = ctx.trace.lastDate;
	if (!ctx.hasDateHeader) {
		add({ id: 'date-missing', level: 'aviso', title: 'Sin fecha', detail: 'Falta la cabecera Date, que es obligatoria.', evidence: [] });
	} else if (!ctx.date) {
		add({ id: 'date-invalid', level: 'aviso', title: 'Fecha mal formada', detail: 'La cabecera Date no tiene un formato válido.', evidence: [] });
	} else if (received) {
		const diff = received.getTime() - ctx.date.getTime();
		if (diff > DAY) {
			add({ id: 'date-old', level: 'aviso', title: 'Fecha muy anterior a la recepción', detail: `El correo dice haberse escrito ${formatDelay(diff).replace('+', '')} antes de llegar. Puede ser un reenvío tardío o una fecha falseada.`, evidence: [] });
		} else if (diff < -15 * 60_000) {
			add({ id: 'date-future', level: 'aviso', title: 'Fecha posterior a la recepción', detail: `La fecha del correo es ${formatDelay(-diff).replace('+', '')} posterior a su llegada. El reloj del remitente está mal o la fecha es falsa.`, evidence: [] });
		}
	}

	// Recorrido.
	const unencrypted = ctx.trace.hops.filter((h) => h.warnings.includes('unencrypted'));
	if (unencrypted.length) {
		add({ id: 'hop-unencrypted', level: 'info', title: 'Saltos sin cifrar', detail: `${unencrypted.length === 1 ? 'Un salto no indica' : `${unencrypted.length} saltos no indican`} cifrado TLS. No dice nada de quién lo envió, pero el mensaje pudo viajar en claro.`, evidence: unencrypted.map((h) => `Salto ${h.step}: ${defangText(h.from)} → ${defangText(h.by)}`) });
	}
	if (ctx.trace.hops.some((h) => h.warnings.includes('disordered') || h.warnings.includes('future'))) {
		add({ id: 'hop-dates', level: 'aviso', title: 'Fechas del recorrido incoherentes', detail: 'Algún salto tiene una fecha anterior a la del salto previo o en el futuro. Puede ser un reloj mal configurado o cabeceras Received inventadas.', evidence: [] });
	}

	// Filtros del proveedor.
	for (const v of ctx.vendor) {
		if (v.level === 'info') continue;
		add({ id: `vendor-${v.header}-${v.field ?? ''}`, level: v.level, title: `${v.vendor}: ${v.field ? `${v.field}=${v.value}` : v.header}`, detail: v.meaning, evidence: [`${v.header}`] });
	}

	const order: Record<Level, number> = { alerta: 0, aviso: 1, info: 2 };
	return alerts.sort((a, b) => order[a.level] - order[b.level]);
}

// ---------- Veredicto ----------

export type VerdictLevel = 'sin-indicios' | 'revisar' | 'sospechoso';

export interface Verdict {
	level: VerdictLevel;
	label: string;
	text: string;
}

const DISCLAIMER = 'Es una ayuda, no una garantía.';

export function verdict(alerts: Alert[]): Verdict {
	const alertas = alerts.filter((a) => a.level === 'alerta').length;
	const avisos = alerts.filter((a) => a.level === 'aviso').length;
	if (alertas) {
		return {
			level: 'sospechoso',
			label: 'SOSPECHOSO',
			text: `Hay ${alertas === 1 ? 'un indicio claro' : `${alertas} indicios claros`} de phishing o suplantación. No pulses enlaces ni abras adjuntos, y avisa a tu equipo de IT. ${DISCLAIMER}`,
		};
	}
	if (avisos) {
		return {
			level: 'revisar',
			label: 'REVISAR',
			text: `Hay ${avisos === 1 ? 'un detalle' : `${avisos} detalles`} que merece${avisos === 1 ? '' : 'n'} una revisión. Si el correo te pide algo inusual, confírmalo por otra vía. ${DISCLAIMER}`,
		};
	}
	return {
		level: 'sin-indicios',
		label: 'SIN INDICIOS',
		text: `No hemos encontrado indicios de suplantación en las cabeceras. Eso no significa que el correo sea seguro: si te pide pagos, contraseñas o datos, confírmalo por otra vía. ${DISCLAIMER}`,
	};
}
