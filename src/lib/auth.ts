/**
 * Resultados de autenticación que ya anotaron los servidores: Authentication-Results (RFC 8601),
 * ARC-Authentication-Results, Received-SPF, DKIM-Signature y ARC-Seal.
 *
 * No se verifica ninguna firma ni se consulta el DNS: solo se interpretan las anotaciones.
 * Solo es fiable el Authentication-Results que añadió el servidor del destinatario
 * (normalmente el de más arriba): los de más abajo los pudo escribir cualquiera.
 */
import { domainOf, type Header } from './parse';

export interface MethodResult {
	/** spf, dkim, dmarc, arc, compauth… en minúsculas. */
	method: string;
	/** pass, fail, softfail… en minúsculas. */
	result: string;
	/** Propiedades: smtp.mailfrom, header.from, header.d, header.s, policy…; claves en minúsculas. */
	props: Record<string, string>;
	/** Texto de los comentarios entre paréntesis. */
	comment: string | null;
	reason: string | null;
}

export interface AuthResultsHeader {
	/** Nombre de la cabecera de origen. */
	source: 'Authentication-Results' | 'ARC-Authentication-Results';
	/** Posición entre todas las cabeceras (0 = la de más arriba). */
	headerIndex: number;
	/** Servidor que la escribió; null si no lo indica (Microsoft 365 lo omite). */
	authservId: string | null;
	/** Instancia ARC (i=), solo en ARC-Authentication-Results. */
	arcInstance: number | null;
	results: MethodResult[];
	raw: string;
}

interface Segment {
	text: string;
	comments: string[];
}

/** Separa por «;» fuera de comentarios y comillas, y extrae los comentarios. */
function segments(value: string): Segment[] {
	const out: Segment[] = [];
	let text = '';
	let comments: string[] = [];
	let comment = '';
	let depth = 0;
	let quoted = false;
	const n = Math.min(value.length, 50_000);
	for (let i = 0; i < n; i++) {
		const c = value[i];
		if (depth > 0) {
			if (c === '\\') {
				comment += value[i + 1] ?? '';
				i++;
			} else if (c === '(') {
				depth++;
				comment += c;
			} else if (c === ')') {
				depth--;
				if (depth === 0) {
					comments.push(comment.trim());
					comment = '';
					text += ' ';
				} else comment += c;
			} else comment += c;
			continue;
		}
		if (c === '"') quoted = !quoted;
		if (!quoted && c === '(') {
			depth = 1;
			continue;
		}
		if (!quoted && c === ';') {
			out.push({ text: text.trim(), comments });
			text = '';
			comments = [];
			continue;
		}
		text += c;
	}
	if (comment) comments.push(comment.trim());
	out.push({ text: text.trim(), comments });
	return out.filter((s) => s.text || s.comments.length);
}

/** Pares clave=valor separados por espacios; los valores pueden ir entre comillas. */
function pairs(text: string): [string, string][] {
	const out: [string, string][] = [];
	const re = /([A-Za-z0-9._\-/]{1,64})\s*=\s*("[^"]{0,1000}"|[^\s;]{0,1000})/g;
	for (const m of text.matchAll(re)) out.push([m[1].toLowerCase(), m[2].replace(/^"|"$/g, '')]);
	return out;
}

function methodFrom(seg: Segment): MethodResult | null {
	const list = pairs(seg.text);
	if (!list.length) return null;
	const [first, value] = list[0];
	const method = first.split('/')[0];
	const props: Record<string, string> = {};
	let reason: string | null = null;
	for (const [k, v] of list.slice(1)) {
		if (k === 'reason') reason = v;
		else if (!(k in props)) props[k] = v;
	}
	return {
		method,
		result: value.toLowerCase(),
		props,
		comment: seg.comments.length ? seg.comments.join(' · ') : null,
		reason,
	};
}

/** Lee una cabecera Authentication-Results o ARC-Authentication-Results. Nunca lanza. */
export function parseAuthResults(header: Pick<Header, 'value' | 'index' | 'key'>): AuthResultsHeader {
	const source = header.key === 'arc-authentication-results' ? 'ARC-Authentication-Results' : 'Authentication-Results';
	let segs = segments(header.value);
	let arcInstance: number | null = null;
	if (source === 'ARC-Authentication-Results' && segs[0] && /^i\s*=\s*\d+$/i.test(segs[0].text)) {
		arcInstance = Number(segs[0].text.replace(/\D/g, ''));
		segs = segs.slice(1);
	}
	let authservId: string | null = null;
	// El primer segmento es el authserv-id, salvo que ya sea «método=resultado» (Microsoft 365).
	if (segs[0] && !/^[A-Za-z0-9._\-/]+\s*=/.test(segs[0].text)) {
		authservId = segs[0].text.split(/\s+/)[0] || null;
		segs = segs.slice(1);
	}
	const results: MethodResult[] = [];
	for (const seg of segs) {
		if (/^none$/i.test(seg.text)) continue;
		const r = methodFrom(seg);
		if (r) results.push(r);
	}
	return { source, headerIndex: header.index, authservId, arcInstance, results, raw: header.value };
}

export interface ReceivedSpf {
	result: string;
	comment: string | null;
	props: Record<string, string>;
}

/** Received-SPF: «Pass (comentario) clave=valor; …». */
export function parseReceivedSpf(value: string): ReceivedSpf | null {
	const m = /^\s*([A-Za-z]{2,12})\b/.exec(value);
	if (!m) return null;
	const segs = segments(value.slice(m[0].length));
	const props: Record<string, string> = {};
	const comments: string[] = [];
	for (const s of segs) {
		comments.push(...s.comments);
		for (const [k, v] of pairs(s.text)) if (!(k in props)) props[k] = v;
	}
	return { result: m[1].toLowerCase(), comment: comments.join(' · ') || null, props };
}

/** Etiquetas «t=v; t=v» de DKIM-Signature y ARC-Seal. */
export function parseTagList(value: string): Record<string, string> {
	const tags: Record<string, string> = {};
	for (const part of value.split(';')) {
		const eq = part.indexOf('=');
		if (eq <= 0) continue;
		const k = part.slice(0, eq).trim().toLowerCase();
		if (k && !(k in tags)) tags[k] = part.slice(eq + 1).replace(/\s+/g, '');
	}
	return tags;
}

export interface DkimSignature {
	domain: string | null;
	selector: string | null;
	algorithm: string | null;
	identity: string | null;
	signedHeaders: string | null;
}

export function parseDkimSignature(value: string): DkimSignature {
	const t = parseTagList(value);
	return {
		domain: t.d ? t.d.toLowerCase() : null,
		selector: t.s ?? null,
		algorithm: t.a ?? null,
		identity: t.i ?? null,
		signedHeaders: t.h ?? null,
	};
}

export interface ArcSeal {
	instance: number | null;
	cv: string | null;
	domain: string | null;
}

export function parseArcSeal(value: string): ArcSeal {
	const t = parseTagList(value);
	const i = Number(t.i);
	return { instance: Number.isFinite(i) && t.i ? i : null, cv: t.cv?.toLowerCase() ?? null, domain: t.d?.toLowerCase() ?? null };
}

export type Mechanism = 'spf' | 'dkim' | 'dmarc' | 'arc';

/** Resultado de un mecanismo para el resumen. `absent` si no hay ningún dato. */
export interface MechanismStatus {
	mechanism: Mechanism;
	result: string;
	domain: string | null;
	/** De dónde sale: «Authentication-Results», «Received-SPF», «ARC-Seal»… */
	source: string | null;
	comment: string | null;
	/** Política DMARC publicada (p=), si aparece. */
	policy: string | null;
	explanation: string;
}

export interface AuthSummary {
	/** Todos los Authentication-Results, de arriba abajo. */
	headers: AuthResultsHeader[];
	/** ARC-Authentication-Results, de arriba abajo. */
	arcHeaders: AuthResultsHeader[];
	/** El que se usa: el Authentication-Results de más arriba. */
	trusted: AuthResultsHeader | null;
	receivedSpf: ReceivedSpf | null;
	dkimSignatures: DkimSignature[];
	arcSeals: ArcSeal[];
	spf: MechanismStatus;
	dkim: MechanismStatus;
	/** Todos los resultados DKIM del Authentication-Results fiable. */
	dkimResults: MechanismStatus[];
	dmarc: MechanismStatus;
	arc: MechanismStatus;
	/** Otros resultados del fiable (compauth, bimi…). */
	others: MethodResult[];
}

const q = (d: string | null) => (d ? `«${d}»` : 'del remitente');

/** Explicación en lenguaje claro. */
export function explain(mechanism: Mechanism, result: string, domain: string | null): string {
	const r = result.toLowerCase();
	if (r === 'absent') {
		return {
			spf: 'No hay ningún resultado de SPF en las cabeceras.',
			dkim: 'No hay ningún resultado de DKIM en las cabeceras.',
			dmarc: 'No hay ningún resultado de DMARC en las cabeceras.',
			arc: 'El correo no trae cadena ARC. Es lo normal si no ha pasado por reenvíos ni listas de correo.',
		}[mechanism];
	}
	switch (mechanism) {
		case 'spf':
			return (
				{
					pass: `SPF correcto: el servidor que envió el correo está autorizado por el dominio ${q(domain)}.`,
					fail: `SPF ha fallado: el servidor que envió el correo no está autorizado por el dominio ${q(domain)}.`,
					softfail: `SPF dudoso (softfail): el dominio ${q(domain)} no autoriza a este servidor, aunque pide no rechazar el correo por ello.`,
					neutral: `SPF neutral: el dominio ${q(domain)} no dice si este servidor está autorizado.`,
					none: `El dominio ${q(domain)} no publica registro SPF, así que no se pudo comprobar el servidor.`,
					temperror: 'Error temporal al consultar el SPF (por ejemplo, un fallo de DNS). No dice nada del correo.',
					permerror: `El registro SPF de ${q(domain)} está mal configurado y no se pudo evaluar.`,
				}[r] ?? `Resultado SPF poco habitual: «${result}».`
			);
		case 'dkim':
			return (
				{
					pass: `La firma DKIM de ${q(domain)} es válida: ese dominio firmó el mensaje y no se ha modificado por el camino.`,
					fail: `La firma DKIM de ${q(domain)} no es válida: el mensaje se modificó por el camino o la firma no es auténtica.`,
					none: 'El mensaje no lleva firma DKIM.',
					neutral: 'La firma DKIM no se pudo evaluar.',
					policy: `La firma DKIM de ${q(domain)} es correcta, pero el receptor no la acepta por su política.`,
					temperror: 'Error temporal al comprobar la firma DKIM (por ejemplo, un fallo de DNS).',
					permerror: `La firma DKIM de ${q(domain)} no se puede comprobar: falta la clave o está mal formada.`,
				}[r] ?? `Resultado DKIM poco habitual: «${result}».`
			);
		case 'dmarc':
			return (
				{
					pass: `DMARC correcto: SPF o DKIM son válidos y coinciden con el dominio del remitente ${q(domain)}.`,
					fail: `DMARC ha fallado: ni SPF ni DKIM válidos coinciden con el dominio del remitente ${q(domain)}. Es lo que pasa cuando alguien suplanta un dominio.`,
					none: `El dominio ${q(domain)} no publica política DMARC.`,
					bestguesspass: `No hay política DMARC, pero el receptor estima que pasaría para ${q(domain)}.`,
					temperror: 'Error temporal al consultar la política DMARC.',
					permerror: `La política DMARC de ${q(domain)} está mal configurada.`,
				}[r] ?? `Resultado DMARC poco habitual: «${result}».`
			);
		case 'arc':
			return (
				{
					pass: 'La cadena ARC es válida: los intermediarios que reenviaron el correo conservaron los resultados originales.',
					fail: 'La cadena ARC está rota: algún intermediario la modificó o es falsa.',
					none: 'El correo no trae cadena ARC. Es lo normal si no ha pasado por reenvíos ni listas de correo.',
				}[r] ?? `Resultado ARC poco habitual: «${result}».`
			);
	}
}

function status(mechanism: Mechanism, result: string, domain: string | null, source: string | null, comment: string | null, policy: string | null = null): MechanismStatus {
	return { mechanism, result, domain, source, comment, policy, explanation: explain(mechanism, result, domain) };
}

const absent = (m: Mechanism) => status(m, 'absent', null, null, null);

function dmarcPolicy(r: MethodResult): string | null {
	const p = r.props['policy.published-domain-policy'] ?? r.props['policy.p'] ?? r.props.p;
	if (p) return p.toLowerCase();
	const m = /\bp=([A-Za-z]+)/.exec(r.comment ?? '');
	return m ? m[1].toLowerCase() : null;
}

/** Resume la autenticación de unas cabeceras. `fromDomain` sirve para preferir la firma DKIM alineada. */
export function summarizeAuth(headers: Header[], fromDomain: string | null): AuthSummary {
	const arHeaders = headers.filter((h) => h.key === 'authentication-results').map(parseAuthResults);
	const arcHeaders = headers.filter((h) => h.key === 'arc-authentication-results').map(parseAuthResults);
	const trusted = arHeaders[0] ?? null;
	const rspfHeader = headers.find((h) => h.key === 'received-spf');
	const receivedSpf = rspfHeader ? parseReceivedSpf(rspfHeader.value) : null;
	const dkimSignatures = headers.filter((h) => h.key === 'dkim-signature').map((h) => parseDkimSignature(h.value));
	const arcSeals = headers.filter((h) => h.key === 'arc-seal').map((h) => parseArcSeal(h.value));
	const src = 'Authentication-Results';

	const find = (m: string) => trusted?.results.filter((r) => r.method === m) ?? [];

	// SPF
	let spf = absent('spf');
	const spfR = find('spf')[0];
	if (spfR) {
		spf = status('spf', spfR.result, domainOf(spfR.props['smtp.mailfrom']) ?? domainOf(spfR.props['smtp.helo']), src, spfR.comment);
	} else if (receivedSpf) {
		const d = domainOf(receivedSpf.props['envelope-from']) ?? domainOf(receivedSpf.props.helo);
		spf = status('spf', receivedSpf.result, d, 'Received-SPF', receivedSpf.comment);
	}

	// DKIM: todos los resultados; el principal es el que pasa y coincide con el From, o el primero que pasa.
	const dkimResults = find('dkim').map((r) => {
		const d = (r.props['header.d'] ?? domainOf(r.props['header.i']) ?? null)?.toLowerCase() ?? null;
		return status('dkim', r.result, d, src, r.comment);
	});
	const passing = dkimResults.filter((d) => d.result === 'pass');
	let dkim =
		passing.find((d) => d.domain && fromDomain && (d.domain === fromDomain || fromDomain.endsWith('.' + d.domain))) ??
		passing[0] ??
		dkimResults[0] ??
		absent('dkim');
	if (dkim.result === 'absent' && trusted && dkimSignatures.length === 0) {
		// Hay Authentication-Results pero ni rastro de firma: equivale a «none».
		dkim = status('dkim', 'none', null, src, null);
	}

	// DMARC
	let dmarc = absent('dmarc');
	const dmarcR = find('dmarc')[0];
	if (dmarcR) {
		dmarc = status('dmarc', dmarcR.result, dmarcR.props['header.from']?.toLowerCase() ?? fromDomain, src, dmarcR.comment, dmarcPolicy(dmarcR));
	}

	// ARC: el del Authentication-Results fiable; si no, el cv del ARC-Seal de mayor instancia.
	let arc = absent('arc');
	const arcR = find('arc')[0];
	if (arcR) {
		arc = status('arc', arcR.result, null, src, arcR.comment);
	} else if (arcSeals.length) {
		const top = [...arcSeals].sort((a, b) => (b.instance ?? 0) - (a.instance ?? 0))[0];
		if (arcSeals.some((s) => s.cv === 'fail')) {
			arc = status('arc', 'fail', top.domain, 'ARC-Seal', null);
		} else if ((top.instance ?? 1) > 1 && top.cv === 'pass') {
			arc = status('arc', 'pass', top.domain, 'ARC-Seal', null);
		} else {
			// Un solo eslabón (i=1, cv=none) es lo normal: la cadena empieza ahí.
			arc = {
				...status('arc', 'none', top.domain, 'ARC-Seal', null),
				explanation: `Hay un sello ARC de ${q(top.domain)}, pero es el primer eslabón: todavía no certifica resultados anteriores.`,
			};
		}
	}

	const known = new Set(['spf', 'dkim', 'dmarc', 'arc']);
	const others = trusted?.results.filter((r) => !known.has(r.method)) ?? [];

	return { headers: arHeaders, arcHeaders, trusted, receivedSpf, dkimSignatures, arcSeals, spf, dkim, dkimResults, dmarc, arc, others };
}
