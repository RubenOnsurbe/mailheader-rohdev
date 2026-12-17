/**
 * Informe en Markdown del análisis, para copiar, descargar o imprimir.
 *
 * Cada valor que viene de las cabeceras pasa por la anonimización (si está activada) y se
 * escapa para Markdown: así el HTML de un phishing no se interpreta al abrir el informe.
 */
import { ALIGNMENT_LABEL } from './alignment';
import type { Analysis } from './analyze';
import { anonymize } from './anonymize';
import { formatDelay, formatUtc } from './dates';
import { parseMailbox } from './parse';

export interface ReportOptions {
	/** Direcciones de correo → usuario@dominio. Activada por defecto en la interfaz. */
	anonymize: boolean;
	/** Además, ocultar las IPs privadas. */
	hidePrivateIps: boolean;
	/** Además, ocultar el asunto. */
	hideSubject: boolean;
	/** Momento de generación (para la cabecera del informe). */
	now: Date;
	/** false para la hoja de impresión, que se pinta como texto y no necesita escapes. Por defecto, true. */
	escape?: boolean;
}

/** Escapa la puntuación que Markdown interpretaría (incluidos < y > para que no haya HTML). */
export const escapeMd = (s: string) => s.replace(/[\\`*_{}[\]<>|~]/g, '\\$&').replace(/\r?\n/g, ' ');

const LEVEL = { info: 'INFO', aviso: 'AVISO', alerta: 'ALERTA' } as const;

export function buildReport(analysis: Analysis, options: ReportOptions): string {
	const { summary, auth, alignment, trace, alerts, vendor, verdict } = analysis;
	const anon = (s: string) => anonymize(s, { emails: options.anonymize, privateIps: options.anonymize && options.hidePrivateIps });
	const esc = options.escape === false ? (s: string) => s.replace(/\r?\n/g, ' ') : escapeMd;
	const v = (s: string | null | undefined) => (s ? esc(anon(s)) : '—');
	const res = (r: string) => (r === 'absent' ? 'SIN DATOS' : r.toUpperCase());
	const lines: string[] = [];
	const table = (head: string[], rows: string[][]) => {
		lines.push(`| ${head.join(' | ')} |`, `| ${head.map(() => '---').join(' | ')} |`);
		for (const r of rows) lines.push(`| ${r.join(' | ')} |`);
		lines.push('');
	};

	// En «Para», con la anonimización activada solo quedan las direcciones, sin nombres.
	let to = summary.to;
	if (to && options.anonymize) {
		to = to
			.split(',')
			.map((part) => parseMailbox(part).address ?? '')
			.filter(Boolean)
			.join(', ') || to;
	}

	lines.push('# Informe de cabeceras de correo', '');
	lines.push(`Generado con mailheader.rohdev.es el ${formatUtc(options.now)}. El análisis se hizo en el navegador: las cabeceras no se enviaron a ningún servidor.`);
	if (options.anonymize) {
		const extra = [options.hidePrivateIps ? 'las IPs privadas' : '', options.hideSubject ? 'el asunto' : ''].filter(Boolean);
		lines.push(`Anonimizado: direcciones de correo sustituidas por usuario@dominio${extra.length ? `; también se han ocultado ${extra.join(' y ')}` : ''}.`);
	}
	lines.push('');

	lines.push(`## Veredicto: ${verdict.label}`, '', verdict.text, '');

	lines.push('## Resumen', '');
	const subject = options.hideSubject ? '[asunto oculto]' : v(summary.subject);
	table(
		['Campo', 'Valor'],
		[
			['De', v(summary.fromRaw)],
			['Para', v(to)],
			['Responder a', v(summary.replyToRaw)],
			['Return-Path', v(summary.returnPath)],
			['Asunto', subject],
			['Fecha', summary.date ? formatUtc(summary.date) : v(summary.dateRaw)],
			['Message-ID', v(summary.messageId)],
			['SPF', `${res(auth.spf.result)}${auth.spf.domain ? ` (${v(auth.spf.domain)})` : ''}`],
			['DKIM', `${res(auth.dkim.result)}${auth.dkim.domain ? ` (${v(auth.dkim.domain)})` : ''}`],
			['DMARC', `${res(auth.dmarc.result)}${auth.dmarc.domain ? ` (${v(auth.dmarc.domain)})` : ''}`],
			['ARC', res(auth.arc.result)],
			['Saltos', String(trace.hops.length)],
			['Retraso total', trace.totalDelayMs === null ? '—' : formatDelay(trace.totalDelayMs).replace(/^\+/, '')],
		],
	);

	lines.push('## Autenticación', '');
	if (auth.trusted) {
		lines.push(`Se usa el Authentication-Results de más arriba${auth.trusted.authservId ? `, escrito por ${v(auth.trusted.authservId)}` : ''}. Solo es fiable el que añadió el servidor del destinatario.`);
		if (auth.headers.length > 1) lines.push(`Hay ${auth.headers.length} cabeceras Authentication-Results: las de más abajo no son fiables.`);
	} else {
		lines.push('No hay ninguna cabecera Authentication-Results.');
	}
	lines.push('No se verifican firmas DKIM ni se consulta el DNS: se interpretan los resultados que anotó el servidor receptor.', '');
	for (const m of [auth.spf, auth.dkim, auth.dmarc, auth.arc]) {
		lines.push(`- **${m.mechanism.toUpperCase()}: ${res(m.result)}**. ${v(m.explanation)}`);
	}
	lines.push('', '### Alineación DMARC', '');
	const al = (a: typeof alignment.spf) => (a.alignment ? ALIGNMENT_LABEL[a.alignment] : '—');
	table(
		['Comprobación', 'Dominio', 'Resultado', 'Alineación'],
		[
			['From', v(alignment.fromDomain), '—', '—'],
			['SPF (smtp.mailfrom)', v(alignment.spf.domain), res(auth.spf.result), al(alignment.spf)],
			['DKIM (d=)', v(alignment.dkim.domain), res(auth.dkim.result), al(alignment.dkim)],
		],
	);

	lines.push('## Recorrido', '');
	if (!trace.hops.length) {
		lines.push('No hay cabeceras Received.', '');
	} else {
		lines.push('Del remitente al destinatario. Fechas en UTC.', '');
		table(
			['#', 'Envía (from)', 'IP', 'Recibe (by)', 'Protocolo', 'TLS', 'Fecha (UTC)', 'Retraso'],
			trace.hops.map((h) => [
				String(h.step),
				h.ok ? v(h.from) : 'no interpretado',
				h.ip ? `${v(h.ip.address)} (${h.ip.kindName})` : '—',
				v(h.by),
				v(h.protocol),
				v(h.tls),
				h.date ? formatUtc(h.date) : '—',
				h.delayMs === null ? '—' : formatDelay(h.delayMs),
			]),
		);
	}

	lines.push('## Alertas', '');
	if (!alerts.length) lines.push('Ninguna comprobación ha saltado.');
	for (const a of alerts) {
		const evidence = a.evidence.length ? ` (${a.evidence.map(v).join('; ')})` : '';
		lines.push(`- **[${LEVEL[a.level]}] ${v(a.title)}**. ${v(a.detail)}${evidence}`);
	}
	lines.push('');

	if (vendor.length) {
		lines.push('## Filtros del proveedor', '');
		table(
			['Proveedor', 'Campo', 'Valor', 'Nivel', 'Significado'],
			vendor.map((x) => [x.vendor, v(x.field ?? x.header), v(x.value), LEVEL[x.level], v(x.meaning)]),
		);
	}

	lines.push('---', '', 'Es una ayuda, no una garantía. Si sospechas de un correo, no pulses enlaces ni abras adjuntos, y avisa a tu equipo de IT.');
	return lines.join('\n') + '\n';
}
