/**
 * Anonimización del informe antes de exportarlo.
 *
 * - Direcciones de correo → usuario@dominio (se conserva el dominio, que es lo útil para el análisis).
 * - Opcional: IPs privadas, loopback, link-local, CGNAT y ULA → [IP privada].
 * Así el informe se puede compartir con un proveedor o en un ticket sin exponer datos personales.
 */
import { parseIpv4 } from './ipv4';
import { parseIpv6 } from './ipv6';
import { classifyIpv4, classifyIpv6 } from './ranges';

// Parte local: cualquier carácter salvo separadores (incluye UTF-8). Dominio: etiquetas separadas por puntos.
// El separador puede ser «.» o «[.]» (dominios desactivados en las alertas, también escapados en Markdown).
// Sin cuantificadores anidados ambiguos: cada repetición empieza por un separador literal.
const EMAIL =
	/[^\s<>()[\],;:"'@`|\\]{1,64}@([A-Za-z0-9\u00a0-\uffff-]{1,63}(?:(?:\.|\\?\[\.\\?\])[A-Za-z0-9\u00a0-\uffff-]{1,63}){1,8})/g;

export const ANON_USER = 'usuario';
export const HIDDEN_IP = '[IP privada]';

/** Sustituye la parte local de todas las direcciones por «usuario». */
export function anonymizeEmails(text: string): string {
	return text.replace(EMAIL, (_m, domain: string) => `${ANON_USER}@${domain}`);
}

const PRIVATE_V4 = new Set(['privada', 'loopback', 'link-local', 'cgnat']);
const PRIVATE_V6 = new Set(['ula', 'link-local', 'loopback']);

const IPV4 = /(?<![\d.])\d{1,3}(?:\.\d{1,3}){3}(?![\d.]*\d)/g;
const IPV6 = /(?<![0-9A-Fa-f:])[0-9A-Fa-f]{0,4}(?::[0-9A-Fa-f]{0,4}){2,7}(?![0-9A-Fa-f:])/g;

/** Oculta las IPs que solo tienen sentido dentro de una red (privadas, loopback…). */
export function hidePrivateIps(text: string): string {
	return text
		.replace(IPV4, (m) => {
			const r = parseIpv4(m);
			return r.ok && PRIVATE_V4.has(classifyIpv4(r.value).kind) ? HIDDEN_IP : m;
		})
		.replace(IPV6, (m) => {
			if (!m.includes('::') && m.split(':').length < 8) return m;
			const r = parseIpv6(m);
			return r.ok && PRIVATE_V6.has(classifyIpv6(r.value).kind) ? HIDDEN_IP : m;
		});
}

export interface AnonymizeOptions {
	/** Direcciones de correo → usuario@dominio. */
	emails: boolean;
	/** IPs privadas → [IP privada]. */
	privateIps: boolean;
}

export function anonymize(text: string, options: AnonymizeOptions): string {
	let out = text;
	if (options.emails) out = anonymizeEmails(out);
	if (options.privateIps) out = hidePrivateIps(out);
	return out;
}

/** Busca direcciones completas que no se hayan anonimizado (para los tests y como control). */
export function findEmails(text: string): string[] {
	return [...text.matchAll(EMAIL)].map((m) => m[0]).filter((e) => !e.startsWith(`${ANON_USER}@`));
}
