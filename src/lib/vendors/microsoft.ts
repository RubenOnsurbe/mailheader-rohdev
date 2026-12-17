/**
 * Indicadores del filtro de Microsoft 365 (Exchange Online Protection):
 * X-MS-Exchange-Organization-SCL, X-Microsoft-Antispam (BCL),
 * X-Forefront-Antispam-Report (CAT, SFV, SCL, CIP, IPV) y X-MS-Exchange-Organization-AuthAs.
 */
import type { Header } from '../parse';
import type { Level, VendorIndicator } from './types';

const V = 'Microsoft 365' as const;

/** Nivel de confianza de spam (SCL). */
export function sclMeaning(raw: string): { meaning: string; level: Level } {
	const n = Number(raw.trim());
	if (!Number.isInteger(n)) return { meaning: 'Valor de SCL no reconocido.', level: 'info' };
	if (n === -1) return { meaning: 'SCL -1: no pasó por el filtro de spam (remitente de confianza, interno o regla de la organización).', level: 'info' };
	if (n <= 1) return { meaning: `SCL ${n}: el filtro no lo considera spam.`, level: 'info' };
	if (n <= 4) return { meaning: `SCL ${n}: valor poco habitual; el filtro no lo trata como spam.`, level: 'info' };
	if (n <= 6) return { meaning: `SCL ${n}: el filtro lo considera spam (normalmente va a Correo no deseado).`, level: 'aviso' };
	return { meaning: `SCL ${n}: spam con alta confianza.`, level: 'alerta' };
}

/** Nivel de quejas de correo masivo (BCL). */
export function bclMeaning(raw: string): { meaning: string; level: Level } {
	const n = Number(raw.trim());
	if (!Number.isInteger(n) || n < 0 || n > 9) return { meaning: 'Valor de BCL no reconocido.', level: 'info' };
	if (n === 0) return { meaning: 'BCL 0: no es correo masivo.', level: 'info' };
	if (n <= 3) return { meaning: `BCL ${n}: correo masivo de un remitente con pocas quejas.`, level: 'info' };
	if (n <= 7) return { meaning: `BCL ${n}: correo masivo de un remitente con algunas quejas.`, level: 'info' };
	return { meaning: `BCL ${n}: correo masivo de un remitente con muchas quejas.`, level: 'aviso' };
}

const SFV: Record<string, [string, Level]> = {
	NSPM: ['El filtro de spam lo ha marcado como no spam.', 'info'],
	SPM: ['El filtro de spam lo ha marcado como spam.', 'aviso'],
	SKS: ['Marcado como spam antes del filtro (por ejemplo, por una regla de flujo de correo).', 'aviso'],
	SKA: ['Se saltó el filtro porque el remitente está en una lista de permitidos de la directiva.', 'info'],
	SKB: ['Marcado como spam porque el remitente está en una lista de bloqueados de la directiva.', 'aviso'],
	SKI: ['Se saltó el filtro: es correo interno de la organización.', 'info'],
	SKN: ['Marcado como no spam antes del filtro (por ejemplo, por una regla).', 'info'],
	SKQ: ['Se liberó de la cuarentena.', 'info'],
	SFE: ['Se saltó el filtro porque el remitente está en los remitentes seguros del usuario.', 'info'],
	BLK: ['Bloqueado porque el remitente está en los remitentes bloqueados del usuario.', 'aviso'],
};

const CAT: Record<string, [string, Level]> = {
	NONE: ['Sin categoría: no se detectó ninguna amenaza.', 'info'],
	BULK: ['Correo masivo.', 'info'],
	SPM: ['Spam.', 'aviso'],
	HSPM: ['Spam con alta confianza.', 'alerta'],
	PHSH: ['Phishing.', 'alerta'],
	HPHSH: ['Phishing con alta confianza.', 'alerta'],
	HPHISH: ['Phishing con alta confianza.', 'alerta'],
	MALW: ['Malware.', 'alerta'],
	AMP: ['Antimalware: se detectó malware.', 'alerta'],
	SPOOF: ['Suplantación del remitente (spoofing).', 'alerta'],
	DIMP: ['Suplantación de dominio.', 'alerta'],
	UIMP: ['Suplantación de usuario.', 'alerta'],
	GIMP: ['Suplantación detectada por la inteligencia de buzones.', 'alerta'],
	SAP: ['Datos adjuntos seguros (Safe Attachments) lo bloqueó.', 'alerta'],
	FTBP: ['Filtro de tipos de archivo adjunto.', 'aviso'],
	INTOS: ['Phishing entre usuarios de la propia organización.', 'alerta'],
	OSPM: ['Spam saliente.', 'aviso'],
};

const AUTH_AS: Record<string, string> = {
	anonymous: 'Llegó desde fuera de la organización, sin autenticar (lo normal en correo externo).',
	internal: 'Lo envió un usuario autenticado de la propia organización.',
	partner: 'Llegó por un conector de socio de confianza.',
};

/** Pares «CLAVE:valor;» de X-Forefront-Antispam-Report y X-Microsoft-Antispam. */
export function parseColonPairs(value: string): Record<string, string> {
	const out: Record<string, string> = {};
	for (const part of value.split(';')) {
		const i = part.indexOf(':');
		if (i <= 0) continue;
		const k = part.slice(0, i).trim().toUpperCase();
		if (k && !(k in out)) out[k] = part.slice(i + 1).trim();
	}
	return out;
}

export function microsoftIndicators(headers: Header[]): VendorIndicator[] {
	const out: VendorIndicator[] = [];
	const first = (key: string) => headers.find((h) => h.key === key);

	const scl = first('x-ms-exchange-organization-scl');
	if (scl) out.push({ vendor: V, header: scl.name, field: 'SCL', value: scl.value, ...sclMeaning(scl.value) });

	const antispam = first('x-microsoft-antispam');
	if (antispam) {
		const bcl = parseColonPairs(antispam.value).BCL;
		if (bcl !== undefined) out.push({ vendor: V, header: antispam.name, field: 'BCL', value: bcl, ...bclMeaning(bcl) });
	}

	const report = first('x-forefront-antispam-report');
	if (report) {
		const p = parseColonPairs(report.value);
		if (p.CIP) out.push({ vendor: V, header: report.name, field: 'CIP', value: p.CIP, meaning: 'IP del servidor que entregó el correo a Microsoft 365.', level: 'info' });
		if (p.CTRY) out.push({ vendor: V, header: report.name, field: 'CTRY', value: p.CTRY, meaning: 'País de esa IP, según Microsoft.', level: 'info' });
		if (p.IPV) {
			const ipv = p.IPV.toUpperCase();
			const meaning = ipv === 'CAL' ? 'La IP está en la lista de permitidos (se saltó el filtro de conexión).' : ipv === 'NLI' ? 'La IP no está en ninguna lista de reputación.' : 'Valor de IPV poco habitual.';
			out.push({ vendor: V, header: report.name, field: 'IPV', value: p.IPV, meaning, level: 'info' });
		}
		if (p.SFV) {
			const [meaning, level] = SFV[p.SFV.toUpperCase()] ?? ['Veredicto del filtro no reconocido.', 'info'];
			out.push({ vendor: V, header: report.name, field: 'SFV', value: p.SFV, meaning, level });
		}
		if (p.CAT) {
			const [meaning, level] = CAT[p.CAT.toUpperCase()] ?? ['Categoría no reconocida.', 'info'];
			out.push({ vendor: V, header: report.name, field: 'CAT', value: p.CAT, meaning, level });
		}
		if (p.SCL && !scl) out.push({ vendor: V, header: report.name, field: 'SCL', value: p.SCL, ...sclMeaning(p.SCL) });
	}

	const authAs = first('x-ms-exchange-organization-authas');
	if (authAs) {
		out.push({ vendor: V, header: authAs.name, field: null, value: authAs.value, meaning: AUTH_AS[authAs.value.trim().toLowerCase()] ?? 'Valor no reconocido.', level: 'info' });
	}
	return out;
}
