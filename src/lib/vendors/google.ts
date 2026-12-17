/** Indicadores de Google (Gmail y Google Workspace) que aparecen en las cabeceras. */
import { parseArcSeal } from '../auth';
import type { Header } from '../parse';
import type { VendorIndicator } from './types';

const V = 'Google' as const;

export function googleIndicators(headers: Header[]): VendorIndicator[] {
	const out: VendorIndicator[] = [];
	const first = (key: string) => headers.find((h) => h.key === key);

	const state = first('x-gm-message-state');
	if (state) {
		out.push({ vendor: V, header: state.name, field: null, value: state.value, meaning: 'El mensaje salió por los servidores de Gmail o Google Workspace. Es un valor interno de Google, no dice nada de su contenido.', level: 'info' });
	}
	const source = first('x-google-smtp-source');
	if (source) {
		out.push({ vendor: V, header: source.name, field: null, value: source.value, meaning: 'Identificador interno del envío desde la infraestructura de Google.', level: 'info' });
	}
	const gdkim = first('x-google-dkim-signature');
	if (gdkim) {
		out.push({ vendor: V, header: gdkim.name, field: null, value: gdkim.value, meaning: 'Firma interna de Google. No sustituye a la firma DKIM del dominio del remitente.', level: 'info' });
	}
	const spam = first('x-gm-spam');
	if (spam) {
		const isSpam = spam.value.trim() === '1';
		out.push({ vendor: V, header: spam.name, field: null, value: spam.value, meaning: isSpam ? 'Gmail lo clasificó como spam.' : 'Gmail no lo clasificó como spam.', level: isSpam ? 'aviso' : 'info' });
	}
	const phy = first('x-gm-phy');
	if (phy) {
		const phishy = phy.value.trim() === '1';
		out.push({ vendor: V, header: phy.name, field: null, value: phy.value, meaning: phishy ? 'Gmail lo marcó como posible phishing.' : 'Gmail no lo marcó como phishing.', level: phishy ? 'alerta' : 'info' });
	}
	for (const h of headers.filter((x) => x.key === 'arc-seal')) {
		const seal = parseArcSeal(h.value);
		if (seal.domain === 'google.com') {
			out.push({ vendor: V, header: h.name, field: 'd', value: `i=${seal.instance ?? '?'}; cv=${seal.cv ?? '—'}; d=google.com`, meaning: 'Google selló la cadena ARC al recibir o reenviar el correo.', level: 'info' });
		}
	}
	return out;
}
