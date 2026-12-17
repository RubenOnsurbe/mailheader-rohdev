/**
 * Marcas que se suplantan a menudo en España, con sus dominios oficiales.
 * Lista corta a propósito: sirve para detectar dominios parecidos («micros0ft», «paypa1»)
 * y nombres visibles que mencionan una marca sin venir de su dominio.
 */

export interface Brand {
	name: string;
	/** Palabras que identifican la marca en un dominio (en minúsculas, sin acentos). */
	keywords: string[];
	/** Dominios oficiales: el dominio y sus subdominios no se marcan. */
	domains: string[];
}

export const BRANDS: Brand[] = [
	{ name: 'Microsoft', keywords: ['microsoft', 'office365', 'outlook', 'onedrive', 'sharepoint'], domains: ['microsoft.com', 'outlook.com', 'office.com', 'office365.com', 'live.com', 'hotmail.com', 'microsoftonline.com', 'sharepoint.com', 'onmicrosoft.com'] },
	{ name: 'Google', keywords: ['google', 'gmail'], domains: ['google.com', 'gmail.com', 'googlemail.com', 'youtube.com'] },
	{ name: 'Apple', keywords: ['apple', 'icloud', 'itunes'], domains: ['apple.com', 'icloud.com', 'me.com', 'mac.com'] },
	{ name: 'PayPal', keywords: ['paypal'], domains: ['paypal.com', 'paypal.es'] },
	{ name: 'Amazon', keywords: ['amazon'], domains: ['amazon.com', 'amazon.es', 'amazonses.com', 'amazon.co.uk'] },
	{ name: 'Netflix', keywords: ['netflix'], domains: ['netflix.com'] },
	{ name: 'DHL', keywords: ['dhl'], domains: ['dhl.com', 'dhl.es', 'dhl.de'] },
	{ name: 'Correos', keywords: ['correos'], domains: ['correos.es', 'correos.com'] },
	{ name: 'SEUR', keywords: ['seur'], domains: ['seur.com', 'seur.es'] },
	{ name: 'Agencia Tributaria', keywords: ['agenciatributaria', 'aeat'], domains: ['agenciatributaria.gob.es', 'agenciatributaria.es', 'aeat.es'] },
	{ name: 'BBVA', keywords: ['bbva'], domains: ['bbva.es', 'bbva.com'] },
	{ name: 'Santander', keywords: ['santander'], domains: ['bancosantander.es', 'santander.com', 'gruposantander.com'] },
	{ name: 'CaixaBank', keywords: ['caixabank', 'lacaixa'], domains: ['caixabank.com', 'caixabank.es', 'lacaixa.es'] },
	{ name: 'DocuSign', keywords: ['docusign'], domains: ['docusign.com', 'docusign.net'] },
	{ name: 'Dropbox', keywords: ['dropbox'], domains: ['dropbox.com', 'dropboxmail.com'] },
	{ name: 'LinkedIn', keywords: ['linkedin'], domains: ['linkedin.com'] },
	{ name: 'Facebook', keywords: ['facebook', 'instagram', 'whatsapp'], domains: ['facebook.com', 'facebookmail.com', 'instagram.com', 'whatsapp.com', 'meta.com'] },
];

/** Servicios de correo gratuito: un Reply-To a uno de ellos desde una empresa es sospechoso. */
export const FREE_MAIL_DOMAINS = new Set([
	'gmail.com', 'googlemail.com', 'outlook.com', 'outlook.es', 'hotmail.com', 'hotmail.es', 'live.com', 'msn.com',
	'yahoo.com', 'yahoo.es', 'ymail.com', 'icloud.com', 'me.com', 'aol.com', 'gmx.com', 'gmx.es', 'gmx.net',
	'proton.me', 'protonmail.com', 'mail.com', 'yandex.com', 'yandex.ru', 'zoho.com', 'tutanota.com', 'mail.ru',
]);
