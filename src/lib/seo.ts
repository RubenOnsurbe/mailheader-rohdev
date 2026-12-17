/**
 * Datos estructurados WebApplication (schema.org).
 *
 * Se insertan con JavaScript externo porque la CSP no admite scripts en línea.
 * Google ejecuta JavaScript al indexar, así que los lee igualmente.
 */
export function injectJsonLd(): void {
	const data = {
		'@context': 'https://schema.org',
		'@type': 'WebApplication',
		name: 'Analizador de cabeceras de correo',
		url: 'https://mailheader.rohdev.es/',
		description:
			'Analiza las cabeceras de un correo: recorrido servidor a servidor, SPF, DKIM, DMARC y ARC, e indicios de phishing. Todo ocurre en tu navegador.',
		applicationCategory: 'SecurityApplication',
		operatingSystem: 'Cualquier navegador moderno',
		inLanguage: 'es',
		isAccessibleForFree: true,
		offers: {
			'@type': 'Offer',
			price: '0',
			priceCurrency: 'EUR',
		},
		author: {
			'@type': 'Person',
			name: 'Ruben Onsurbe',
			url: 'https://rohdev.es',
		},
	};

	const script = document.createElement('script');
	script.type = 'application/ld+json';
	script.textContent = JSON.stringify(data);
	document.head.append(script);
}
