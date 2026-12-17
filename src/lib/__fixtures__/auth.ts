/** Authentication-Results FICTICIOS con el formato de distintos proveedores. */

/** Estilo Gmail: varios mecanismos y comentarios entre paréntesis. */
export const AR_GMAIL =
	'mx.example.net; dkim=pass header.i=@example.com header.s=sel1 header.b=AbCd1234; arc=pass (i=1 spf=pass spfdomain=example.com dkim=pass dkdomain=example.com dmarc=pass fromdomain=example.com); spf=pass (mx.example.net: domain of ana@example.com designates 192.0.2.10 as permitted sender) smtp.mailfrom=ana@example.com; dmarc=pass (p=REJECT sp=REJECT dis=NONE) header.from=example.com';

/** Estilo Microsoft 365: sin authserv-id y con compauth. */
export const AR_MICROSOFT =
	'spf=fail (sender IP is 203.0.113.66) smtp.mailfrom=example.org; dkim=none (message not signed) header.d=none;dmarc=fail action=quarantine header.from=example.com;compauth=fail reason=000';

/** Varias firmas DKIM: una de un tercero y otra alineada. */
export const AR_TWO_DKIM =
	'mx.example.net; dkim=pass header.d=envios.example.org header.s=s1; dkim=fail (bad signature) header.d=example.com header.s=s2; spf=pass smtp.mailfrom=rebotes@envios.example.org; dmarc=fail (p=QUARANTINE) header.from=example.com';

/** Valores entre comillas, versión en el método y «reason». */
export const AR_QUOTED =
	'mx.example.net 1; spf=softfail reason="IP no autorizada" smtp.mailfrom="ana@example.com"; dkim/1=pass header.d=example.com';

export const AR_NONE = 'mx.example.net; none';

export const ARC_AR = 'i=2; mx.example.net; spf=pass smtp.mailfrom=example.com; dmarc=pass header.from=example.com';
