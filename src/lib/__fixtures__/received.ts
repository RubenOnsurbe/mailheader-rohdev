/**
 * Cabeceras Received FICTICIAS con el formato de distintos servidores.
 * Solo dominios e IPs de documentación (RFC 2606, RFC 5737, RFC 3849) y redes privadas.
 */

/** Exchange Online: IP entre paréntesis sin corchetes y TLS en el comentario de «with». */
export const EXCHANGE =
	'from smtp.example.com (192.0.2.10) by AM6P193CA0001.mail.protection.example.net (2001:db8:209::10) with Microsoft SMTP Server (version=TLS1_3, cipher=TLS_AES_256_GCM_SHA384) id 15.20.7362.11 via Frontend Transport; Tue, 5 Mar 2024 09:00:02 +0000';

/** Gmail recibiendo de fuera: rDNS e IP entre corchetes, protocolo ESMTPS. */
export const GMAIL =
	'from mail.example.org (mail.example.org. [198.51.100.20]) by mx.example.net with ESMTPS id d9443c01a7336-1dca1234abcsi123456ad.300.2024.03.05.01.00.03 for <luis@example.net> (version=TLS1_3 cipher=TLS_AES_256_GCM_SHA384 bits=256/256); Tue, 05 Mar 2024 01:00:03 -0800 (PST)';

/** Gmail interno: sin «from», solo «by» con IPv6 y «with SMTP id». */
export const GMAIL_INTERNAL =
	'by 2001:db8:a05:6a10::1 with SMTP id x1csp1234567pxb; Tue, 5 Mar 2024 01:00:04 -0800 (PST)';

/** Postfix con TLS en un comentario aparte. */
export const POSTFIX =
	'from mail.example.com (mail.example.com [192.0.2.25]) (using TLSv1.3 with cipher TLS_AES_256_GCM_SHA384 (256/256 bits) key-exchange X25519 server-signature RSA-PSS (2048 bits) server-digest SHA256) (No client certificate requested) by mx.example.net (Postfix) with ESMTPS id 4TqR5s6T7vz8wXy for <luis@example.net>; Tue,  5 Mar 2024 10:00:01 +0100 (CET)';

/** Exim: la IP real va en «from [IP]» y el HELO en el comentario. */
export const EXIM =
	'from [203.0.113.5] (helo=mail.example.org) by mx.example.net with esmtps (TLS1.3) tls TLS_AES_256_GCM_SHA384 (Exim 4.96) (envelope-from <ana@example.org>) id 1rXyZa-000123-AB for luis@example.net; Tue, 05 Mar 2024 09:00:05 +0000';

/** Sendmail sin cifrar. */
export const SENDMAIL =
	'from host.example.com (host.example.com [192.0.2.7]) by mail.example.net (8.15.2/8.15.2) with ESMTP id 425A0BCD012345 for <luis@example.net>; Tue, 5 Mar 2024 04:00:06 -0500';

/** Interno desde loopback. */
export const LOCALHOST =
	'from localhost (localhost [127.0.0.1]) by mail.example.com (Postfix) with ESMTP id 1A2B3C; Tue, 5 Mar 2024 09:00:00 +0000';

/** IPv6 con el prefijo «IPv6:» entre corchetes. */
export const IPV6_LITERAL =
	'from mail.example.org (mail.example.org [IPv6:2001:db8::25]) by mx.example.net (Postfix) with ESMTPS id 4AbC; Tue, 5 Mar 2024 09:00:00 +0000';

/** Algo que no es un Received. */
export const GARBAGE = 'esto no es una cabecera Received válida';

/** Bloque completo: cuatro saltos, del más reciente (arriba) al más antiguo (abajo). */
export const CHAIN = `Received: from mx.example.net (mx.example.net [192.0.2.30])
\tby buzon.example.net with LMTP id abc
\tfor <luis@example.net>; Tue, 5 Mar 2024 09:20:00 +0000
Received: from mail.example.com (mail.example.com [192.0.2.25])
\t(using TLSv1.3 with cipher TLS_AES_256_GCM_SHA384 (256/256 bits))
\tby mx.example.net (Postfix) with ESMTPS id 4TqR5s6T7vz8wXy
\tfor <luis@example.net>; Tue, 5 Mar 2024 09:00:01 +0000
Received: from [10.0.0.25] (unknown [10.0.0.25])
\tby mail.example.com (Postfix) with ESMTPSA id 1A2B3C;
\tTue, 5 Mar 2024 10:00:00 +0100
Received: from pc.example.com (pc.example.com [10.0.0.25])
\tby relay.example.com with SMTP id ZZZ; Tue, 5 Mar 2024 08:59:59 +0000
From: Ana <ana@example.com>
Subject: Prueba`;
