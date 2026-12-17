/**
 * Ejemplos del botón «Probar con un ejemplo».
 * Cabeceras FICTICIAS: dominios de documentación (example.com/.net/.org, RFC 2606),
 * IPs de documentación (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24, 2001:db8::/32)
 * y redes privadas. No corresponden a ningún correo real.
 */

export interface Example {
	id: 'legitimo' | 'phishing';
	label: string;
	text: string;
}

/** Correo legítimo: entregado en un buzón tipo Microsoft 365, todo correcto y alineado. */
export const LEGIT_EXAMPLE = `Received: from AM0PR01MB0001.eurprd01.prod.example.net (2001:db8:20b::1) by
 AM0PR01MB0002.eurprd01.prod.example.net with HTTPS; Tue, 5 Mar 2024 09:00:04
 +0000
Received: from AM6P193CA0001.EURP193.PROD.EXAMPLE.NET (2001:db8:209::10) by
 AM0PR01MB0001.eurprd01.prod.example.net (2001:db8:20b::1) with Microsoft SMTP
 Server (version=TLS1_2, cipher=TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384) id
 15.20.7339.36; Tue, 5 Mar 2024 09:00:03 +0000
Authentication-Results: spf=pass (sender IP is 192.0.2.10)
 smtp.mailfrom=example.com; dkim=pass (signature was verified)
 header.d=example.com;dmarc=pass action=none
 header.from=example.com;compauth=pass reason=100
Received-SPF: Pass (protection.example.net: domain of example.com designates
 192.0.2.10 as permitted sender) receiver=protection.example.net;
 client-ip=192.0.2.10; helo=smtp.example.com; pr=C
Received: from smtp.example.com (192.0.2.10) by
 AM6P193CA0001.mail.protection.example.net (2001:db8:209::10) with Microsoft SMTP
 Server (version=TLS1_3, cipher=TLS_AES_256_GCM_SHA384) id 15.20.7362.11 via
 Frontend Transport; Tue, 5 Mar 2024 09:00:02 +0000
Received: from [10.0.0.25] (unknown [10.0.0.25])
\t(Authenticated sender: ana@example.com)
\tby smtp.example.com (Postfix) with ESMTPSA id 4TpQ2x0Z1Lz9sWm
\tfor <luis@example.net>; Tue,  5 Mar 2024 10:00:00 +0100 (CET)
DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=example.com;
\ts=correo2024; t=1709629200;
\tbh=47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=;
\th=From:To:Subject:Date:Message-ID;
\tb=dGhpcyBpcyBub3QgYSByZWFsIHNpZ25hdHVyZSwganVzdCBhbiBleGFtcGxl
Return-Path: ana@example.com
From: =?UTF-8?Q?Ana_Garc=C3=ADa?= <ana@example.com>
To: =?UTF-8?Q?Luis_P=C3=A9rez?= <luis@example.net>
Subject: =?UTF-8?Q?Reuni=C3=B3n_del_jueves:_orden_del_d=C3=ADa?=
Date: Tue, 5 Mar 2024 10:00:00 +0100
Message-ID: <20240305090000.4TpQ2x0Z1Lz9sWm@example.com>
MIME-Version: 1.0
Content-Type: text/plain; charset=UTF-8
X-MS-Exchange-Organization-SCL: 1
X-MS-Exchange-Organization-AuthAs: Anonymous
X-MS-Exchange-Organization-AuthSource: AM6P193CA0001.EURP193.PROD.EXAMPLE.NET
X-Microsoft-Antispam: BCL:0;
X-Forefront-Antispam-Report: CIP:192.0.2.10;CTRY:ES;LANG:es;SCL:1;SRV:;IPV:NLI;
 SFV:NSPM;H:smtp.example.com;PTR:smtp.example.com;CAT:NONE;SFS:(13230031);DIR:INB;`;

/** Phishing: suplanta a una marca, Reply-To distinto, SPF y DMARC fallan y hay un Authentication-Results falso más abajo. */
export const PHISHING_EXAMPLE = `Delivered-To: victima@example.org
Received: from mx.example.org (mx.example.org [2001:db8:100::25])
\tby buzones.example.org with LMTP id aBcD1234
\tfor <victima@example.org>; Mon, 04 Mar 2024 16:47:12 +0000
Authentication-Results: mx.example.org;
\tspf=softfail (mx.example.org: domain of transitioning
 seguridad@micros0ft-soporte.example.net does not designate 203.0.113.66 as
 permitted sender) smtp.mailfrom=seguridad@micros0ft-soporte.example.net;
\tdkim=none (message not signed);
\tdmarc=fail (p=NONE sp=NONE dis=NONE) header.from=micros0ft-soporte.example.net
Received: from relay.micros0ft-soporte.example.net (unknown [203.0.113.66])
\tby mx.example.org (Postfix) with SMTP id 4TpA1b2C3dZ
\tfor <victima@example.org>; Mon, 04 Mar 2024 16:47:10 +0000 (UTC)
Authentication-Results: mx.example.org; spf=pass smtp.mailfrom=microsoft.com;
 dkim=pass header.d=microsoft.com; dmarc=pass header.from=microsoft.com
Received: from localhost (localhost [127.0.0.1])
\tby relay.micros0ft-soporte.example.net (Postfix) with ESMTP id 9F8E7D6C
\tfor <victima@example.org>; Mon, 04 Mar 2024 16:21:03 +0000
Return-Path: <rebotes@example.com>
From: "Soporte Microsoft <soporte@microsoft.com>"
 <seguridad@micros0ft-soporte.example.net>
Reply-To: =?UTF-8?Q?Recuperaci=C3=B3n_de_cuentas?= <cuentas@example.org>
To: victima@example.org
Subject: =?UTF-8?B?4pqgIFR1IGN1ZW50YSBzZXLDoSBzdXNwZW5kaWRhIGVuIDI0IGhvcmFz?=
Date: Fri, 01 Mar 2024 09:00:00 +0000
Message-ID: <a1b2c3d4e5@relay.example.com>
MIME-Version: 1.0
Content-Type: text/html; charset=UTF-8
X-Mailer: Mailer 1.0`;

export const EXAMPLES: Example[] = [
	{ id: 'legitimo', label: 'Legítimo', text: LEGIT_EXAMPLE },
	{ id: 'phishing', label: 'Phishing', text: PHISHING_EXAMPLE },
];
