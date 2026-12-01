// Nodo "Preparar" del flujo "Reporte de vulnerabilidades"

const entrada = $input.first().json;
const cuerpo = entrada.body || {};

// Prueba de punta a punta de la red
if (cuerpo.prueba === true) {
  return [{
    json: {
      prueba: true,
      respuesta: {
        estado: 'prueba',
        mensaje: 'n8n recibió la prueba: el webhook está publicado y el token es válido',
        modelo: CONFIG.modelo,
        correo: { activo: CONFIG.correo.activo },
      },
    },
  }];
}

const RE_CVE = /^CVE-\d{4}-\d{4,7}$/;

const aTexto = (v) => (v === null || v === undefined ? '' : String(v));
// Identificadores
const limpiarId = (v, max) => aTexto(v).replace(/[^A-Za-z0-9._+:~-]/g, '').slice(0, max || 80);
// Texto corto
const limpiarTexto = (v, max) => aTexto(v).replace(/[^\p{L}\p{N} .,;:%()/_-]/gu, '').slice(0, max || 160);
const numero = (v) => (typeof v === 'number' && Number.isFinite(v) ? v : null);
const entero = (v) => (Number.isFinite(Number(v)) ? Math.max(0, Math.trunc(Number(v))) : 0);
const lista = (v, max) => (Array.isArray(v) ? v : []).slice(0, max);

if (!/^\d{4}-\d{2}-\d{2}$/.test(aTexto(cuerpo.fecha))) {
  throw new Error('El reporte no trae una fecha válida (AAAA-MM-DD)');
}
if (!Array.isArray(cuerpo.top) || cuerpo.top.length === 0) {
  throw new Error('El reporte no trae la lista "top" de CVE');
}

const pp = cuerpo.por_prioridad || {};
const datos = {
  fecha: cuerpo.fecha,
  hallazgos: entero(cuerpo.hallazgos),
  cves: entero(cuerpo.cves),
  hosts: entero(cuerpo.hosts),
  por_prioridad: { P1: entero(pp.P1), P2: entero(pp.P2), P3: entero(pp.P3), P4: entero(pp.P4) },
  carpeta: limpiarTexto(cuerpo.carpeta, 160),
  fuentes: limpiarTexto(cuerpo.fuentes, 160),
  top: lista(cuerpo.top, 10)
    .map((t) => ({
      cve: aTexto(t && t.cve).trim().toUpperCase(),
      prioridad: aTexto(t && t.prioridad),
      razon: limpiarTexto(t && t.razon, 120),
      ransomware: !!(t && t.ransomware),
      kev: !!(t && t.kev),
      epss: numero(t && t.epss),
      cvss: numero(t && t.cvss),
      hosts: lista(t && t.hosts, 12).map((h) => limpiarId(h, 40)).filter(Boolean),
      paquetes: lista(t && t.paquetes, 8).map((p) => limpiarId(p, 80)).filter(Boolean),
    }))
    .filter((t) => RE_CVE.test(t.cve) && /^P[1-4]$/.test(t.prioridad)),
  acciones: lista(cuerpo.acciones_por_host, 12).map((a) => ({
    host: limpiarId(a && a.host, 40),
    cves: entero(a && a.cves),
    p1: entero(a && a.p1),
    p2: entero(a && a.p2),
    paquetes: lista(a && a.paquetes, 3).map((p) => ({
      paquete: limpiarId(p && p.paquete, 80),
      cves: entero(p && p.cves),
      accion: limpiarTexto(p && p.accion, 140),
    })),
  })).filter((a) => a.host),
};
if (datos.top.length === 0) {
  throw new Error('Ningún CVE del reporte tiene un formato válido');
}

const pct = (v) => (v === null ? 'sin dato' : (v * 100).toFixed(1) + '%');
// Ransomware solo se nombra si el catálogo KEV lo confirma para algún CVE de la lista
const conRansomware = datos.top.filter((t) => t.ransomware).map((t) => t.cve);
const lineasTop = datos.top.map((t, i) =>
  `${i + 1}. ${t.cve} | ${t.prioridad} | ${t.ransomware ? 'usado en campañas de ransomware (confirmado) | ' : ''}en KEV: ${t.kev ? 'sí' : 'no'} | ` +
  `EPSS ${pct(t.epss)} | CVSS ${t.cvss === null ? 'sin dato' : t.cvss.toFixed(1)} | ` +
  `equipos: ${t.hosts.join(', ')} | paquetes: ${t.paquetes.join(', ')}`);
const lineasHosts = datos.acciones.map((a) =>
  `- ${a.host}: ${a.cves} CVE (P1 ${a.p1}, P2 ${a.p2}). Lo que más pesa: ` +
  a.paquetes.map((p) => `${p.paquete} (${p.cves} CVE): ${p.accion}`).join('; '));

const sistema =
  'Eres un analista de seguridad de la información. Redactas, en español neutro y con tono profesional, el resumen ' +
  'semanal de vulnerabilidades para el equipo de infraestructura. ' +
  'Usa únicamente los datos que se te entregan: no inventes CVE, equipos, paquetes ni cifras, y no agregues información externa. ' +
  'Escribe exactamente dos párrafos cortos, sin listas, sin títulos y sin formato markdown. ' +
  'Primer párrafo: la situación general y por qué importa (menciona los CVE de prioridad P1 si los hay: están en el catálogo KEV ' +
  'de CISA, es decir, con explotación activa confirmada). ' +
  (conRansomware.length
    ? `Los CVE ${conRansomware.join(', ')} figuran además como usados en campañas de ransomware: dilo solo de esos. `
    : '') +
  'Segundo párrafo: qué conviene hacer primero, nombrando equipos y paquetes concretos de los datos. ' +
  'Máximo 130 palabras en total.';

const usuario = [
  `Fecha del reporte: ${datos.fecha}`,
  `Hallazgos del detector de Wazuh: ${datos.hallazgos} en ${datos.hosts} equipos, con ${datos.cves} CVE distintos.`,
  `Prioridades: P1 (explotación activa confirmada, catálogo KEV de CISA): ${datos.por_prioridad.P1}; ` +
    `P2 (EPSS alto, 10% o más): ${datos.por_prioridad.P2}; P3: ${datos.por_prioridad.P3}; P4: ${datos.por_prioridad.P4}.`,
  '',
  'CVE más críticos:',
  ...lineasTop,
  '',
  'Acciones por equipo:',
  ...lineasHosts,
  '',
  'Redacta el resumen.',
].join('\n');

return [{
  json: {
    datos,
    // El texto exacto que se le dio al modelo
    prompt: usuario,
    ollama: {
      model: CONFIG.modelo,
      stream: false,
      keep_alive: '2m',
      options: { temperature: 0.2, num_ctx: 4096, num_predict: 400, seed: 7 },
      messages: [
        { role: 'system', content: sistema },
        { role: 'user', content: usuario },
      ],
    },
    inicio: Date.now(),
  },
}];
