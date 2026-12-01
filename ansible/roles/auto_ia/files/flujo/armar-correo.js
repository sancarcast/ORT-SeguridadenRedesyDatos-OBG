// Nodo "Armar correo" del flujo "Reporte de vulnerabilidades"

const prep = $('Preparar').first().json;
const datos = prep.datos;
const o = $input.first().json || {};
const segundos = Math.max(0, Math.round((Date.now() - prep.inicio) / 1000));

// resumen del modelo

let texto = '';
let motivo = '';
if (o.error) {
  const e = typeof o.error === 'string' ? o.error : (o.error.message || JSON.stringify(o.error));
  motivo = 'Ollama no respondió: ' + String(e).slice(0, 200);
} else {
  texto = String((o.message && o.message.content) || '')
    .replace(/\r/g, '')
    .replace(/[`*]/g, '')
    .replace(/^#+\s*/gm, '')
    .replace(/\n{3,}/g, '\n\n')
    .trim();
}

// Los equipos y paquetes se reconocen por su forma
const fichas = (t) => new Set(t.toLowerCase().match(/\b[a-z]{2,12}\d{2}\b/g) || []);
const cifras = (t) => {
  const s = new Set();
  for (const m of t.replace(/(\d),(\d)/g, '$1.$2').match(/\d+(?:\.\d+)?/g) || []) {
    const x = parseFloat(m);
    [x, Math.round(x), Math.floor(x), Math.ceil(x)].forEach((v) => s.add(v));
  }
  return s;
};

function revisar(t) {
  if (!t) return 'el modelo no devolvió texto';
  if (t.length < 80) return 'el texto es demasiado corto';
  if (t.length > 1800) return 'el texto es demasiado largo';
  if (/[Ѐ-ӿ぀-ヿ㐀-䶿一-鿿가-힯]/.test(t)) {
    return 'el texto trae caracteres que no son del español (cirílico, chino, japonés o coreano)';
  }
  const comunes = t.toLowerCase().match(/\b(el|la|los|las|de|del|que|en|y|con|para|se|un|una|por|es|son)\b/g) || [];
  if (comunes.length < 8) return 'el texto no parece estar en español';
  const permitidos = new Set(datos.top.map((x) => x.cve));
  const ajenos = [...new Set((t.toUpperCase().match(/CVE-\d{4}-\d{4,7}/g) || []).filter((c) => !permitidos.has(c)))];
  if (ajenos.length) return 'menciona CVE que no están en el reporte (' + ajenos.join(', ') + ')';
  if (/ransomware/i.test(t) && !datos.top.some((x) => x.ransomware)) {
    return 'habla de ransomware y ningún CVE del reporte figura como usado en campañas de ransomware';
  }
  const conocidas = fichas(prep.prompt);
  const nuevas = [...fichas(t)].filter((x) => !conocidas.has(x));
  if (nuevas.length) return 'menciona equipos o paquetes que no están en el reporte (' + nuevas.join(', ') + ')';
  const conocidas2 = cifras(prep.prompt);
  const nuevas2 = [...cifras(t)].filter((x) => x > 5 && !conocidas2.has(x));
  if (nuevas2.length) return 'usa cifras que no están en el reporte (' + nuevas2.slice(0, 4).join(', ') + ')';
  return '';
}

if (!motivo) motivo = revisar(texto);
const iaUsada = motivo === '';
if (!iaUsada) texto = '';

// correo

const esc = (s) => String(s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const fmtCvss = (v) => (v === null ? '-' : v.toFixed(1));
const pp = datos.por_prioridad;

const asunto = CONFIG.correo.asunto
  .replace('{fecha}', datos.fecha)
  .replace('{p1}', pp.P1).replace('{p2}', pp.P2).replace('{p3}', pp.P3).replace('{p4}', pp.P4)
  .replace(/[\r\n]+/g, ' ');

const nota = iaUsada
  ? `Resumen redactado por una IA local (${CONFIG.modelo} en Ollama, ${segundos} s). Las cifras y las tablas las calcula vuln-prioridad con los datos de Wazuh, KEV y EPSS.`
  : `Resumen de IA no disponible (${motivo}). Las cifras y las tablas son las del reporte.`;

const lineas = [
  `Vulnerabilidades priorizadas (${datos.fecha})`,
  '',
  `Hallazgos de Wazuh: ${datos.hallazgos} en ${datos.hosts} equipos, con ${datos.cves} CVE distintos.`,
  `P1 (en KEV, explotación activa): ${pp.P1} · P2 (EPSS alto): ${pp.P2} · P3: ${pp.P3} · P4: ${pp.P4}`,
  '',
];
if (iaUsada) lineas.push('RESUMEN', texto, '');
lineas.push('LO MÁS CRÍTICO');
datos.top.forEach((t, i) => {
  lineas.push(`${String(i + 1).padStart(2)}. ${t.cve}  ${t.prioridad}  |  ${t.razon}  |  CVSS ${fmtCvss(t.cvss)}  |  ${t.hosts.length} ${t.hosts.length === 1 ? 'equipo' : 'equipos'}  |  ${t.paquetes.join(', ')}`);
});
lineas.push('', 'UNA ACCIÓN POR EQUIPO (lo que más pesa en cada uno)');
for (const a of datos.acciones) {
  lineas.push(`${a.host}: ${a.cves} CVE (P1 ${a.p1}, P2 ${a.p2})`);
  for (const p of a.paquetes) lineas.push(`    - ${p.paquete} (${p.cves} CVE): ${p.accion}`);
}
lineas.push('', nota);
if (datos.fuentes) lineas.push(`Fuentes: ${datos.fuentes}.`);
if (datos.carpeta) lineas.push(`Reporte completo en wazuh01: ${datos.carpeta} (ranking.csv con todos los CVE y resumen.md).`);
const criterios = [
  'P1: el CVE está en el catálogo KEV de CISA (explotación activa); primero los que además se usan en ransomware.',
  'P2: EPSS mayor o igual a 10%.',
  'P3: EPSS mayor o igual a 1%, o CVSS mayor o igual a 7.',
  'P4: el resto.',
];
lineas.push('', 'CÓMO SE PRIORIZÓ', ...criterios);
const textoCorreo = lineas.join('\n') + '\n';

const color = { P1: '#b71c1c', P2: '#e65100', P3: '#f9a825', P4: '#607d8b' };
const celda = 'padding:4px 8px;border:1px solid #ccc;vertical-align:top;';
const filasTop = datos.top.map((t, i) =>
  `<tr><td style="${celda}">${i + 1}</td>` +
  `<td style="${celda}color:#fff;background:${color[t.prioridad]};font-weight:bold">${esc(t.prioridad)}</td>` +
  `<td style="${celda}white-space:nowrap">${esc(t.cve)}</td>` +
  `<td style="${celda}">${esc(t.razon)}</td>` +
  `<td style="${celda}text-align:right">${fmtCvss(t.cvss)}</td>` +
  `<td style="${celda}">${esc(t.hosts.join(', '))}</td>` +
  `<td style="${celda}">${esc(t.paquetes.join(', '))}</td></tr>`).join('');
const bloquesHosts = datos.acciones.map((a) =>
  `<p style="margin:10px 0 2px"><b>${esc(a.host)}</b>: ${a.cves} CVE (P1 ${a.p1}, P2 ${a.p2})</p><ul style="margin:0">` +
  a.paquetes.map((p) => `<li><code>${esc(p.paquete)}</code> (${p.cves} CVE): ${esc(p.accion)}</li>`).join('') + '</ul>').join('');

const html =
  '<div style="font-family:Arial,Helvetica,sans-serif;font-size:14px;color:#222;max-width:900px">' +
  `<h2 style="margin:0 0 8px">Vulnerabilidades priorizadas (${esc(datos.fecha)})</h2>` +
  `<p>Hallazgos de Wazuh: <b>${datos.hallazgos}</b> en <b>${datos.hosts}</b> equipos, con <b>${datos.cves}</b> CVE distintos.<br>` +
  `P1 (en KEV, explotación activa): <b>${pp.P1}</b> · P2 (EPSS alto): <b>${pp.P2}</b> · P3: <b>${pp.P3}</b> · P4: <b>${pp.P4}</b></p>` +
  (iaUsada ? `<h3 style="margin:14px 0 4px">Resumen</h3>${esc(texto).split(/\n{2,}/).map((p) => `<p style="margin:0 0 8px">${p.replace(/\n/g, '<br>')}</p>`).join('')}` : '') +
  '<h3 style="margin:14px 0 4px">Lo más crítico</h3>' +
  '<table style="border-collapse:collapse;font-size:13px"><tr style="background:#eceff1">' +
  ['#', 'Prioridad', 'CVE', 'Motivo', 'CVSS', 'Equipos', 'Paquetes'].map((h) => `<th style="${celda}text-align:left">${h}</th>`).join('') +
  `</tr>${filasTop}</table>` +
  '<h3 style="margin:14px 0 4px">Una acción por equipo</h3>' + bloquesHosts +
  `<p style="color:#555;font-size:12px;margin-top:16px">${esc(nota)}` +
  (datos.fuentes ? ` Fuentes: ${esc(datos.fuentes)}.` : '') +
  (datos.carpeta ? `<br>Reporte completo en wazuh01: <code>${esc(datos.carpeta)}</code> (ranking.csv con todos los CVE y resumen.md).` : '') +
  '</p>' +
  '<h3 style="margin:14px 0 4px">Cómo se priorizó</h3>' +
  `<ul style="margin:0;font-size:13px">${criterios.map((c) => `<li>${esc(c)}</li>`).join('')}</ul>` +
  '</div>';

return [{
  json: {
    correo: {
      enviar: CONFIG.correo.activo,
      desde: CONFIG.correo.desde,
      para: CONFIG.correo.para,
      asunto,
      texto: textoCorreo,
      html,
    },
    respuesta: {
      estado: 'ok',
      ia: { usada: iaUsada, modelo: CONFIG.modelo, segundos, motivo },
      correo: { activo: CONFIG.correo.activo, enviado: CONFIG.correo.activo, destinatarios: CONFIG.correo.para ? CONFIG.correo.para.split(',').length : 0 },
      asunto,
      resumen: texto,
    },
  },
}];
