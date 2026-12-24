// Metanoia Radical — robô do WhatsApp (migração 0048; portado do Luminexus, migração 0074). Roda no GitHub Actions só quando há trabalho (o Worker do site dispara
// o workflow) e termina sozinho: não precisa de servidor ligado.
//   1. Pergunta ao banco o que fazer (whatsapp_robo_trabalho): PAREAR (gera o código para digitar no celular) ou ENVIAR.
//   2. Abre a sessão do número do projeto (chaves do Baileys guardadas no banco, criptografadas com CHAVE_SESSAO).
//   3. ENVIAR: pega uma mensagem por vez (whatsapp_proximo — o banco aplica horário, limites e aquecimento), confere se o
//      número tem WhatsApp, mostra "digitando…", envia, marca o resultado e espera um intervalo aleatório. Para no fim
//      do lote; o próximo lote só começa depois da pausa (o Worker cuida disso). Recibos (entregue/lida) que chegarem
//      enquanto estiver conectado, inclusive atrasados de rodadas anteriores, vão para whatsapp_recibo.
// Dois remetentes (0066): o número dos acampantes (canal_id 1) e o dos equipantes (canal_id 2, só quando não usa o mesmo número
// dos acampantes). Um job só: cada tarefa abre a sessão do seu número e os lotes saem ao mesmo tempo.
// Nada pessoal no log (o log do Actions fica guardado): só ids e contagens.
// Variáveis: SUPABASE_URL, SUPABASE_ANON_KEY, SEGREDO_WHATSAPP, CHAVE_SESSAO (64 hex), TEMPO_MAX_MIN (padrão 15).
import { createCipheriv, createDecipheriv, randomBytes, randomInt } from 'node:crypto'
import makeWASocket, { BufferJSON, DisconnectReason, initAuthCreds, proto, Browsers, fetchLatestWaWebVersion, fetchLatestBaileysVersion } from 'baileys'
import pino from 'pino'
import QRCode from 'qrcode'

const { SUPABASE_URL, SUPABASE_ANON_KEY, SEGREDO_WHATSAPP, CHAVE_SESSAO } = process.env
const TEMPO_MAX = Number(process.env.TEMPO_MAX_MIN || 15) * 60_000
const inicio = Date.now()
const restante = () => TEMPO_MAX - (Date.now() - inicio)
const dormir = (ms) => new Promise((r) => setTimeout(r, ms))
const log = (...a) => process.stdout.write(`${new Date().toISOString().slice(11, 19)} ${a.join(' ')}\n`)
// a criptografia do WhatsApp (libsignal) imprime sessões e chaves no console: o log do Actions fica guardado, então cala
for (const k of ['log', 'info', 'warn', 'debug', 'error', 'trace']) console[k] = () => {}
if (!SUPABASE_URL || !SUPABASE_ANON_KEY || !SEGREDO_WHATSAPP || !/^[0-9a-f]{64}$/i.test(CHAVE_SESSAO || '')) {
  log('Faltam variáveis: SUPABASE_URL, SUPABASE_ANON_KEY, SEGREDO_WHATSAPP, CHAVE_SESSAO (64 hex)'); process.exit(1)
}

async function rpc(fn, args) {
  const r = await fetch(`${SUPABASE_URL}/rest/v1/rpc/${fn}`, {
    method: 'POST',
    headers: { apikey: SUPABASE_ANON_KEY, Authorization: `Bearer ${SUPABASE_ANON_KEY}`, 'Content-Type': 'application/json' },
    body: JSON.stringify({ p_segredo: SEGREDO_WHATSAPP, ...args }),
  })
  if (!r.ok) throw new Error(`${fn}: ${r.status} ${(await r.text()).slice(0, 300)}`)
  const t = await r.text()
  return t ? JSON.parse(t) : null
}
const estado = (canal, p) => rpc('whatsapp_robo_estado', { p: { ...p, canal } }).catch((e) => log('estado:', e.message))
/**
 * O que vai na mensagem: texto ou, se o banco disser que ela leva QR Code (whatsapp_anexo, 0129: inscrição do equipante
 * aprovada), a imagem do QR com o texto na legenda. Banco sem a função (404) = só texto; outro erro = a mensagem falha e
 * tenta de novo (não pode sair dizendo "apresente este QR Code" sem o QR).
 */
async function conteudo(m) {
  const qr = await rpc('whatsapp_anexo', { p_id: m.id }).catch((e) => { if (/^whatsapp_anexo: 404 /.test(e.message)) return null; throw e })
  if (!qr) return { text: m.texto }
  return { image: await QRCode.toBuffer(qr, { width: 720, margin: 4, errorCorrectionLevel: 'M' }), mimetype: 'image/png', caption: m.texto }
}
/** canal_id do banco -> remetente (1 = acampantes, 2 = equipantes) */
const remetente = (t) => (t.canal_id === 2 ? 'equipante' : 'acampante')
/**
 * Disjuntor (0097): o que o WhatsApp responde quando limita o número. 403 (forbidden) = conta suspensa/banida: para por 36 h e
 * só volta com "Retomar o envio" na tela; 429 (rate-overlimit) = "vá mais devagar": 6 h de descanso. Insistir piora a suspensão.
 */
const horasDeSuspensao = (cod) => (cod === DisconnectReason.forbidden ? 36 : cod === 429 ? 6 : 0)
/** 401 (loggedOut) = o WhatsApp encerrou a sessão do aparelho vinculado. Pode ser o celular removendo o aparelho, mas depois das suspensões de 15 e 26/11 vale como suspeita de bloqueio (25/11/2026): 24 h sem enviar nem parear de novo */
const HORAS_QUEDA = 24
const textoSuspensao = (cod) => (cod === 429 ? 'O WhatsApp pediu para enviar mais devagar (429)'
  : cod === DisconnectReason.loggedOut ? 'O WhatsApp encerrou a sessão deste número (401): possível bloqueio. Confira o celular antes de parear de novo'
  : `O WhatsApp recusou a conexão do número (${cod}): conta suspensa`)
const suspender = (canal, cod) => estado(canal, {
  suspenso: textoSuspensao(cod),
  horas: cod === DisconnectReason.loggedOut ? HORAS_QUEDA : horasDeSuspensao(cod), rodando_seg: 0,
})

// ------------------------------------------------------------------ sessão criptografada no banco
const CHAVE = Buffer.from(CHAVE_SESSAO, 'hex')
function cifrar(obj) {
  const iv = randomBytes(12), c = createCipheriv('aes-256-gcm', CHAVE, iv)
  const dados = Buffer.concat([c.update(JSON.stringify(obj, BufferJSON.replacer), 'utf8'), c.final()])
  return Buffer.concat([iv, c.getAuthTag(), dados]).toString('base64')
}
function decifrar(txt) {
  const b = Buffer.from(txt, 'base64'), d = createDecipheriv('aes-256-gcm', CHAVE, b.subarray(0, 12))
  d.setAuthTag(b.subarray(12, 28))
  return JSON.parse(Buffer.concat([d.update(b.subarray(28)), d.final()]).toString('utf8'), BufferJSON.reviver)
}

/** estado de autenticação do Baileys em memória, carregado do banco e gravado aos poucos (só o que mudou) */
async function sessaoDoBanco(canal) {
  // {chave: valor cifrado} em páginas de 1.000 chaves, pela ordem da chave (0128): com a sessão grande (no Luminexus, 14 mil
  // chaves) o JSON único estourava o tempo do banco. Falhou qualquer página: lê do jeito antigo, tudo de uma vez
  let salvas = {}
  try {
    for (let depois = '', i = 0; ; i++) {
      if (i >= 200) throw new Error('páginas demais')
      const r = await rpc('whatsapp_sessao_ler_parte', { p_remetente: canal, p_depois: depois, p_limite: 1000 })
      Object.assign(salvas, r?.itens ?? {})
      if (!r?.ultima) break
      depois = r.ultima
    }
  } catch (e) {
    log(`sessão: leitura em partes falhou (${e?.message ?? e}); lendo de uma vez`)
    salvas = (await rpc('whatsapp_sessao_ler', { p_remetente: canal })) ?? {}
  }
  const mem = new Map()
  for (const [chave, valor] of Object.entries(salvas)) { try { mem.set(chave, decifrar(valor)) } catch { log('sessão: chave ilegível descartada') } }
  log(`canal ${canal}: sessão com ${mem.size} chave(s)`)
  const creds = mem.get('creds') ?? initAuthCreds()
  const sujas = new Map()   // chave -> valor cifrado | null (apagar)
  let gravando = Promise.resolve(), timer = null
  const marcar = (k, v) => { sujas.set(k, v == null ? null : cifrar(v)); if (!timer) timer = setTimeout(gravar, 1500) }
  function gravar() {
    timer = null
    if (!sujas.size) return gravando
    const itens = Object.fromEntries(sujas); sujas.clear()
    gravando = gravando.then(() => rpc('whatsapp_sessao_gravar', { p_itens: itens, p_remetente: canal })).catch((e) => {
      log('sessão: falha ao gravar, tenta de novo', e.message)
      for (const [k, v] of Object.entries(itens)) if (!sujas.has(k)) sujas.set(k, v)
    })
    return gravando
  }
  return {
    novo: !mem.has('creds'),
    state: {
      creds,
      keys: {
        get: async (tipo, ids) => {
          const r = {}
          for (const id of ids) {
            let v = mem.get(`${tipo}-${id}`)
            if (tipo === 'app-state-sync-key' && v) v = proto.Message.AppStateSyncKeyData.fromObject(v)
            r[id] = v
          }
          return r
        },
        set: async (dados) => {
          for (const tipo in dados) for (const id in dados[tipo]) {
            const v = dados[tipo][id], k = `${tipo}-${id}`
            if (v) mem.set(k, v); else mem.delete(k)
            marcar(k, v)
          }
        },
      },
    },
    salvarCreds: () => marcar('creds', creds),
    descarregar: async () => { if (timer) clearTimeout(timer); await gravar(); await gravando; if (sujas.size) await gravar() },
  }
}

// ------------------------------------------------------------------ conexão
const STATUS = { 3: 'ENTREGUE', 4: 'LIDO', 5: 'LIDO' }   // proto.WebMessageInfo.Status: DELIVERY_ACK, READ, PLAYED

// Versão do WhatsApp Web: a que vem dentro do Baileys envelhece e o WhatsApp passa a recusar com 405 (01/12/2026: os dois números
// pararam juntos com a 2.3000.1043857760). Pergunta a atual ao web.whatsapp.com (reserva: a lista do Baileys no GitHub); se as
// duas falharem, fica a de dentro do pacote. Uma vez por rodada.
let versaoWa
function versaoWhatsApp() { return (versaoWa ??= buscarVersaoWhatsApp()) }
async function buscarVersaoWhatsApp() {
  const ate8s = (p) => Promise.race([p, dormir(8000).then(() => { throw new Error('tempo esgotado') })])
  for (const [nome, buscar] of [['web.whatsapp.com', () => fetchLatestWaWebVersion({})], ['Baileys', () => fetchLatestBaileysVersion()]]) {
    try {
      const r = await ate8s(buscar())
      if (r?.isLatest && Array.isArray(r.version)) { log(`versão do WhatsApp Web ${r.version.join('.')} (${nome})`); return r.version }
    } catch (e) { log(`versão do WhatsApp Web (${nome}): ${e.message}`) }
  }
  log('versão do WhatsApp Web: a de dentro do Baileys')
  return null
}

/** conecta e devolve o socket aberto; refaz a conexão quando o WhatsApp pede (515 depois de parear) */
async function conectar(canal, sessao, { parear, numero, aoCodigo }) {
  const enviadas = new Map()   // id -> mensagem (o celular pode pedir reenvio para decifrar)
  const version = await versaoWhatsApp()
  return new Promise((resolve, reject) => {
    let codigoPedido = false, encerrado = false
    const abrir = () => {
      const sock = makeWASocket({
        auth: sessao.state,
        ...(version ? { version } : {}),
        logger: pino({ level: 'silent' }),
        browser: Browsers.ubuntu('Chrome'),
        markOnlineOnConnect: false,
        syncFullHistory: false,
        shouldSyncHistoryMessage: () => false,
        fireInitQueries: false,
        generateHighQualityLinkPreview: false,
        getMessage: async (key) => enviadas.get(key.id),
      })
      sock.enviadas = enviadas
      sock.ev.on('creds.update', sessao.salvarCreds)
      sock.ev.on('messages.update', (lista) => {
        for (const { key, update } of lista) {
          const st = STATUS[update?.status]
          if (key?.fromMe && st) rpc('whatsapp_recibo', { p_mensagem_id: key.id, p_status: st }).catch(() => {})
        }
      })
      sock.ev.on('connection.update', async (u) => {
        if (u.qr && parear && !codigoPedido && !sessao.state.creds.registered) {
          codigoPedido = true
          try { aoCodigo(await sock.requestPairingCode(numero)) } catch (e) { reject(e) }
        }
        if (u.connection === 'open') { encerrado = true; resolve(sock) }
        if (u.connection === 'close') {
          const cod = u.lastDisconnect?.error?.output?.statusCode
          if (cod === DisconnectReason.restartRequired) { log('reconectando (pedido do WhatsApp)'); abrir(); return }
          if (!encerrado) reject(Object.assign(new Error(`conexão fechada (${cod ?? '?'})`), { codigo: cod }))
          else sock.caiu = cod ?? true
        }
      })
    }
    abrir()
  })
}

// ------------------------------------------------------------------ tarefas
async function parearCanal(t) {
  t = { ...t, canal_id: remetente(t) }
  const sessao = await sessaoDoBanco(t.canal_id)
  await estado(t.canal_id, { rodando_seg: 300 })
  log(`canal ${t.canal_id}: pareando`)
  try {
    const sock = await Promise.race([
      conectar(t.canal_id, sessao, {
        parear: true, numero: t.numero,
        aoCodigo: (codigo) => { log(`canal ${t.canal_id}: código gerado`); estado(t.canal_id, { codigo, rodando_seg: 300 }) },
      }),
      dormir(Math.min(4 * 60_000, restante())).then(() => { throw new Error('o código não foi digitado a tempo') }),
    ])
    await dormir(8000)   // deixa o WhatsApp terminar de mandar as chaves iniciais
    await sessao.descarregar()
    const numero = (sock.user?.id ?? '').split(/[:@]/)[0] || t.numero
    await estado(t.canal_id, { situacao: 'CONECTADO', numero, aviso: null, rodando_seg: 0 })
    log(`canal ${t.canal_id}: conectado`)
    sock.end(undefined)
  } catch (e) {
    await sessao.descarregar().catch(() => {})
    if (horasDeSuspensao(e.codigo)) await suspender(t.canal_id, e.codigo)
    await estado(t.canal_id, { situacao: 'DESCONECTADO', aviso: `Pareamento não concluído: ${e.message}. Peça um código novo.`, rodando_seg: 0 })
    log(`canal ${t.canal_id}: pareamento falhou: ${e.message}`)
  }
}

async function enviarCanal(t) {
  t = { ...t, canal_id: remetente(t) }
  const sessao = await sessaoDoBanco(t.canal_id)
  if (sessao.novo) { await estado(t.canal_id, { situacao: 'DESCONECTADO', aviso: 'Sessão não encontrada: conecte o número de novo.', rodando_seg: 0 }); return }
  await estado(t.canal_id, { rodando_seg: 120 })
  let sock
  try {
    sock = await Promise.race([conectar(t.canal_id, sessao, {}), dormir(90_000).then(() => { throw new Error('tempo esgotado ao conectar') })])
  } catch (e) {
    await sessao.descarregar().catch(() => {})
    if (horasDeSuspensao(e.codigo)) {
      await suspender(t.canal_id, e.codigo)
    } else if (e.codigo === DisconnectReason.loggedOut) {
      await suspender(t.canal_id, e.codigo)
      await estado(t.canal_id, { situacao: 'DESCONECTADO', rodando_seg: 0 })   // o aviso é o da suspensão gravada acima
    } else {
      await estado(t.canal_id, { aviso: `Não conectou: ${e.message}`, rodando_seg: 0 })
    }
    log(`canal ${t.canal_id}: não conectou: ${e.message}`)
    return
  }
  log(`canal ${t.canal_id}: conectado, lote de até ${t.lote}`)
  await estado(t.canal_id, { aviso: null })   // conectou: o aviso de uma falha anterior (ex.: 405) não vale mais
  await dormir(5000)   // recibos atrasados e notificações chegam logo ao conectar
  let n = 0, suspensa = false
  while (n < t.lote && restante() > 3 * 60_000 && !sock.caiu) {
    await estado(t.canal_id, { rodando_seg: 180 })
    const [m] = (await rpc('whatsapp_proximo', { p_remetente: t.canal_id })) ?? []
    if (!m) break
    try {
      const [conta] = (await sock.onWhatsApp(m.telefone)) ?? []
      if (!conta?.exists) { await rpc('whatsapp_marcar', { p_id: m.id, p_resultado: 'SEM_WHATSAPP' }); log(`#${m.id} sem WhatsApp`); continue }
      const msg = await conteudo(m)
      // "digitando…" por alguns segundos, como uma pessoa
      await sock.presenceSubscribe(conta.jid).catch(() => {})
      await sock.sendPresenceUpdate('composing', conta.jid).catch(() => {})
      await dormir(randomInt(2500, 6000))
      await sock.sendPresenceUpdate('paused', conta.jid).catch(() => {})
      const r = await sock.sendMessage(conta.jid, msg)
      if (r?.key?.id) sock.enviadas.set(r.key.id, r.message)
      await rpc('whatsapp_marcar', { p_id: m.id, p_resultado: 'OK', p_mensagem_id: r?.key?.id ?? null })
      n++
      log(`#${m.id} enviada (${n})`)
    } catch (e) {
      await rpc('whatsapp_marcar', { p_id: m.id, p_resultado: 'FALHA', p_erro: String(e?.message ?? e).slice(0, 300) }).catch(() => {})
      log(`#${m.id} falhou: ${e?.message ?? e}`)
      const cod = e?.output?.statusCode ?? e?.statusCode
      if (horasDeSuspensao(cod)) { await suspender(t.canal_id, cod); suspensa = true; break }
      if (sock.caiu) break
    }
    if (n < t.lote) await dormir(randomInt(t.intervalo_min * 1000, t.intervalo_max * 1000 + 1))
  }
  await dormir(15_000)   // tempo para as confirmações de entrega das últimas
  await sessao.descarregar()
  if (!suspensa && (horasDeSuspensao(sock.caiu) || sock.caiu === DisconnectReason.loggedOut)) { await suspender(t.canal_id, sock.caiu); suspensa = true }
  // com a suspensão gravada, o aviso é o dela (não o de "conecte de novo")
  await estado(t.canal_id, { rodando_seg: 0, ...(sock.caiu === DisconnectReason.loggedOut ? { situacao: 'DESCONECTADO', ...(suspensa ? {} : { aviso: 'O celular desconectou este aparelho. Conecte de novo.' }) } : {}) })
  log(`canal ${t.canal_id}: ${n} enviada(s) neste lote`)
  try { sock.end(undefined) } catch { /* já fechado */ }
}

// ------------------------------------------------------------------ principal
try {
  const tarefas = (await rpc('whatsapp_robo_trabalho', {})) ?? []
  log(`${tarefas.length} tarefa(s)`)
  // uma tarefa por número (acampantes e, se separado, equipantes), ao mesmo tempo
  await Promise.all(tarefas.map(async (t) => {
    try { await (t.modo === 'PAREAR' ? parearCanal(t) : enviarCanal(t)) }
    catch (e) { log(`canal ${remetente(t)}: erro: ${e.message}`); await estado(remetente(t), { rodando_seg: 0 }) }
  }))
} catch (e) {
  log('erro:', e.message); process.exitCode = 1
}
setTimeout(() => process.exit(), 2000)   // o socket do Baileys deixa temporizadores vivos
