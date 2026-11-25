# Robô do WhatsApp — Metanoia Radical

Robô pequeno (Node + Baileys) que envia as mensagens da fila do sistema de inscrições. Roda no GitHub Actions só quando há
trabalho: o Worker do site dispara o workflow `WhatsApp` e o robô termina sozinho.

Este repositório é público só para o GitHub Actions não cobrar minutos. Ele **não tem segredos**: `SEGREDO_WHATSAPP` e
`CHAVE_SESSAO` ficam em *Settings › Secrets › Actions*. O log guarda só ids e contagens, nunca telefone nem texto.

O restante do sistema (banco, regras antibloqueio, telas) fica em outro repositório, privado.
