# Proxy — OpenProto Server (aberto, sem token)

Proxy HTTP/HTTPS estilo DTProto Server, **sem licença e sem validação online**:
portas 80/443, autenticação PAM/arquivo/URL, menu de gerenciamento e SlowDNS via iodine.

## Arquivos

- `install-openproto.sh` — instalador para a VPS (Debian/Ubuntu, root)

- `openproto-server.py` — servidor proxy (HTTP, HTTPS/CONNECT, raw/SSH)

- `openproto` — menu de gerenciamento (comando `openproto`, não colide com o `proto` original)

## Instalação na VPS

Envie os 3 arquivos juntos para a VPS e rode:

```bash
sudo bash install-openproto.sh
sudo openproto
```

No menu: 01 serviço · 02 portas · 03 autenticação · 04 usuários · 05 logs ·
06 atualizar · 07 desinstalar · 08 stats · 09 SlowDNS.

Crie um usuário Linux (modo PAM) pela opção 04 ou:

```bash
useradd -m -s /usr/sbin/nologin meuusuario
passwd meuusuario
```

Depois use o IP da VPS nas portas 80/443 com esse usuário/senha no cliente proxy.

## Observação

É um proxy padrão compatível (HTTP/HTTPS CONNECT + auth), não fala o protocolo
proprietário fechado do app DTProto original. O `--token` é ignorado: este
servidor não tem licença.
