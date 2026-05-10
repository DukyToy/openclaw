#!/usr/bin/env bash

set -Eeuo pipefail

OPENCLAW_REPO="${OPENCLAW_REPO:-}"
OPENCLAW_DIR="${OPENCLAW_DIR:-/opt/openclaw}"
OPENCLAW_USER="${OPENCLAW_USER:-openclaw}"

OLLAMA_MODELS="${OLLAMA_MODELS:-gemma4:e4b qwen3.5:9b}"
DEFAULT_MODEL="${DEFAULT_MODEL:-gemma4:e4b}"

OPENCLAW_RUN_CMD="${OPENCLAW_RUN_CMD:-}"

print_banner() {
    clear || true
    cat <<'EOF'

██████╗ ██╗   ██╗██╗  ██╗██╗   ██╗████████╗ ██████╗ ██╗   ██╗
██╔══██╗██║   ██║██║ ██╔╝╚██╗ ██╔╝╚══██╔══╝██╔═══██╗╚██╗ ██╔╝
██║  ██║██║   ██║█████╔╝  ╚████╔╝    ██║   ██║   ██║ ╚████╔╝
██║  ██║██║   ██║██╔═██╗   ╚██╔╝     ██║   ██║   ██║  ╚██╔╝
██████╔╝╚██████╔╝██║  ██╗   ██║      ██║   ╚██████╔╝   ██║
╚═════╝  ╚═════╝ ╚═╝  ╚═╝   ╚═╝      ╚═╝    ╚═════╝    ╚═╝

        Instalador automático de Ollama + OpenClaw
        Compatible con Debian / Ubuntu

EOF
}

fail() {
    echo
    echo "Error: $1"
    echo
    exit 1
}

print_banner

if [[ "$EUID" -ne 0 ]]; then
    fail "Ejecuta este script como root o con sudo."
fi

if [[ -z "$OPENCLAW_REPO" ]]; then
    echo "Falta definir OPENCLAW_REPO."
    echo
    echo "Ejemplo:"
    echo "sudo OPENCLAW_REPO='https://github.com/usuario/openclaw.git' bash install.sh"
    exit 1
fi

echo "=========================================="
echo "Configuración"
echo "=========================================="
echo "Repositorio OpenClaw: ${OPENCLAW_REPO}"
echo "Directorio OpenClaw: ${OPENCLAW_DIR}"
echo "Usuario servicio: ${OPENCLAW_USER}"
echo "Modelos Ollama: ${OLLAMA_MODELS}"
echo "Modelo por defecto: ${DEFAULT_MODEL}"
echo

echo "Actualizando paquetes..."
apt-get update

echo "Instalando dependencias base..."
apt-get install -y \
    ca-certificates \
    curl \
    git \
    gnupg \
    lsb-release \
    software-properties-common

echo
echo "Instalando Ollama..."
if ! command -v ollama >/dev/null 2>&1; then
    curl -fsSL https://ollama.com/install.sh | sh
else
    echo "Ollama ya está instalado."
fi

echo
echo "Activando servicio de Ollama..."
systemctl enable ollama
systemctl restart ollama

echo
echo "Esperando a que Ollama esté disponible..."
for i in {1..60}; do
    if curl -fsS http://127.0.0.1:11434/api/tags >/dev/null 2>&1; then
        echo "Ollama está funcionando."
        break
    fi

    if [[ "$i" -eq 60 ]]; then
        systemctl status ollama --no-pager || true
        fail "Ollama no respondió a tiempo."
    fi

    sleep 2
done

echo
echo "Descargando modelos de Ollama..."
for model in ${OLLAMA_MODELS}; do
    echo
    echo "Descargando modelo: ${model}"

    if ! ollama pull "${model}"; then
        echo
        echo "No se pudo descargar el modelo: ${model}"
        echo
        echo "Posibles causas:"
        echo "- El nombre del modelo no existe exactamente en Ollama."
        echo "- No hay conexión a internet."
        echo "- Falta espacio en disco."
        echo
        echo "Puedes probar manualmente:"
        echo "ollama pull ${model}"
        exit 1
    fi
done

echo
echo "Modelos instalados:"
ollama list || true

echo
echo "Creando usuario ${OPENCLAW_USER} si no existe..."
if ! id "$OPENCLAW_USER" >/dev/null 2>&1; then
    useradd --system --create-home --shell /bin/bash "$OPENCLAW_USER"
fi

echo
echo "Instalando o actualizando OpenClaw en ${OPENCLAW_DIR}..."
if [[ -d "${OPENCLAW_DIR}/.git" ]]; then
    git -C "$OPENCLAW_DIR" pull
else
    git clone "$OPENCLAW_REPO" "$OPENCLAW_DIR"
fi

chown -R "$OPENCLAW_USER:$OPENCLAW_USER" "$OPENCLAW_DIR"

echo
echo "Creando archivo .env para OpenClaw..."
cat > "${OPENCLAW_DIR}/.env" <<EOF
OLLAMA_BASE_URL=http://127.0.0.1:11434
OLLAMA_MODELS=${OLLAMA_MODELS}
DEFAULT_MODEL=${DEFAULT_MODEL}
EOF

chown "$OPENCLAW_USER:$OPENCLAW_USER" "${OPENCLAW_DIR}/.env"

echo
echo "Detectando tipo de proyecto OpenClaw..."

if [[ -f "${OPENCLAW_DIR}/package.json" ]]; then
    echo "Detectado proyecto Node.js."

    if ! command -v node >/dev/null 2>&1; then
        echo "Instalando Node.js y npm desde repositorios del sistema..."
        apt-get install -y nodejs npm
    fi

    sudo -u "$OPENCLAW_USER" bash -lc "
        cd '$OPENCLAW_DIR'
        npm install
    "

    if [[ -z "$OPENCLAW_RUN_CMD" ]]; then
        OPENCLAW_RUN_CMD="npm start"
    fi
fi

if [[ -f "${OPENCLAW_DIR}/requirements.txt" ]]; then
    echo "Detectado proyecto Python."

    apt-get install -y python3 python3-venv python3-pip

    sudo -u "$OPENCLAW_USER" bash -lc "
        cd '$OPENCLAW_DIR'
        python3 -m venv .venv
        . .venv/bin/activate
        pip install --upgrade pip
        pip install -r requirements.txt
    "

    if [[ -z "$OPENCLAW_RUN_CMD" ]]; then
        OPENCLAW_RUN_CMD=". .venv/bin/activate && python3 app.py"
    fi
fi

if [[ -z "$OPENCLAW_RUN_CMD" ]]; then
    echo
    echo "No se pudo detectar automáticamente cómo ejecutar OpenClaw."
    echo
    echo "Debes definir OPENCLAW_RUN_CMD."
    echo
    echo "Ejemplo para Node.js:"
    echo "sudo OPENCLAW_REPO='https://github.com/usuario/openclaw.git' OPENCLAW_RUN_CMD='npm run start' bash install.sh"
    echo
    echo "Ejemplo para Python:"
    echo "sudo OPENCLAW_REPO='https://github.com/usuario/openclaw.git' OPENCLAW_RUN_CMD='python3 main.py' bash install.sh"
    exit 1
fi

echo
echo "Comando de arranque de OpenClaw:"
echo "${OPENCLAW_RUN_CMD}"

echo
echo "Creando script interno de arranque..."
cat > /usr/local/bin/openclaw-start.sh <<EOF
#!/usr/bin/env bash
set -Eeuo pipefail

cd "${OPENCLAW_DIR}"
set -a
source "${OPENCLAW_DIR}/.env"
set +a

exec bash -lc '${OPENCLAW_RUN_CMD}'
EOF

chmod +x /usr/local/bin/openclaw-start.sh
chown root:root /usr/local/bin/openclaw-start.sh

echo
echo "Creando servicio systemd para OpenClaw..."
cat > /etc/systemd/system/openclaw.service <<EOF
[Unit]
Description=OpenClaw
After=network-online.target ollama.service
Wants=network-online.target
Requires=ollama.service

[Service]
Type=simple
User=${OPENCLAW_USER}
WorkingDirectory=${OPENCLAW_DIR}
EnvironmentFile=${OPENCLAW_DIR}/.env
ExecStart=/usr/local/bin/openclaw-start.sh
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable openclaw
systemctl restart openclaw

echo
echo "=========================================="
echo "Instalación completada"
echo "=========================================="
echo

echo "Estado de Ollama:"
systemctl --no-pager --full status ollama || true

echo
echo "Estado de OpenClaw:"
systemctl --no-pager --full status openclaw || true

echo
echo "Comandos útiles:"
echo "sudo journalctl -u ollama -f"
echo "sudo journalctl -u openclaw -f"
echo "ollama list"
echo "ollama run ${DEFAULT_MODEL}"

echo
echo "DukyToy instalado correctamente."
echo
