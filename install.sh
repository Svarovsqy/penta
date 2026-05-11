#!/bin/bash

set -e


HEAD='\033[38;5;66m'
SOFT='\033[38;5;246m'
INFO='\033[38;5;152m'
WARN='\033[38;5;196m'
OK='\033[38;5;108m'
BOLD='\033[1m'
RESET='\033[0m'

step() { echo -e "\n${HEAD}${BOLD}[$1/$2]${RESET} ${INFO}$3${RESET}"; }
ok()   { echo -e "  ${OK}OK${RESET}  $1"; }
fail() { echo -e "  ${WARN}FAIL${RESET}  $1"; exit 1; }
info() { echo -e "  ${SOFT}$1${RESET}"; }

echo -e "${HEAD}${BOLD}"
echo "============================================================"
echo "   Penta - установка зависимостей для Ubuntu / WSL2"
echo "============================================================"
echo -e "${RESET}"

step 1 7 "Системные зависимости (nmap, nikto, perl, openssl, ...)"
sudo apt update
sudo apt install -y \
    nmap \
    nikto \
    git \
    curl \
    wget \
    unzip \
    python3 \
    python3-pip \
    python3-venv \
    openssl \
    perl \
    whois \
    libjson-perl \
    libxml-writer-perl \
    libnet-ssleay-perl \
    libwhisker2-perl
ok "системные пакеты установлены"

step 2 7 "Python-библиотеки"
PYTHON_VERSION=$(python3 -c 'import sys; print(f"{sys.version_info.major}.{sys.version_info.minor}")')
info "Python $PYTHON_VERSION обнаружен"

if python3 -c 'import sys; sys.exit(0 if sys.version_info >= (3, 12) else 1)'; then
    pip3 install --break-system-packages requests python-whois cryptography favicon
else
    pip3 install requests python-whois cryptography favicon
fi

python3 -c "import requests, whois, cryptography, favicon" \
    && ok "python-библиотеки работают" \
    || fail "не удалось импортировать python-библиотеки"

step 3 7 "ffuf v2.1.0"
if ! command -v ffuf >/dev/null 2>&1; then
    cd /tmp
    wget -q https://github.com/ffuf/ffuf/releases/download/v2.1.0/ffuf_2.1.0_linux_amd64.tar.gz
    tar -xzf ffuf_2.1.0_linux_amd64.tar.gz
    sudo mv ffuf /usr/local/bin/ffuf
    rm -f ffuf_2.1.0_linux_amd64.tar.gz
    cd ~
    ok "ffuf $(ffuf -V 2>&1 | head -1) установлен"
else
    ok "ffuf уже установлен ($(ffuf -V 2>&1 | head -1))"
fi

step 4 7 "SecLists wordlists (~2 ГБ, может занять 5-15 минут)"
if [ ! -d "$HOME/SecLists" ]; then
    info "клонирование репозитория..."
    git clone --depth 1 https://github.com/danielmiessler/SecLists.git "$HOME/SecLists"
    ok "SecLists клонирован"
else
    ok "SecLists уже установлен в ~/SecLists"
fi

if [ -f "$HOME/SecLists/Discovery/Web-Content/common.txt" ]; then
    ok "common.txt доступен"
else
    fail "common.txt не найден - проверь содержимое ~/SecLists"
fi

step 5 7 "Nikto (latest)"
if [ ! -d "$HOME/nikto-latest" ]; then
    git clone https://github.com/sullo/nikto.git "$HOME/nikto-latest"
    ok "Nikto клонирован"
else
    ok "Nikto уже установлен в ~/nikto-latest"
fi

if "$HOME/nikto-latest/program/nikto.pl" -Version >/dev/null 2>&1; then
    ok "Nikto запускается без ошибок"
else
    fail "Nikto не запускается - проверь Perl-модули"
fi


step 6 7 "CloudFail"
if [ ! -d "$HOME/CloudFail" ]; then
    git clone https://github.com/m0rtem/CloudFail.git "$HOME/CloudFail"
fi

cd "$HOME/CloudFail"
if [ ! -d "venv" ]; then
    info "создаю venv..."
    python3 -m venv venv
fi

info "устанавливаю зависимости CloudFail (старые urllib3/requests)..."
./venv/bin/pip install --quiet -r requirements.txt 2>/dev/null || true
./venv/bin/pip install --quiet 'urllib3<2.0' 'requests<2.30' 'six' --force-reinstall
cd ~

if "$HOME/CloudFail/venv/bin/python" -c "import requests, urllib3" 2>/dev/null; then
    ok "CloudFail зависимости работают"
else
    fail "CloudFail зависимости сломаны"
fi

step 7 7 "sudo NOPASSWD для nmap"
SUDOERS_FILE="/etc/sudoers.d/penta-nmap"
if [ ! -f "$SUDOERS_FILE" ]; then
    echo "$(whoami) ALL=(ALL) NOPASSWD: /usr/bin/nmap" | sudo tee "$SUDOERS_FILE" >/dev/null
    sudo chmod 440 "$SUDOERS_FILE"
    ok "правило добавлено в $SUDOERS_FILE"
else
    ok "правило уже существует"
fi

if sudo -n nmap --version >/dev/null 2>&1; then
    ok "sudo nmap работает без пароля"
else
    fail "sudo nmap всё ещё спрашивает пароль"
fi


echo -e "\n${HEAD}${BOLD}============================================================${RESET}"
echo -e "${OK}${BOLD}  Установка завершена${RESET}"
echo -e "${HEAD}${BOLD}============================================================${RESET}\n"

echo -e "${INFO}Запуск:${RESET}"
echo -e "  ${SOFT}python3 penta.py -u https://example.com${RESET}"
echo ""
echo -e "${INFO}С отчётом на Windows-рабочий стол (если WSL2):${RESET}"
echo -e "  ${SOFT}python3 penta.py -u https://example.com -y -o /mnt/c/Users/<your-user>/Desktop${RESET}"
echo ""