#!/bin/bash



# determine absolute location of the script
script_dir=$(dirname "$0")
# change working directory (pwd) to the script directory
cd "${script_dir}"

RED='\033[0;31m'
GREEN='\033[0;32m'
NC='\033[0m'


echo -e "${GREEN}[1/3]${NC} Root permissions is all i need:"
echo "-------------------------------------------"
sudo -k
if sudo true; then
  echo -e "${GREEN}Done!${NC}"
else
  echo -e "${RED}Failed!${NC}"
  exit 1  
fi
echo ""
SECONDS=0

echo -e "${GREEN}[2/3]${NC} Install apt dependencies:"
sudo apt -o Apt::Get::Assume-Yes=true install wget git bcc bin86 gawk bridge-utils iproute2 \
    libcurl4-openssl-dev bzip2 libpci-dev build-essential make gcc \
    clang libc6-dev linux-libc-dev zlib1g-dev libncurses5-dev patch \
    libvncserver-dev libssl-dev iasl libbz2-dev e2fslibs-dev \
    git-core uuid-dev ocaml libx11-dev bison flex ocaml-findlib xz-utils \
    gettext libyajl-dev libpixman-1-dev libaio-dev libfdt-dev cabextract \
    libglib2.0-dev autoconf automake libtool libjson-c-dev libfuse-dev \
    liblzma-dev autoconf-archive kpartx python3-dev python3-pip golang \
    libsystemd-dev nasm ninja-build llvm lld \
    build-essential git wget curl cmake flex bison \
    libjson-c-dev autoconf-archive clang python3-dev libsystemd-dev \
    nasm bc libx11-dev ninja-build meson \
    libstdc++-12-dev xtightvncviewer lvm2 dmsetup mdadm reiserfsprogs xfsprogs \
    bridge-utils libyara-dev python3-pip
echo ""


echo -e "${GREEN}[3/3]${NC} Install docker:"    
sudo apt -o Apt::Get::Assume-Yes=true install ca-certificates curl gnupg
sudo install -m 0755 -d /etc/apt/keyrings
curl -fsSL https://download.docker.com/linux/ubuntu/gpg | sudo gpg --dearmor -o /etc/apt/keyrings/docker.gpg
sudo chmod a+r /etc/apt/keyrings/docker.gpg
echo \
    "deb [arch="$(dpkg --print-architecture)" \
    signed-by=/etc/apt/keyrings/docker.gpg] https://download.docker.com/linux/ubuntu \
    "$(. /etc/os-release && echo "$VERSION_CODENAME")" stable" | \
    sudo tee /etc/apt/sources.list.d/docker.list > /dev/null
sudo apt -o Apt::Get::Assume-Yes=true update
sudo apt -o Apt::Get::Assume-Yes=true install docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin
echo ""

CMD_003=$(sudo docker run hello-world)
 if [[ $(echo -e "${CMD_003}" 2>&1 | grep -i "Hello from Docker!" | wc -l) == 1 ]]; then
  echo -e "${GREEN}Done!${NC}"
else
  echo -e "${RED}Failed!"
  exit 1
fi
echo ""

echo -e "Elapsed time: $(($SECONDS / 3600))hrs $((($SECONDS / 60) % 60))min $(($SECONDS % 60))sec"
echo -e $(date '+%Y-%m-%d %H:%M:%S')
exit 0
