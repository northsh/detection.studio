# syntax=docker/dockerfile:1
# The lab guest: 32-bit Alpine for the v86 emulator, with rsyslog and auditd
# forwarding every record out of the second serial port (/dev/ttyS1).
FROM docker.io/i386/alpine:3.21.3

# The second and third package lines are tools Atomic Red Team's Linux tests
# call. The root file system is read on demand over 9p, so an unused tool
# costs the page nothing.
# Behind a TLS-inspecting proxy, pass its CA as the build secret "ca"; it is
# trusted for this step only and does not stay in the image.
RUN --mount=type=secret,id=ca,required=false \
    cp /etc/ssl/cert.pem /tmp/cert.pem \
    && if [ -f /run/secrets/ca ]; then cat /run/secrets/ca >> /etc/ssl/cert.pem; fi \
    && apk add --no-cache openrc alpine-base agetty alpine-conf linux-virt linux-firmware-none \
       rsyslog audit openssh sudo curl shadow bash \
       openssl python3 zip sshpass make nmap rsync iptables tcpdump libcap-utils bind-tools at gnupg \
       util-linux pciutils dmidecode iproute2 file ed openldap-clients procps-ng coreutils attr net-tools busybox-extras \
    && cat /tmp/cert.pem > /etc/ssl/cert.pem && rm /tmp/cert.pem

# Packages a test can add with no network: `apk add socat` installs from this
# cache, since the index and the package files are already on disk. Installing
# and removing them here is what fills the cache. A browser cannot fetch from
# Alpine's mirror (it sends no CORS header), and the site has no server to
# proxy through, so what is not baked in or cached here cannot be installed.
RUN --mount=type=secret,id=ca,required=false \
    cp /etc/ssl/cert.pem /tmp/cert.pem \
    && if [ -f /run/secrets/ca ]; then cat /run/secrets/ca >> /etc/ssl/cert.pem; fi \
    && mkdir -p /var/cache/apk && ln -s /var/cache/apk /etc/apk/cache \
    && apk update \
    && apk add --virtual .lab-cache \
       gcc musl-dev binutils perl ruby php83 lua5.4 git jq vim nano tmux screen strace ltrace gdb \
       socat nmap-ncat nmap-scripts netcat-openbsd proxychains-ng tor dnsmasq iodine hydra masscan \
       samba-client cifs-utils nfs-utils e2fsprogs-extra cronie doas unzip xz p7zip \
    && apk del .lab-cache \
    && cat /tmp/cert.pem > /etc/ssl/cert.pem && rm /tmp/cert.pem

# Root logs in on the first serial port with no password and a fixed prompt
# (the page and the headless runner wait for it after each command)
RUN sed -i 's/getty 38400 tty1/agetty --autologin root tty1 linux/' /etc/inittab \
    && echo 'ttyS0::respawn:/sbin/agetty --autologin root -s ttyS0 115200 vt100' >> /etc/inittab \
    && passwd -d root

COPY rootfs/ /

RUN ssh-keygen -A \
    && useradd -m -s /bin/sh analyst \
    && mkdir -p /var/lib/rsyslog /var/lab \
    && echo virtio_net >> /etc/modules \
    && chmod 600 /etc/audit/audit.rules && mkdir -p /root/.ssh

# https://wiki.alpinelinux.org/wiki/Alpine_Linux_in_a_chroot#Preparing_init_services
RUN for i in devfs dmesg mdev hwdrivers; do rc-update add $i sysinit; done \
    && for i in hwclock modules sysctl hostname bootmisc networking; do rc-update add $i boot; done \
    && for i in rsyslog auditd sshd crond atd local; do rc-update add $i default; done \
    && rc-update add killprocs shutdown

# The root file system is served over 9p, so the initramfs needs those modules
RUN mkinitfs -F "base virtio 9p" $(cat /usr/share/kernel/virt/kernel.release)
