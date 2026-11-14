# The rigs' layer over examples/bootc's image: sudo without a password
# for wheel, and ip and sudo where the base lacks them. For a test VM
# only; README.md's "In a bootc VM" builds it.

ARG IMAGE
FROM $IMAGE
RUN dnf -y install iproute sudo && dnf clean all \
    && echo "%wheel ALL=(ALL) NOPASSWD: ALL" > /etc/sudoers.d/rig \
    && chmod 0440 /etc/sudoers.d/rig
