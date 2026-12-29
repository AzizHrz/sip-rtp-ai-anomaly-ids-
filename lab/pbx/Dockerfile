FROM ubuntu:24.04
RUN apt-get update && apt-get install -y --no-install-recommends \
      asterisk asterisk-modules python3 tcpdump && rm -rf /var/lib/apt/lists/*
COPY gen_pjsip.py extensions.conf rtp.conf modules.conf /etc/asterisk/
RUN python3 /etc/asterisk/gen_pjsip.py > /etc/asterisk/pjsip.conf
CMD ["asterisk", "-f", "-U", "root"]
