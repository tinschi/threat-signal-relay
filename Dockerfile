# SPDX-License-Identifier: AGPL-3.0-only
FROM python:3.13-slim-bookworm@sha256:e7eb637a371cde6969075753238611dfda78dc9eeea4b5790708ebf4f1addee7
WORKDIR /opt/tsr
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 TSR_BIND=all TSR_STATE=/var/lib/tsr TSR_INPUT=/var/lib/tsr-input
ENV TSR_INTEL=/intel TSR_CONTEXT=/context TSR_MONITOR=/monitor
ENV TSR_PREPARED=/prepared
RUN mkdir -p /prepared && chown 10001:10001 /prepared && chmod 700 /prepared
RUN mkdir -p /intel && chown 10001:10001 /intel && chmod 700 /intel
RUN mkdir -p /var/lib/tsr /var/lib/tsr-input /collected && chown 10001:10001 /var/lib/tsr /var/lib/tsr-input /collected && chmod 700 /var/lib/tsr /collected
COPY VERSION LICENSE index.html ./
COPY src/ src/
COPY reporter/ reporter/
COPY bin/geoip.py bin/geoip.py
USER 10001:10001
EXPOSE 8787
CMD ["python", "-m", "reporter.server"]
