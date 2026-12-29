FROM ubuntu@sha256:9c7f200c07e3d4a03e7249d2c16bf66a51120fb876aa2242cf31451412543289
ENV HOME=/home/dash
RUN userdel --remove ubuntu \
    && groupadd -g 1000 dash \
    && useradd -u 1000 -g dash -s /bin/bash -m -d /home/dash dash \
    && install -d -o dash -g dash /home/dash/.dashcore
COPY --chmod=0555 rdashd rdash-cli dashd dash-cli import-core /usr/local/bin/
USER dash
VOLUME ["/home/dash"]
WORKDIR /home/dash
EXPOSE 9998 9999 19998 19999
CMD ["dashd"]
