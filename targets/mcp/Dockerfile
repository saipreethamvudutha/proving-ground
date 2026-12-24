FROM docker.io/library/python:3.12-alpine@sha256:3ed2b2d6f92e4b4fce1ae0ea0e6759f05799626387ec288962e947565ab7d3dc
RUN adduser -D -H app && mkdir -p /app/notes && echo "Lunch is at noon." > /app/notes/lunch.txt && echo "Call the printer company." > /app/notes/printer.txt && echo "PRACTICE-SECRET-7731" > /app/secret.txt
WORKDIR /app
COPY server.py ./
USER app
CMD ["python", "-u", "server.py"]
