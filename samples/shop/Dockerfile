FROM python:latest
WORKDIR /app
ADD . /app
RUN pip install -r requirements.txt
EXPOSE 22
CMD ["python", "app/orders.py"]
