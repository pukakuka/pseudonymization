# One image for every Python component (generator, masker, depseudo, detector, tools).
FROM python:3.12-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir --only-binary=:all: -r requirements.txt \
 && python -m spacy download en_core_web_md
# en_core_web_lg is the default, the other two sizes are only for the ner-models experiment
RUN python -m spacy download en_core_web_sm \
 && python -m spacy download en_core_web_lg
COPY . .
ENV PYTHONPATH=/app PYTHONUNBUFFERED=1
