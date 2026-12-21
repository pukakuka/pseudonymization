"""Masking of the free text field msg, used by the masker for every event.

    Rules find the structured values of the event that includes user, IP, host, in the text,
    NER model then finds the rest, for instance names and e-mails.
    A span is a part of the text to mask, composed of start, end, entity type, priority.
    Rules have priority 2 and NER 1, so a rule wins when both find the same text.
"""
import re

# Structured fields of an event and their entity types, the masker uses them for the structured fields too
FIELDS = {"user": "user", "src_ip": "ip", "host": "host"}


def rule_spans(text, event):
    """Finds the structured values of the event in its free text"""
    # Essentially just a regex search for the "text" parameter of the function
    spans = []
    for field, entity_type in FIELDS.items():
        value = event.get(field)
        if not value:
            continue

        # only the whole value, not inside a longer token,
        # for instance user alice.novak is not masked inside the e-mail alice.novak@example.org
        # https://regex101.com/?regex=%28%3F%3C%21%5B%5Cw.%40-%5D%29alice.novak%28%3F%21%5B%5Cw%40-%5D%7C%5C.%5Cw%29&testString=Reset+by+alice.novak+from+10.0.0.1.%0AMail+alice.novak%40example.org%0ABy+alice.novak.%0ANot+bob.alice.novak+or+alice.novak2&flags=gmu&flavor=python&delimiter=%22
        for match in re.finditer(rf"(?<![\w.@-]){re.escape(value)}(?![\w@-]|\.\w)", text):
            spans.append((match.start(), match.end(), entity_type, 2))

    return spans


def apply_spans(text, spans, pseudonymizer):
    # Replaces the spans in the text with pseudonyms
    chosen_spans = []

    # rules first, then longer spans first
    def sort_key(span):
        start, end, _entity_type, priority = span
        return (-priority, start - end)

    # a span that overlaps an already chosen one is dropped
    for span in sorted(spans, key=sort_key):
        start, end, _entity_type, _priority = span
        overlaps = False
        for chosen_start, chosen_end, _chosen_type, _chosen_priority in chosen_spans:
            if start < chosen_end and chosen_start < end:
                overlaps = True
                break

        if not overlaps:
            chosen_spans.append(span)

    # replaces from the last span to the first,
    # a pseudonym has a different length than the original value, so it moves the text after it,
    # spans before it keep their positions
    for start, end, entity_type, _priority in sorted(chosen_spans, reverse=True):
        text = text[:start] + pseudonymizer(entity_type, text[start:end]) + text[end:]

    return text


class Ner:
    """NER model for the free text, Presidio with a spaCy model and two extra pattern recognizers"""

    def __init__(self):
        # imported here, so Presidio is only loaded when the masker runs with NER on
        from presidio_analyzer import AnalyzerEngine, BatchAnalyzerEngine, Pattern, PatternRecognizer
        from presidio_analyzer.nlp_engine import NlpEngineProvider

        # spaCy model en_core_web_md, smaller and faster than the Presidio default en_core_web_lg
        # got better throughput
        nlp_configuration = {"nlp_engine_name": "spacy",
                             "models": [{"lang_code": "en", "model_name": "en_core_web_md"}]}
        nlp_engine = NlpEngineProvider(nlp_configuration=nlp_configuration).create_engine()
        analyzer = AnalyzerEngine(nlp_engine=nlp_engine)

        # Extra patern recognizers
        # Usernames like alice.novak and hostnames like service-db-01,
        # a general NER model does not know these formats of our organisation
        analyzer.registry.add_recognizer(PatternRecognizer(
            supported_entity="USERNAME", patterns=[Pattern("dotted", r"\b[a-z][a-z0-9]*(?:[._][a-z0-9]+)+\b", 0.6)]))
        analyzer.registry.add_recognizer(PatternRecognizer(
            supported_entity="HOSTNAME", patterns=[Pattern("dashed", r"\b[a-z]{2,}(?:-[a-z0-9]+)*-\d+\b", 0.6)]))

        self.batch = BatchAnalyzerEngine(analyzer_engine=analyzer)

    def spans(self, texts):
        """Gets NER spans for a whole batch of texts in one call"""
        # Presidio entity types and our entity types
        ner_types = {"PERSON": "person", "EMAIL_ADDRESS": "email", "IP_ADDRESS": "ip",
                     "USERNAME": "user", "HOSTNAME": "host"}

        # the whole batch at once, results with a SCORE BELOW 0.5 IGNORED
        presidio_results = self.batch.analyze_iterator(texts, language="en", batch_size=max(len(texts), 1),
                                              entities=list(ner_types), score_threshold=0.5)
        # one list of spans for every text
        all_spans = []
        for text_results in presidio_results:
            spans = []
            for result in text_results:
                spans.append((result.start, result.end, ner_types[result.entity_type], 1))
            all_spans.append(spans)

        return all_spans

