"""Language of the text, by counting common words. Chinese and Japanese
are told apart by script (kana means Japanese). Good enough to tell a
German inbox from a Russian spam run, not a language identifier."""

import re

STOPWORDS = {
    "en": "the and to of you for is in that this your with are be on it we have will not can from at as our please",
    "de": "der die das und ist nicht ich sie es zu mit den von ein eine wir ihre ihr auf für dass sind bitte auch",
    "fr": "le la les et est pas je vous nous une des du pour dans que qui sur avec votre ce sont merci",
    "es": "el la los las y es no que de en por para con una un su sus usted este gracias como pero",
    "it": "il lo la gli le e non che di per con una un del della sono questo grazie anche suo come",
    "pt": "o os a as e não que de em para com um uma do da você seu sua obrigado mas são",
    "nl": "de het een en is niet ik je u van voor met op dat die zijn wij uw ook bedankt",
    "ru": "и в не на я что с по это вы мы как для от вас ваш но так все уже",
    "pl": "i w nie na się że z do to jest jak dla od pan pani są przez już tak",
    "tr": "ve bir bu da de için ile ne çok değil olarak sizin daha gibi ama var teşekkürler",
}
_WORDS = {lang: frozenset(words.split()) for lang, words in STOPWORDS.items()}
_WORD_RE = re.compile(r"[^\W\d_]+")
_KANA_RE = re.compile(r"[぀-ヿ]")
_HAN_RE = re.compile(r"[一-鿿]")
_SAMPLE = 5000
_MIN_HITS = 3


def detect(text):
    """ISO 639-1 code of text, "" when unsure."""
    text = (text or "")[:_SAMPLE]
    if _KANA_RE.search(text):
        return "ja"
    words = _WORD_RE.findall(text.lower())
    han = len(_HAN_RE.findall(text))
    if han and han >= len(words):
        return "zh"
    scores = {lang: 0 for lang in _WORDS}
    for word in words:
        for lang, stopwords in _WORDS.items():
            if word in stopwords:
                scores[lang] += 1
    ranked = sorted(scores.items(), key=lambda item: item[1], reverse=True)
    (best, top), (_, second) = ranked[0], ranked[1]
    # Many short words are shared (de/nl "de", es/pt "de"), so the winner needs a lead.
    if top < _MIN_HITS or top < second * 1.25:
        return ""
    return best


def enrich(ctx, mail):
    return {"language": detect(mail.subject + "\n" + mail.text)}
