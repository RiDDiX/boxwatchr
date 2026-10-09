import unittest

import support  # noqa: F401 - sets up the temp data dir before boxwatchr is imported
from boxwatchr.detect import lang
from boxwatchr.detect.common import Mail

SAMPLES = {
    "en": "Thank you for your order. We will send it to you as soon as it is ready, please check your account.",
    "de": "Vielen Dank für die Bestellung. Wir senden sie Ihnen, sobald sie bereit ist, bitte prüfen Sie das Konto.",
    "fr": "Merci pour votre commande. Nous vous enverrons le colis dès que possible, avec les détails dans votre compte.",
    "es": "Gracias por su pedido. Le enviaremos el paquete para que pueda revisar los detalles con su cuenta.",
    "it": "Grazie per il suo ordine. Le invieremo il pacco con i dettagli della spedizione per questo conto.",
    "pt": "Obrigado pelo seu pedido. Enviaremos o pacote para você com os detalhes da sua conta, mas não hoje.",
    "nl": "Bedankt voor uw bestelling. Wij sturen het pakket naar u met de details, het is niet klaar.",
    "ru": "Спасибо за ваш заказ. Мы отправим его вам, как только он будет готов, и все детали для вас.",
    "pl": "Dziękujemy za zamówienie. Wyślemy je do pana, jak tylko będzie gotowe, i to jest już tak.",
    "tr": "Siparişiniz için teşekkürler. Bu paketi sizin için çok hızlı bir şekilde göndereceğiz ve daha fazla bilgi var.",
    "zh": "感谢您的订单。我们会尽快将包裹寄给您，请查看您的账户详情。",
    "ja": "ご注文ありがとうございます。準備ができ次第、お客様に発送いたします。",
}


class LangTests(unittest.TestCase):
    def test_samples(self):
        for code, text in SAMPLES.items():
            self.assertEqual(lang.detect(text), code, code)

    def test_unsure(self):
        self.assertEqual(lang.detect(""), "")
        self.assertEqual(lang.detect("Invoice 4711"), "")
        self.assertEqual(lang.detect("12345 67890 !!!"), "")

    def test_enrich_reads_subject_and_text(self):
        mail = Mail({"raw_message": "Subject: Ihre Rechnung\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n"
                                    "Die Rechnung ist da, bitte prüfen Sie sie und zahlen Sie auch pünktlich."
                                    .encode("utf-8")})
        self.assertEqual(lang.enrich({}, mail), {"language": "de"})


if __name__ == "__main__":
    unittest.main()
