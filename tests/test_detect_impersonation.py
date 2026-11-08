import random
import time
import unittest

import support  # noqa: F401 - sets up the temp data dir before boxwatchr is imported
from boxwatchr.detect import impersonation as imp
from boxwatchr.detect.common import Mail


def levenshtein(a, b):
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


CONTACTS = {
    "boss@company.com": "Erika Mustermann",
    "anna.schmidt@gmail.com": "Anna Schmidt",
    "billing@paypal.com": "",
}


class SkeletonTests(unittest.TestCase):
    def test_homoglyphs_fold_to_latin(self):
        self.assertEqual(imp.skeleton("раураl"), imp.skeleton("paypal"))  # Cyrillic р а у
        self.assertEqual(imp.skeleton("ΑΡΡLΕ"), imp.skeleton("apple"))  # Greek capitals
        self.assertEqual(imp.skeleton("rnicrosoft"), imp.skeleton("microsoft"))
        self.assertEqual(imp.skeleton("PayPaI"), imp.skeleton("paypal"))  # capital I for l
        self.assertEqual(imp.skeleton("Müller"), "muller")
        self.assertEqual(imp.skeleton("ｐａｙｐａｌ"), "paypal")  # fullwidth
        self.assertNotEqual(imp.skeleton("paypal"), imp.skeleton("paypa"))

    def test_within_distance_matches_levenshtein(self):
        rng = random.Random(7)  # noqa: S311 - test data, not crypto
        for _ in range(3000):
            a = "".join(rng.choice("abc.") for _ in range(rng.randint(0, 9)))
            b = "".join(rng.choice("abc.") for _ in range(rng.randint(0, 9)))
            for limit in (1, 2):
                self.assertEqual(imp.within_distance(a, b, limit), levenshtein(a, b) <= limit, (a, b, limit))


class DomainTests(unittest.TestCase):
    def test_lookalikes(self):
        self.assertTrue(imp.domain_lookalike("paypa1.com", "paypal.com"))
        self.assertTrue(imp.domain_lookalike("mail.paypai.com", "paypal.com"))
        self.assertTrue(imp.domain_lookalike("rnicrosoft.com", "microsoft.com"))
        self.assertTrue(imp.domain_lookalike("xn--pypal-4ve.com", "paypal.com"))  # pаypal with Cyrillic а
        # The same name under another TLD is someone's other domain, not a lookalike.
        self.assertFalse(imp.domain_lookalike("example-shop.co", "example-shop.com"))
        self.assertTrue(imp.domain_lookalike("companny.com", "company.com"))

    def test_not_lookalikes(self):
        self.assertFalse(imp.domain_lookalike("paypal.com", "paypal.com"))
        self.assertFalse(imp.domain_lookalike("mail.paypal.com", "paypal.com"))
        self.assertFalse(imp.domain_lookalike("example.org", "company.com"))
        self.assertFalse(imp.domain_lookalike("gmx.at", "gmx.de"))
        self.assertFalse(imp.domain_lookalike("", "paypal.com"))
        # Big mailbox providers are real mailboxes, not imitations of each other or of anyone.
        for domain, target in (("mail.com", "gmail.com"), ("t-online.de", "online.de"), ("icloud.com", "cloud.com"),
                               ("me.com", "mac.com"), ("web.de", "gmx.de"), ("googlemail.com", "gmail.com"),
                               ("hotmail.co.uk", "hotmail.com"), ("posteo.de", "posteo.net")):
            self.assertFalse(imp.domain_lookalike(domain, target), domain)
        self.assertEqual(imp.lookalike_contact("john@mail.com", {"jane@gmail.com": "Jane"}), "")
        # A lookalike of a provider is still one.
        self.assertTrue(imp.domain_lookalike("gmai1.com", "gmail.com"))


class ContactTests(unittest.TestCase):
    def test_lookalike_contact(self):
        self.assertEqual(imp.lookalike_contact("boss@cornpany.com", CONTACTS), "boss@company.com")
        self.assertEqual(imp.lookalike_contact("ceo@company-mail.com", CONTACTS), "")
        self.assertEqual(imp.lookalike_contact("service@paypa1.com", CONTACTS), "billing@paypal.com")
        self.assertEqual(imp.lookalike_contact("anna.schrnidt@gmail.com", CONTACTS), "anna.schmidt@gmail.com")
        self.assertEqual(imp.lookalike_contact("hans@gmail.com", CONTACTS), "")
        self.assertEqual(imp.lookalike_contact("boss@company.com", CONTACTS), "")
        self.assertEqual(imp.lookalike_contact("", CONTACTS), "")

    def test_display_name_of_a_contact(self):
        self.assertEqual(imp.name_impersonates_contact("Erika Mustermann", "x@evil.example", CONTACTS),
                         "boss@company.com")
        self.assertEqual(imp.name_impersonates_contact('"erika  MUSTERMANN"', "x@evil.example", CONTACTS),
                         "boss@company.com")
        self.assertEqual(imp.name_impersonates_contact("Еrika Mustermann", "x@evil.example", CONTACTS),
                         "boss@company.com")
        self.assertEqual(imp.name_impersonates_contact("boss@company.com", "x@evil.example", CONTACTS),
                         "boss@company.com")
        self.assertEqual(imp.name_impersonates_contact("Erika Mustermann", "boss@company.com", CONTACTS), "")
        self.assertEqual(imp.name_impersonates_contact("Someone Else", "x@evil.example", CONTACTS), "")
        self.assertEqual(imp.name_impersonates_contact("Ann", "x@evil.example", {"a@b.example": "Ann"}), "")
        started = time.monotonic()
        self.assertEqual(imp.name_impersonates_contact("a" * 60000, "x@evil.example", CONTACTS), "")
        self.assertLess(time.monotonic() - started, 5)

    def test_display_name_of_own_domain(self):
        own = {"example.com"}
        self.assertTrue(imp.name_impersonates_own("IT-Service example.com", "evil.example", own))
        self.assertTrue(imp.name_impersonates_own("Example Support", "evil.example", own))
        self.assertTrue(imp.name_impersonates_own("admin@examp1e.com", "evil.example", own))
        self.assertFalse(imp.name_impersonates_own("Example Support", "mail.example.com", own))
        self.assertFalse(imp.name_impersonates_own("Examples of things", "evil.example", own))
        self.assertFalse(imp.name_impersonates_own("Anyone", "evil.example", set()))


class EnrichTests(unittest.TestCase):
    def mail(self, sender, name="", own_domains='["example.com"]'):
        mail = Mail({"account": {"id": "acc", "username": "me@example.com", "own_domains": own_domains},
                     "sender": sender, "sender_display_name": name})
        mail.contacts = CONTACTS
        return mail

    def test_fields(self):
        result = imp.enrich({}, self.mail("ceo@examp1e.com", "Erika Mustermann"))
        self.assertEqual(result, {
            "sender_lookalike_of_contact": "",
            "display_name_impersonates_contact": "boss@company.com",
            "display_name_impersonates_own": False,
            "domain_lookalike_of_own": True,
        })

    def test_own_domain_is_not_a_lookalike_of_itself(self):
        result = imp.enrich({}, self.mail("colleague@example.com", "Example Team"))
        self.assertFalse(result["domain_lookalike_of_own"])
        self.assertFalse(result["display_name_impersonates_own"])

    def test_no_sender(self):
        self.assertEqual(imp.enrich({}, self.mail("")), {})


if __name__ == "__main__":
    unittest.main()
