import re
import unittest

from scripts.update_rules import convert, module_text, RULES_URL


class ConvertTests(unittest.TestCase):
    def convert_rules(self, *rules):
        # Retain the production minimum-rule-count safety check.
        source = "[Rule]\n" + "\n".join(rules) + "\n"
        source += "DOMAIN-SUFFIX,example.com,REJECT\n" * (10000 - sum(not rule.startswith("#") for rule in rules))
        result, count = convert(source)
        self.assertEqual(count, 10000)
        return result

    def test_ipv4_and_ipv6_get_no_resolve(self):
        result = self.convert_rules(
            "IP-CIDR,60.211.211.1/32,Reject",
            "IP-CIDR6,2001:db8::1/64,Reject",
        )
        self.assertIn("IP-CIDR,60.211.211.1/32,no-resolve\n", result)
        self.assertIn("IP-CIDR6,2001:db8::/64,no-resolve\n", result)
        self.assertIn("DOMAIN-SUFFIX,example.com\n", result)
        self.assertNotIn("DOMAIN-SUFFIX,example.com,no-resolve", result)

    def test_existing_parameters_preserved_and_no_resolve_not_duplicated(self):
        result = self.convert_rules(
            "IP-CIDR,192.0.2.1/32,REJECT,extended-matching,no-resolve,no-resolve",
            "IP-CIDR6,2001:db8::/32,REJECT,no-resolve",
        )
        self.assertIn(
            "IP-CIDR,192.0.2.1/32,extended-matching,no-resolve\n", result
        )
        self.assertIn("IP-CIDR6,2001:db8::/32,no-resolve\n", result)
        self.assertNotIn("[Rule]", result)
        self.assertNotIn(",REJECT", result)

    def test_module_keeps_external_set_and_does_not_enable_mitm(self):
        module = module_text()
        self.assertEqual(module.split("[Rule]\n", 1)[1].split("\n[URL Rewrite]", 1)[0],
                         f"RULE-SET,{RULES_URL},REJECT\n")
        self.assertNotIn("[MITM]", module)
        self.assertNotIn("[Script]", module)

    def test_zhihu_rewrite_matches_only_splash_paths(self):
        rules = [
            line.split()
            for line in module_text().split("[URL Rewrite]\n", 1)[1].splitlines()
            if line and "api\\.zhihu\\.com" in line
        ]
        self.assertEqual(len(rules), 2)
        for _, replacement, action in rules:
            self.assertEqual((replacement, action), ("_", "reject"))
        base = "https://api.zhihu.com/commercial_api/"
        for path in ("launch_v2", "real_time_launch_v2"):
            for suffix in ("", "?foo=1", "/?foo=1"):
                self.assertEqual(sum(bool(re.search(pattern, base + path + suffix))
                                     for pattern, _, _ in rules), 1)
        for url in (
            base + "launch_v20",
            base + "launch_v2/other",
            base + "real_time_launch_v2_extra",
            base + "app_float_layer",
            "https://api.zhihu.com/topstory/recommend",
            "https://api.zhihu.com.attacker.example/commercial_api/launch_v2",
            "https://api-zhihu.com/commercial_api/launch_v2",
        ):
            self.assertFalse(any(re.search(pattern, url) for pattern, _, _ in rules), url)

    def test_wallstreetcn_rewrite_matches_only_advertising_paths(self):
        rules = [
            line.split()
            for line in module_text().split("[URL Rewrite]\n", 1)[1].splitlines()
            if line and "api\\.wallstreetcn\\.com" in line
        ]
        self.assertEqual(len(rules), 1)
        pattern, replacement, action = rules[0]
        self.assertEqual((replacement, action), ("_", "reject"))
        self.assertIsNotNone(re.search(pattern, "https://api.wallstreetcn.com/apiv1/advertising/foo"))
        self.assertIsNotNone(re.search(pattern, "https://api.wallstreetcn.com/apiv10/advertising/bar?a=1"))
        for url in (
            "https://api.wallstreetcn.com/apiv1/content/lives",
            "https://api.wallstreetcn.com/apiv1/advertising_other/foo",
            "https://api.wallstreetcn.com.example/apiv1/advertising/foo",
        ):
            self.assertIsNone(re.search(pattern, url), url)

    def test_wallstreetcn_alternate_host_matches_only_ad_list_and_materials(self):
        rules = [
            line.split()
            for line in module_text().split("[URL Rewrite]\n", 1)[1].splitlines()
            if not line.startswith("#") and "api-one-wscn\\.awtmt\\.com" in line
        ]
        self.assertEqual(len(rules), 1)
        pattern, replacement, action = rules[0]
        self.assertEqual((replacement, action), ("_", "reject"))
        base = "https://api-one-wscn.awtmt.com"
        for path in (
            "/apiv1/advertising/ads",
            "/apiv1/advertising/ads?k=1",
            "/apiv1/advertising/ads/13424/materials",
            "/apiv1/advertising/ads/123/materials/?k=1",
        ):
            self.assertIsNotNone(re.search(pattern, base + path), path)
        for url in (
            base + "/apiv1/content/lives",
            base + "/apiv1/kvconfig/items/tabbarconfig1",
            base + "/apiv1/advertising/ads_extra",
            base + "/apiv1/advertising/ads/13424/materials_extra",
            base + "/apiv1/advertising/ads/no/materials",
            base + ".example/apiv1/advertising/ads/13424/materials",
            "https://wpimg-wscn.awtmt.com/apiv1/advertising/ads/13424/materials",
        ):
            self.assertIsNone(re.search(pattern, url), url)

    def test_order_and_comments(self):
        result = self.convert_rules(
            "DOMAIN-SUFFIX,first.example,REJECT",
            "#!unsafe=ignored",
            "IP-CIDR,192.0.2.1/24,REJECT",
        )
        self.assertIn("DOMAIN-SUFFIX,first.example\n# #!unsafe=ignored\n"
                      "IP-CIDR,192.0.2.0/24,no-resolve\n", result)

    def test_google_storage_exception_only_removes_matching_suffix_rules(self):
        source = "[Rule]\n" + "DOMAIN-SUFFIX,example.com,REJECT\n" * 10000
        source += (
            "DOMAIN-SUFFIX,ogads-pa.googleapis.com,REJECT\n"
            "DOMAIN-SUFFIX,OGADS-PA.GOOGLEAPIS.COM.,REJECT\n"
            "DOMAIN-SUFFIX,mail-ads.google.com,REJECT\n"
            "DOMAIN-SUFFIX,another-ogads-pa.googleapis.com,REJECT\n"
        )
        result, count = convert(source)
        self.assertEqual(count, 10002)
        self.assertNotIn("DOMAIN-SUFFIX,ogads-pa.googleapis.com", result)
        self.assertNotIn("DOMAIN-SUFFIX,OGADS-PA.GOOGLEAPIS.COM.", result)
        self.assertIn("DOMAIN-SUFFIX,mail-ads.google.com\n", result)
        self.assertIn("DOMAIN-SUFFIX,another-ogads-pa.googleapis.com\n", result)

    def test_invalid_rules_still_rejected(self):
        for rule in (
            "IP-CIDR,2001:db8::/32,REJECT",
            "IP-CIDR6,192.0.2.1/32,REJECT",
            "IP-CIDR,192.0.2.1/32,DIRECT",
            "IP-CIDR,192.0.2.1/32,REJECT,",
        ):
            with self.subTest(rule=rule), self.assertRaises(ValueError):
                self.convert_rules(rule)


if __name__ == "__main__":
    unittest.main()
