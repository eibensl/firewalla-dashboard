"""New groups and target lists are numbered like yours (D-1091): the next G and T number.
Run: python tests/rulecheck/test_naming.py app"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import stubs  # noqa: E402

stubs.install(sys.argv[1] if len(sys.argv) > 1 else "app")
import access  # noqa: E402

fails, checks = [], 0


def check(name, got, want):
    global checks
    checks += 1
    if got != want:
        fails.append(f"{name}: got {got!r}, want {want!r}")


groups = {str(i): {"name": n} for i, n in enumerate(
    ["G01 Guests", "G02 NAS .5", "G09 Cameras .10", "G24 Air Conditioners .20", "G29 NAS Recovery .5", "Quarantine"])}
check("next G number", access.howto_group_number(groups), "G30 ")
check("Quarantine and unnumbered groups don't stop it", access.howto_group_number({**groups, "x": {"name": "Kids"}}), "G30 ")
# D-1237 (2 Dec 2026): a new group is always numbered, even when most of yours aren't.
check("mostly unnumbered: still numbered", access.howto_group_number({"1": {"name": "Kids"}, "2": {"name": "TVs"}, "3": {"name": "G01 Guests"}}), "G10 ")
check("no groups: G10", access.howto_group_number({}), "G10 ")
# D-1240 (2 Dec 2026): numbers go in tens; a User is U##, its list UT##; both directions = "To - From".
check("tens: G270 after G260, G125 in between ignored", access.howto_group_number({"1": {"name": "G260 VPN"}, "2": {"name": "G125 Smoker .20"}}), "G270 ")
check("a User's number isn't a group's", access.howto_group_number({"1": {"name": "G20 Speakers"}, "2": {"name": "U90 Alex"}}), "G30 ")
check("group's list prefix", access.howto_group_list_prefix("G20 Speakers .20"), "T20 ")
check("User's list prefix", access.howto_group_list_prefix("U20 Alex"), "UT20 ")
check("no number: no prefix", access.howto_group_list_prefix("Kids"), "")
check("short name drops UT20", access.howto_short_name("UT20 Alex Allow List"), "Alex Allow List")
check("list rule, outbound", access.howto_list_rule_name("G20 PC 1 .6", "T20 NAS PC 1"), "G20 PC 1 .6 to NAS")
check("list rule, both directions", access.howto_list_rule_name("G20 PC 1 .6", "T20 NAS PC 1", True), "G20 PC 1 .6 To - From NAS")
check("User's list rule", access.howto_list_rule_name("U20 Alex", "UT20 NAS Alex"), "U20 Alex to NAS")
check("group name with number and network", access.howto_fit([access.howto_short_name("Air Conditioner 2 .20") + " .20"], prefix="G30 "),
      "G30 Air Conditioner 2 .20")
check("long name fits in 32", len(access.howto_fit([access.howto_short_name("A Very Long Client Name For Testing Fit") + " .20"], prefix="G30 ")) <= 32, True)
access.msp["lists"] = {str(i): {"name": n} for i, n in enumerate(["T01 Cameras", "T08 NAS PC 1", "T11 NAS Recovery PC 2", "dap_x"])}
check("next T number", access.howto_list_number(), "T20 ")
check("T number counts lists this plan already named", access.howto_list_number(["T20 Printer"]), "T30 ")
import onboarding  # noqa: E402
check("ask: not answered", onboarding.ob_pre(""), (None, "", ""))
check("ask: numbered like yours", onboarding.ob_pre("num"), ("num", "", ""))
check("ask: nothing", onboarding.ob_pre("none"), ("none", "", ""))
check("ask: My Own, nothing typed yet", onboarding.ob_pre("c~~"), (None, "", ""))
check("ask: My Own", onboarding.ob_pre("c~IoT~TL"), ("own", "IoT", "TL"))
check("ask: My Own drops other characters, 8 at most", onboarding.ob_pre("c~I o<T~ABCDEFGHIJ"), ("own", "IoT", "ABCDEFGH"))
check("list prefix given: used as is", access.howto_own_list_name({"name": "IoT Printer .7"}, [{"name": "NAS 1"}], [{"name": "NAS 1", "mac": "M"}], prefix="TL "),
      "TL NAS 1 IoT Printer")
check("list prefix None: numbered by its group (T## = G##, 28 Nov 2026)", access.howto_own_list_name({"name": "G30 Printer .7"}, [{"name": "NAS 1"}], [{"name": "NAS 1", "mac": "M"}]),
      "T30 NAS 1 Printer")
print("\n".join(fails) or f"all {checks} pass")
sys.exit(1 if fails else 0)
