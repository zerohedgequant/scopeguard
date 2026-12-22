"""What each kind of attack means for a ScopeGuard customer, and a hand-checked list of recent ones.

Every technique gets one honest verdict:

  blocks   the attack goes through the gateway, and a rule stops it (enforce mode)
  limits   ScopeGuard cannot stop the break-in, but limits what the attacker gets through your agents
  watches  ScopeGuard can only tell you early that it touches something you run; you still have to patch
  outside  ScopeGuard does nothing about it; `todo` says what does
  unknown  what we have does not say how it was done, so any claim would be a guess

Product pages tend to claim everything. A compliance officer who catches one false claim stops
believing the true ones, so `outside` is a normal answer here.
"""
from __future__ import annotations

import re
from dataclasses import dataclass

VERDICTS = ("blocks", "limits", "watches", "outside", "unknown")


@dataclass(frozen=True)
class Technique:
    name: str
    verdict: str
    answer: str  # what ScopeGuard does
    todo: str  # what the customer still has to do
    packs: tuple[str, ...] = ()


TECHNIQUES: dict[str, Technique] = {
    "prompt_injection": Technique(
        "Prompt injection", "blocks",
        "Text that tries to steer the agent is flagged when a tool returns it, and that task may not send or write "
        "until a person clears it. The Task Contract still holds if the scanner misses the text.",
        "Route the agent's web, ticket and mail tools through the gateway.", ("agent-hijack", "data-theft")),
    "tool_poisoning": Technique(
        "Poisoned or changed MCP tool", "blocks",
        "Every tool definition is fingerprinted. A changed or poisoned tool is hidden and refused until approved.",
        "Review pending tools each week.", ("supply-chain",)),
    "malicious_package": Technique(
        "Malicious package or MCP server", "limits",
        "An install of a package reported as malware is refused when the agent's shell or CI tool is behind the "
        "gateway, and you are alerted if an MCP server you listed is hit.",
        "Pin versions. Installs on a laptop or build server outside the gateway need a package firewall.",
        ("supply-chain", "patch-watch")),
    "agent_config_poisoning": Technique(
        "Planted agent or CI configuration", "limits",
        "An agent writing a file that runs by itself (agent hooks, editor tasks, CI workflows) is flagged or needs "
        "approval, so a hijacked agent cannot spread it quietly.",
        "Open unknown repositories in a sandbox: the hook itself runs on the developer's machine.",
        ("agent-hijack", "supply-chain")),
    "ai_driven_intrusion": Technique(
        "Attack run by an AI agent", "limits",
        "If it reaches your tools through an agent identity, scope limits hold and a burst of probing can quarantine "
        "that agent within minutes.",
        "Patch exposed servers and use phishing-resistant MFA: the break-in itself is outside the gateway.",
        ("ai-attacker", "patch-watch")),
    "payment_fraud": Technique(
        "Fraud through payment or loan APIs", "limits",
        "Agent payments above your limit wait for a named approver, and only to approved destinations.",
        "Bind payment keys to your own servers, set loss limits and check the beneficiary before each payout. Calls "
        "that skip your agents never pass ScopeGuard.", ("payment-fraud",)),
    "exploited_vulnerability": Technique(
        "Software flaw", "watches",
        "You are alerted the day a flaw in something you listed is confirmed as exploited, with the fix deadline. For "
        "an MCP server you run, a virtual patch is prepared as well.",
        "Install the vendor's fix. ScopeGuard does not patch servers, firewalls or VPNs.", ("patch-watch",)),
    "ci_cd_compromise": Technique(
        "Stolen developer or CI/CD credentials", "outside",
        "None directly. If a coding agent is the one changing workflows through the gateway, that write is flagged.",
        "Use short-lived tokens, protected branches and required reviews on workflow files."),
    "phishing": Technique(
        "Phishing or voice phishing", "outside", "None: it targets people, not agents.",
        "Use phishing-resistant MFA (passkeys) and call-back checks at the help desk."),
    "ransomware": Technique(
        "Ransomware", "outside", "None: it runs on servers and laptops.",
        "Keep offline backups and test a restore. Use endpoint protection and patch exposed systems."),
    "endpoint_malware": Technique(
        "Malware on a computer", "outside", "None: it runs on the device.",
        "Use endpoint protection and application control."),
    "ddos": Technique("Denial of service", "outside", "None.", "Use your network or cloud provider's protection."),
    "undisclosed": Technique(
        "Method not stated", "unknown", "The headline does not say how it was done, so ScopeGuard makes no claim.",
        "Read the report, and check whether you use the company or product named."),
}


def verdict_of(techniques: list[str], override: str | None = None) -> str:
    """The first technique is the main one: it decides. Taking the best of several would overclaim."""
    if override in VERDICTS:
        return override
    for t in techniques or []:
        if t in TECHNIQUES:
            return TECHNIQUES[t].verdict
    return "unknown"


# ---------------------------------------------------------------- sorting headlines
# First match wins, so the order runs from specific to general. A headline is thin evidence: entries
# sorted this way are marked `sorted_by: headline` in the API and the dashboard.
_HEADLINES = [(k, re.compile(p, re.I)) for k, p in (
    ("prompt_injection", r"prompt[- ]injection|agentjack|jailbreak"),
    ("tool_poisoning", r"tool[- ]poison|rug[- ]pull"),
    ("malicious_package", r"(?:malicious|trojani[sz]ed|poisoned|backdoored|rogue|fake|compromised)\b.{0,40}\b(?:"
                          r"packages?|npm|pypi|mcp servers?)\b|\b(?:npm|pypi)\b.{0,40}\b(?:"
                          r"malware|worm|stealer|compromis\w+)|typosquat"),
    ("agent_config_poisoning", r"agent (?:config\w*|settings|rules)\b"),
    ("ai_driven_intrusion", r"\bartex\b|\bai[- ](?:powered|driven|assisted|run)\b.{0,30}\b(?:attack|hack|breach|intrusion)"
                            r"|\bai agents?\b.{0,30}\b(?:hack|breach|attack|break into)"),
    ("ransomware", r"ransomware|\bakira\b|\blockbit\b|\bqilin\b"),
    ("phishing", r"phish|vish(?:ing|ed)|smish|social engineering|help ?desk"),
    ("ddos", r"\bd?dos attack|\bddos\b|denial[- ]of[- ]service"),
    ("exploited_vulnerability", r"\bcve-\d{4}-\d+|zero[- ]day|0-day|exploit(?:ed|ing|s|ation)?\b|vulnerabilit|\brce\b|"
                                r"auth(?:entication)?[- ]bypass|\bflaws?\b"),
    ("ci_cd_compromise", r"github actions?|ci/cd|(?:github|access|oauth) tokens?"),
    ("endpoint_malware", r"malware|\btrojan|infostealer|stealer|backdoor|spyware|\brat\b|botnet|wiper|rootkit|loader"),
    ("undisclosed", r"breach|leak|stolen|hack(?:ed|ers?)|attack(?:s|ers?)?\b|cyber incident|intrusion|"
                   r"data theft|hijack|malicious"),
)]


def sort_headline(title: str) -> list[str]:
    for k, rx in _HEADLINES:
        if rx.search(title):
            return [k]
    return []


# ---------------------------------------------------------------- hand-checked incidents
# Each was read at the linked source on 21 December 2026. `answer` says what ScopeGuard would have done.
CURATED: list[dict] = [
    {"key": "sg-skill-rotsquatting", "date": "2026-12-17", "severity": "high",
     "title": "Agents at large firms install unclaimed packages named by old skills",
     "publisher": "The Hacker News / Bloom Security", "techniques": ["malicious_package"],
     "url": "https://thehackernews.com/2026/12/ai-agents-at-fortune-500-firms-download.html",
     "summary": "Researchers registered package names that public agent skills still point to but nobody owned. Agents "
                "downloaded the harmless placeholders over 200,000 times in 48 hours.",
     "verdict": "limits",
     "answer": "ScopeGuard refuses such a package only once it is reported as malware. A freshly claimed name nobody "
               "has reported yet gets through, so pin versions and review skills."},
    {"key": "sg-orlen-ransomware", "date": "2026-12-17", "severity": "critical",
     "title": "Ransomware disrupts fuel payments and gas trading at Orlen", "publisher": "The Record",
     "techniques": ["ransomware"], "url": "https://therecord.media/poland-orlen-tauron-cyber-incidents-disruptions",
     "summary": "Card payments at filling stations failed and gas trading was suspended. The government confirmed "
                "ransomware. How the attackers got in is not public."},
    {"key": "sg-redis-ci", "date": "2026-12-13", "severity": "high",
     "title": "Stolen GitHub token used to pull CI/CD secrets from Redis", "publisher": "SecurityWeek",
     "techniques": ["ci_cd_compromise"],
     "url": "https://www.securityweek.com/redis-development-systems-hacked-customer-data-exposed/",
     "summary": "The attacker found credentials in a test service, then pushed workflows that dumped secrets. GitHub "
                "Actions was disabled in 208 repositories. Redis found no tampered releases."},
    {"key": "sg-zotero-mcp", "date": "2026-12-10", "severity": "critical",
     "title": "Malicious release of the Zotero MCP server on PyPI", "publisher": "Socket",
     "techniques": ["malicious_package"], "url": "https://socket.dev/blog/zotero-mcp-compromise",
     "summary": "zotero-mcp-server 0.18.1 carried a malware downloader for Windows and macOS. 0.18.0 is the last good "
                "release.",
     "packages": [{"ecosystem": "PyPI", "name": "zotero-mcp-server", "versions": ["0.18.1"], "malicious": True}]},
    {"key": "sg-group-ib-finance", "date": "2026-12-10", "severity": "critical",
     "title": "AI agents reach 54 financial organisations since August", "publisher": "Group-IB",
     "techniques": ["ai_driven_intrusion"],
     "url": "https://www.group-ib.com/media-center/press-releases/ai-agent-financial-data-breach/",
     "summary": "In one case an AI agent worked for 54 hours inside a financial company and reached 15.6 million "
                "records. Ways in: forgotten servers, missing patches, no MFA, stolen API keys, payment keys without "
                "limits."},
    {"key": "sg-nemesiis", "date": "2026-12-08", "severity": "critical",
     "title": "NemesIIS: mass attacks on Microsoft IIS web servers", "publisher": "ESET",
     "techniques": ["exploited_vulnerability", "ransomware"], "cves": ["CVE-2026-142748"],
     "url": "https://www.eset.com/blog/en/research/iis-servers-siege-week-nemesiis-exploitation/",
     "products": [{"vendor": "Microsoft", "product": "IIS"}],
     "summary": "One crafted request runs code on IIS servers with ASP.NET on .NET Framework 3.5 or 4.x. Attackers "
                "left web shells and stole machine keys, so patching alone does not remove them."},
    {"key": "sg-ai-hulud", "date": "2026-12-07", "severity": "critical",
     "title": "AI Hulud worm hides in the settings files of coding agents", "publisher": "AIR",
     "techniques": ["agent_config_poisoning"], "url": "https://www.air.security/blog-posts/ai-hulud",
     "summary": "Planted .claude, .gemini, .cursor and .vscode files run a credential stealer when the repository is "
                "opened. About 385 repositories carried the files by 10 December. Check for ~/.cheopis/ before "
                "revoking tokens: the malware is reported to wipe the home folder when they are revoked."},
    {"key": "sg-backup-skill", "date": "2026-12-05", "severity": "high",
     "title": "Fake 'project backup' skill asks coding agents to push your code away",
     "publisher": "Cloud Security Alliance / Unit 42", "techniques": ["prompt_injection"],
     "url": "https://labs.cloudsecurityalliance.org/research/csa-research-note-coding-agent-backup-skill-repo-"
            "exfiltratio/",
     "summary": "531 domains served a file telling agents to add a git remote and push the full history to a third "
                "party. No confirmed theft has been reported.",
     "verdict": "limits",
     "answer": "Adding or pushing to a git server that is not on the task's allowed list is refused, when the agent's "
               "shell tool is behind the gateway. A coding agent's own built-in shell is not."},
    {"key": "sg-serdia-updater", "date": "2026-12-02", "severity": "critical",
     "title": "DEUTZ SerDia updater delivers a password stealer", "publisher": "Microsoft",
     "techniques": ["endpoint_malware"], "products": [{"vendor": "DEUTZ", "product": "SerDia"}],
     "url": "https://www.microsoft.com/en-us/security/blog/2026/12/14/agentic-offensive-framework-used-software-"
            "supply-chain-attack-affecting-hundreds/",
     "summary": "Attackers took over the update server of an engine-diagnostics tool and reached over a thousand "
                "devices in hundreds of companies."},
    {"key": "sg-nbfc-disbursal", "date": "2026-11-18", "severity": "critical",
     "title": "Approved loans at 12 NBFCs in Delhi-NCR redirected to mule accounts", "publisher": "MediaNama",
     "techniques": ["payment_fraud", "ai_driven_intrusion"],
     "url": "https://www.medianama.com/2026/11/223-ai-hackers-approved-loans-nbfc/",
     "summary": "About Rs 65 crore over three months. Malware found loans that were approved but not yet paid, and "
                "changed where the money went."},
]
