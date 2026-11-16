"""Display copy shared by the browser checker and the saved report."""

CHECK_NAMES = {
    "mx": "Receiving mail",
    "spf": "Approved sending services",
    "dkim": "Message signatures",
    "dmarc": "Handling impersonation",
    "mta_sts": "Encrypted delivery",
    "tls_rpt": "Delivery problem reports",
    "bimi": "Brand logo settings",
}

ACTION_GUIDE = {
    "mx-missing": ("Check where incoming mail should go", "Ask your email host which receiving servers to list for this domain."),
    "spf-missing": ("List the services that send your email", "Ask your email provider for its approved sender settings before editing the domain."),
    "spf-lookup-limit": ("Review your list of approved senders", "Ask the person managing your domain to check for duplicate records or a sender list that is too complex."),
    "spf-weak-policy": ("Review who can send on your behalf", "Ask your email administrator to review the sender rules with you."),
    "dmarc-missing": ("Add instructions for mail that fails identity checks", "Ask your email administrator to set up a policy for messages that claim to come from your domain."),
    "dmarc-monitoring-only": ("Review how impersonation is handled", "Your domain asks mail services to monitor suspicious messages. Ask whoever manages your email to confirm legitimate senders before making the policy stricter."),
    "dkim-unverified": ("Check the names used to find your signing keys", "Ask your sending service for its exact key names, called selectors, and try the check again."),
    "dkim-unconfirmed": ("Confirm how your email is signed", "We could not confirm a signing key. Ask your sending service for its key name, then add it under optional settings."),
    "mta-sts-incomplete": ("Review secure delivery settings", "Ask your mail host to check the published instructions for encrypted delivery."),
    "tls-rpt-missing": ("Choose whether to receive delivery alerts", "Your mail host can set up reports about encrypted delivery failures. This is optional."),
    "bimi-dmarc-prereq": ("Review protection before enabling a brand logo", "Your mail administrator can check whether your domain meets the requirements for showing a logo."),
    "provider-not-detected": ("Double-check the email provider", "We could not confirm an expected service from public settings. Ask your email administrator whether the domain uses it."),
}

VERDICTS = {
    "blocked": "Important settings need attention.",
    "review": "A few settings are worth a look.",
    "ready": "No major setup issues stood out.",
}
